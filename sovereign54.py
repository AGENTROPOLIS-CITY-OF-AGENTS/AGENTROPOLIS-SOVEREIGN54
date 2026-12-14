"""Offline SOVEREIGN54 P0 reference implementation. No network or execution."""
import argparse, hashlib, json, re, tempfile, shutil, os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

DOMAIN=b'AGENTROPOLIS/SOVEREIGN54/manifest/v1\0'
CHUNK=1024*1024
MAX_BYTES=64*1024*1024
MAX_FILES=64
HEX=re.compile(r'[0-9a-f]{64}\Z')
NAME=re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}\Z')
ROLES={'model','tokenizer','runtime','identity','policy','documentation'}
RESERVED={'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}

def require(ok,msg):
    if not ok: raise ValueError(msg)
def digest(b): return hashlib.sha256(b).hexdigest()
def canonical(o): return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def pairs(p):
    d={}
    for k,v in p:
        require(k not in d,'duplicate JSON key'); d[k]=v
    return d
def load(p):
    with Path(p).open('rb') as f: b=f.read(2*1024*1024+1)
    require(len(b)<=2*1024*1024,'manifest too large')
    return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
def exact(o,keys): require(type(o) is dict and set(o)==set(keys),'unexpected/missing fields')
def ishash(x): return isinstance(x,str) and HEX.fullmatch(x) is not None
def safe_name(n): return isinstance(n,str) and NAME.fullmatch(n) and not n.endswith('.') and n.split('.')[0].upper() not in RESERVED

def validate(m):
    exact(m,['version','subject','classification','authority','files'])
    require(m['version']=='sovereign54/1','version')
    require(isinstance(m['subject'],str) and re.fullmatch(r'[A-Za-z0-9:._-]{1,128}',m['subject']),'subject')
    require(m['classification']=='public-approved-fixture','classification')
    require(m['authority']=='none','authority restoration prohibited')
    fs=m['files']; require(type(fs) is list and 0<len(fs)<=MAX_FILES,'file count')
    seen=set(); total=0
    for f in fs:
        exact(f,['name','role','size','sha256','chunks'])
        n=f['name']; require(safe_name(n),'unsafe filename'); require(n.lower() not in seen,'duplicate filename'); seen.add(n.lower())
        require(isinstance(f['role'],str) and f['role'] in ROLES,'role')
        s=f['size']; require(type(s) is int and 0<=s<=MAX_BYTES,'size'); total+=s
        require(ishash(f['sha256']),'file digest')
        cs=f['chunks']; require(type(cs) is list and len(cs)==(s+CHUNK-1)//CHUNK,'chunk count')
        require(all(ishash(c) for c in cs),'chunk digest')
    require(total<=MAX_BYTES,'bundle limit')
    require([f['name'] for f in fs]==sorted(f['name'] for f in fs),'file order')
    return m

def key_id(pub): return digest(pub.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
def sign(m,key):
    validate(m); return {'manifest':m,'signer':key_id(key.public_key()),'signature':key.sign(DOMAIN+canonical(m)).hex()}
def verify(envelope,pub):
    exact(envelope,['manifest','signer','signature']); m=validate(envelope['manifest'])
    require(envelope['signer']==key_id(pub),'untrusted signer')
    s=envelope['signature']; require(isinstance(s,str) and re.fullmatch(r'[0-9a-f]{128}',s),'signature encoding')
    pub.verify(bytes.fromhex(s),DOMAIN+canonical(m)); return m

def pack(files,store,subject,key):
    store=Path(store); store.mkdir(parents=True,exist_ok=True); fs=[]; total=0
    for name,(role,data) in sorted(files.items()):
        require(type(data) is bytes,'bytes required'); total+=len(data); require(total<=MAX_BYTES,'bundle limit')
        chunks=[]
        for i in range(0,len(data),CHUNK):
            b=data[i:i+CHUNK]; h=digest(b); chunks.append(h); p=store/h
            if p.exists(): require(not p.is_symlink() and p.read_bytes()==b,'invalid existing chunk')
            else:
                with p.open('xb') as f: f.write(b)
        fs.append(dict(name=name,role=role,size=len(data),sha256=digest(data),chunks=chunks))
    return sign(dict(version='sovereign54/1',subject=subject,classification='public-approved-fixture',authority='none',files=fs),key)

class DirectoryAdapter:
    """Local read-only content adapter. Root must be operator-controlled."""
    def __init__(self,root): self.root=Path(root)
    def get(self,h,expected):
        require(ishash(h),'invalid digest'); p=self.root/h
        require(not p.is_symlink() and p.is_file(),'missing/unsafe chunk')
        with p.open('rb') as f: b=f.read(expected+1)
        require(len(b)==expected and digest(b)==h,'bad chunk'); return b

def recover(envelope,pub,adapters,destination):
    m=verify(envelope,pub); destination=Path(destination)
    require(not destination.exists() and not destination.is_symlink(),'destination already exists')
    require(destination.parent.is_dir(),'missing output parent')
    stage=Path(tempfile.mkdtemp(prefix='.s54-',dir=destination.parent)); failovers=0
    try:
        for f in m['files']:
            hasher=hashlib.sha256(); remain=f['size']
            with (stage/f['name']).open('xb') as out:
                for h in f['chunks']:
                    expected=min(CHUNK,remain); b=None
                    for i,a in enumerate(adapters):
                        try:
                            candidate=a.get(h,expected)
                            require(type(candidate) is bytes and len(candidate)==expected and digest(candidate)==h,'adapter returned invalid bytes')
                            b=candidate; failovers+=int(i>0); break
                        except (OSError,ValueError): continue
                    require(b is not None,'no verified replica')
                    out.write(b); hasher.update(b); remain-=len(b)
            require(remain==0 and hasher.hexdigest()==f['sha256'],'file integrity failure')
        require(not destination.exists() and not destination.is_symlink(),'destination appeared')
        os.rename(stage,destination)
    finally:
        if stage.exists(): shutil.rmtree(stage)
    return {'version':'sovereign54/recovery-receipt/1','manifest_sha256':digest(canonical(m)), 'signer':key_id(pub),'files':len(m['files']),'bytes':sum(f['size'] for f in m['files']),'fallback_chunks':failovers,'integrity':'PASS','authority':'HOLD','execution_enabled':False,'network_writes':False,'receipt_attestation':'unsigned-local-observation'}

def main():
    p=argparse.ArgumentParser(); p.add_argument('manifest'); p.add_argument('trusted_public_key'); p.add_argument('destination'); p.add_argument('replicas',nargs='+'); a=p.parse_args()
    pub=serialization.load_pem_public_key(Path(a.trusted_public_key).read_bytes()); require(isinstance(pub,Ed25519PublicKey),'Ed25519 required')
    print(json.dumps(recover(load(a.manifest),pub,[DirectoryAdapter(x) for x in a.replicas],a.destination),indent=2))
if __name__=='__main__': main()

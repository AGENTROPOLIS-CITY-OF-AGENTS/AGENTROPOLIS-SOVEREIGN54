import copy, json, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import sovereign54 as s

class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
        self.key=Ed25519PrivateKey.generate(); self.pub=self.key.public_key()
        self.files={'model.bin':('model',b'A'*(s.CHUNK+5)), 'identity.json':('identity',b'{"id":"fixture","authority":"none"}'), 'empty.txt':('documentation',b'')}
        self.e=s.pack(self.files,self.root/'a','agent:fixture',self.key); s.pack(self.files,self.root/'b','agent:fixture',self.key)
    def recover(self, e=None, pub=None, adapters=None):
        return s.recover(e or self.e,pub or self.pub,adapters if adapters is not None else [s.DirectoryAdapter(self.root/'a')],self.root/'out')
    def test_recover(self):
        r=self.recover(); self.assertEqual(r['authority'],'HOLD'); self.assertFalse(r['execution_enabled']); self.assertEqual(r['receipt_attestation'],'unsigned-local-observation')
        for name,(_,b) in self.files.items(): self.assertEqual((self.root/'out'/name).read_bytes(),b)
    def test_deterministic_manifest(self): self.assertEqual(self.e,s.pack(self.files,self.root/'b','agent:fixture',self.key))
    def test_primary_missing(self):
        r=self.recover(adapters=[s.DirectoryAdapter(self.root/'missing'),s.DirectoryAdapter(self.root/'b')]); self.assertGreater(r['fallback_chunks'],0)
    def test_corrupt_primary(self):
        h=self.e['manifest']['files'][-1]['chunks'][0]; (self.root/'a'/h).write_bytes(b'bad')
        r=self.recover(adapters=[s.DirectoryAdapter(self.root/'a'),s.DirectoryAdapter(self.root/'b')]); self.assertGreater(r['fallback_chunks'],0)
    def test_all_unavailable(self):
        with self.assertRaises(ValueError): self.recover(adapters=[])
        self.assertFalse((self.root/'out').exists()); self.assertFalse(list(self.root.glob('.s54-*')))
    def test_forged_key(self):
        with self.assertRaises(ValueError): self.recover(pub=Ed25519PrivateKey.generate().public_key())
    def test_tampered_signature(self):
        e=copy.deepcopy(self.e); e['manifest']['subject']='agent:forged'
        with self.assertRaises(InvalidSignature): self.recover(e=e)
    def test_authority_laundering(self):
        m=copy.deepcopy(self.e['manifest']); m['authority']='admin'
        with self.assertRaises(ValueError): s.sign(m,self.key)
    def test_traversal(self):
        m=copy.deepcopy(self.e['manifest']); m['files'][0]['name']='../escape'
        with self.assertRaises(ValueError): s.sign(m,self.key)
    def test_windows_reserved(self):
        m=copy.deepcopy(self.e['manifest']); m['files'][0]['name']='CON.txt'
        with self.assertRaises(ValueError): s.sign(m,self.key)
    def test_duplicate_case(self):
        m=copy.deepcopy(self.e['manifest']); m['files'][0]['name']='IDENTITY.JSON'
        with self.assertRaises(ValueError): s.sign(m,self.key)
    def test_bad_file_hash(self):
        m=copy.deepcopy(self.e['manifest']); m['files'][0]['sha256']='0'*64
        with self.assertRaises(ValueError): self.recover(e=s.sign(m,self.key))
    def test_unknown_field(self):
        m=copy.deepcopy(self.e['manifest']); m['chain']='bitcoin'
        with self.assertRaises(ValueError): s.sign(m,self.key)
    def test_duplicate_json(self):
        p=self.root/'bad.json'; p.write_text('{"a":1,"a":2}')
        with self.assertRaises(ValueError): s.load(p)
    def test_destination_exists(self):
        (self.root/'out').mkdir()
        with self.assertRaises(ValueError): self.recover()
    def test_untrusted_adapter(self):
        class Liar:
            def get(self,h,n): return b'X'*n
        with self.assertRaises(ValueError): self.recover(adapters=[Liar()])
    def test_symlink_chunk(self):
        h=self.e['manifest']['files'][-1]['chunks'][0]; p=self.root/'a'/h; p.unlink(); p.symlink_to(self.root/'b'/h)
        with self.assertRaises(ValueError): self.recover()
    def test_size_boolean(self):
        m=copy.deepcopy(self.e['manifest']); m['files'][0]['size']=False
        with self.assertRaises(ValueError): s.sign(m,self.key)
if __name__=='__main__': unittest.main()

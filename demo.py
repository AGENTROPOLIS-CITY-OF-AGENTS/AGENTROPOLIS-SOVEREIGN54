import json, tempfile, shutil
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import sovereign54 as s
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp); key=Ed25519PrivateKey.generate()
    files={'model.fixture':('model',b'fixture weights only\n'*100000),'runtime.txt':('runtime',b'inert runtime descriptor\n'),'identity.json':('identity',b'{"subject":"fixture","authority":"none"}'),'policy.json':('policy',b'{"execution_enabled":false}')}
    env=s.pack(files,root/'original','agent:fixture',key)
    shutil.copytree(root/'original',root/'independent-replica')
    shutil.rmtree(root/'original')
    receipt=s.recover(env,key.public_key(),[s.DirectoryAdapter(root/'original'),s.DirectoryAdapter(root/'independent-replica')],root/'recovered')
    assert all((root/'recovered'/n).read_bytes()==b for n,(_,b) in files.items())
    print(json.dumps({'scenario':'original store deleted; byte-identical fixture recovery','receipt':receipt},indent=2))

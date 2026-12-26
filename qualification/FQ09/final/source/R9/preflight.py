import sys, cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
print(sys.version, cryptography.__version__)
k=Ed25519PrivateKey.generate(); m=b'FQ09 synthetic preflight'; k.public_key().verify(k.sign(m),m)
print('Ed25519 preflight PASS')

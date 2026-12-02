"""ATAQUE (teste): gera um CSR válido que pede CA:TRUE.

Uso: python testes/csr_pedindo_ca.py eva > ca.csr
"""
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

cn = sys.argv[1] if len(sys.argv) > 1 else "eva"
chave = ec.generate_private_key(ec.SECP256R1())
csr = (
    x509.CertificateSigningRequestBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(chave, hashes.SHA256())
)
sys.stdout.buffer.write(csr.public_bytes(serialization.Encoding.PEM))
print(f"[ataque] CSR de '{cn}' pedindo CA:TRUE gerado", file=sys.stderr)

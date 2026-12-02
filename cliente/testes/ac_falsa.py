"""ATAQUE (teste): Eva cria a própria AC e um certificado com o nome 'alice'.

Gera em /tmp/ac-falsa: ac.pem, alice.pem e alice.key (sem senha).
Uso: python testes/ac_falsa.py [nome]
"""
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

alvo = sys.argv[1] if len(sys.argv) > 1 else "alice"
pasta = Path("/tmp/ac-falsa")
pasta.mkdir(exist_ok=True)
agora = dt.datetime.now(dt.timezone.utc)


def nome(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


chave_ac = ec.generate_private_key(ec.SECP256R1())
ac = (
    x509.CertificateBuilder().subject_name(nome("AC Raiz Mensageiro (falsa)"))
    .issuer_name(nome("AC Raiz Mensageiro (falsa)")).public_key(chave_ac.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(agora).not_valid_after(agora + dt.timedelta(days=30))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(chave_ac, hashes.SHA256())
)
chave = ec.generate_private_key(ec.SECP256R1())
cert = (
    x509.CertificateBuilder().subject_name(nome(alvo)).issuer_name(ac.subject)
    .public_key(chave.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(agora).not_valid_after(agora + dt.timedelta(days=30))
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    .sign(chave_ac, hashes.SHA256())
)
(pasta / "ac.pem").write_bytes(ac.public_bytes(serialization.Encoding.PEM))
(pasta / f"{alvo}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
(pasta / f"{alvo}.key").write_bytes(chave.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
print(f"[ataque] AC falsa e certificado '{alvo}' gerados em {pasta}")

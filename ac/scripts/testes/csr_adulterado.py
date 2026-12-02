"""ATAQUE (teste): altera um byte do nome comum de um CSR válido.

O CSR continua bem formado, mas a assinatura deixa de conferir.
Uso: python testes/csr_adulterado.py < alice.csr > adulterado.csr
"""
import base64
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

csr = x509.load_pem_x509_csr(sys.stdin.buffer.read())
der = bytearray(csr.public_bytes(serialization.Encoding.DER))
cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value.encode()
posicao = bytes(der).find(cn)
der[posicao + len(cn) - 1] ^= 0x01          # ex.: "alice" -> "alicd"
corpo = base64.encodebytes(bytes(der)).decode().replace("\n", "")
linhas = [corpo[i:i + 64] for i in range(0, len(corpo), 64)]
print("-----BEGIN CERTIFICATE REQUEST-----", *linhas, "-----END CERTIFICATE REQUEST-----", sep="\n")
print(f"[ataque] CN alterado de '{cn.decode()}' para '{bytes(der[posicao:posicao + len(cn)]).decode()}'",
      file=sys.stderr)

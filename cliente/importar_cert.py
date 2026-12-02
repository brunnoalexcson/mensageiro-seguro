"""Recebe o certificado emitido pela AC (entrada padrão), confere se ele
corresponde à chave privada do usuário e se foi emitido pela AC intermediária
do projeto, e o grava em /dados/<usuario>/certificado.pem.

Uso: python importar_cert.py <usuario> < usuario.pem
"""
import argparse
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

PKI = Path("/pki")


def erro(mensagem: str) -> None:
    sys.exit(f"[cliente] ERRO: {mensagem}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("usuario")
    args = parser.parse_args()
    pasta = Path("/dados") / args.usuario

    try:
        cert = x509.load_pem_x509_certificate(sys.stdin.buffer.read())
    except ValueError:
        erro("nenhum certificado válido recebido")

    senha = os.environ.get(f"SENHA_{args.usuario.upper()}", "").encode()
    try:
        chave = serialization.load_pem_private_key((pasta / "certificado.key").read_bytes(), senha)
    except (FileNotFoundError, ValueError, TypeError):
        erro("não foi possível abrir a chave do usuário (arquivo ausente ou senha incorreta)")

    publica = serialization.PublicFormat.SubjectPublicKeyInfo
    if (cert.public_key().public_bytes(serialization.Encoding.DER, publica)
            != chave.public_key().public_bytes(serialization.Encoding.DER, publica)):
        erro("o certificado não corresponde à chave privada do usuário")

    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    if cn != args.usuario:
        erro(f"o certificado pertence a '{cn}', e não a '{args.usuario}'")

    inter = x509.load_pem_x509_certificate((PKI / "intermediaria.pem").read_bytes())
    try:
        cert.verify_directly_issued_by(inter)
    except Exception:
        erro("o certificado não foi emitido pela AC intermediária do projeto")

    (pasta / "certificado.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[cliente] Certificado de {args.usuario} importado (serial {cert.serial_number:0{2 * ((cert.serial_number.bit_length() + 7) // 8)}X})",
          file=sys.stderr)


if __name__ == "__main__":
    main()

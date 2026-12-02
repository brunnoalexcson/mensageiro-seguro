"""Emite um certificado a partir de um CSR, assinado pela AC intermediária.

O CSR é lido da entrada padrão (ou de --csr) e o certificado é escrito na
saída padrão; mensagens vão para a saída de erro.

Uso:
    python emitir.py usuario <identificador> <email> < pedido.csr > cert.pem
    python emitir.py servidor                         < pedido.csr > cert.pem

Recusa CSR com assinatura inválida (prova de posse) e CSR que peça CA:TRUE.
"""
import argparse
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import pki
from _cli import executar


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tipo", choices=["usuario", "servidor"])
    parser.add_argument("identificador", nargs="?")
    parser.add_argument("email", nargs="?")
    parser.add_argument("--csr", help="arquivo do CSR (padrão: entrada padrão)")
    args = parser.parse_args()

    dados = open(args.csr, "rb").read() if args.csr else sys.stdin.buffer.read()
    try:
        csr = x509.load_pem_x509_csr(dados)
    except ValueError:
        raise pki.ErroAC("CSR recusado: formato inválido ou corrompido")

    cert = pki.emitir(csr, args.tipo, args.identificador, args.email)
    sys.stdout.buffer.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[AC] Emitido: {cert.subject.rfc4514_string()} | serial {pki.serial_hex(cert.serial_number)}",
          file=sys.stderr)


if __name__ == "__main__":
    executar(main)

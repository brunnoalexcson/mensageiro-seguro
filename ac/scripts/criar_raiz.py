"""Cria a AC raiz: chave ECDSA P-384 e certificado autoassinado de 10 anos.

Uso: python criar_raiz.py [--forcar]
"""
import argparse

import pki
from _cli import executar


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--forcar", action="store_true",
                        help="recria a raiz e apaga toda a PKI anterior")
    args = parser.parse_args()
    cert = pki.criar_raiz(args.forcar)
    print(f"[AC] Raiz criada: {cert.subject.rfc4514_string()}")
    print(f"[AC] Serial {pki.serial_hex(cert.serial_number)}, válida até {cert.not_valid_after_utc:%d/%m/%Y}")
    print(f"[AC] Certificado: {pki.RAIZ_CERT} | chave cifrada: {pki.RAIZ_KEY}")


if __name__ == "__main__":
    executar(main)

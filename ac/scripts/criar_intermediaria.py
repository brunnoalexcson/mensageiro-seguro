"""Cerimônia da raiz: emite a AC intermediária (P-256, CA:TRUE, pathlen:0)
e assina a LCR da raiz. Depois disso, a chave da raiz não é mais usada.

Uso: python criar_intermediaria.py
"""
import pki
from _cli import executar


def main() -> None:
    cert = pki.criar_intermediaria()
    print(f"[AC] Intermediária criada: {cert.subject.rfc4514_string()}")
    print(f"[AC] Emitida por: {cert.issuer.rfc4514_string()}")
    print(f"[AC] Cadeia publicada em {pki.CADEIA}")
    print(f"[AC] LCRs publicadas: {pki.RAIZ_LCR.name}, {pki.INTER_LCR.name}")
    print("[AC] A chave da raiz não será mais usada pelos scripts rotineiros.")


if __name__ == "__main__":
    executar(main)

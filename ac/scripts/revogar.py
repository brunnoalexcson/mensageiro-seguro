"""Revoga um certificado pelo número de série e gera uma nova LCR.

Uso: python revogar.py <serial> [--motivo desligamento]
O serial pode ser informado com ou sem ':' (como o openssl exibe).
"""
import argparse

import pki
from _cli import executar


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("--motivo", default="nao-especificado", choices=list(pki.MOTIVOS))
    args = parser.parse_args()
    registro = pki.revogar(args.serial, args.motivo)
    print(f"[AC] Revogado: {registro['cn']} | serial {registro['serial']} | motivo {registro['motivo']}")
    print(f"[AC] Nova LCR publicada em {pki.INTER_LCR}")
    print("[AC] Para o proxy aplicar a nova LCR: docker compose exec proxy nginx -s reload")


if __name__ == "__main__":
    executar(main)

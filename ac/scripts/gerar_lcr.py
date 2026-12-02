"""Gera novamente a LCR da intermediária (renovação periódica, antes de vencer).

Uso: python gerar_lcr.py
"""
import pki
from _cli import executar


def main() -> None:
    lcr = pki.gerar_lcr()
    print(f"[AC] LCR nº {pki.ler_indice()['numero_lcr']} gerada com {len(list(lcr))} revogação(ões); "
          f"próxima atualização até {lcr.next_update_utc:%d/%m/%Y}")
    print("[AC] Para o proxy aplicar a nova LCR: docker compose exec proxy nginx -s reload")


if __name__ == "__main__":
    executar(main)

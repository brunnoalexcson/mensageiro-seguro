"""Lista a base de certificados emitidos pela AC intermediária.

Uso: python listar.py
"""
import pki
from _cli import executar


def main() -> None:
    registros = pki.ler_indice()["certificados"]
    if not registros:
        print("[AC] Nenhum certificado emitido.")
        return
    print(f"{'SERIAL':<42} {'TIPO':<9} {'CN':<16} {'STATUS':<9} EXPIRA EM")
    for r in registros:
        print(f"{r['serial']:<42} {r['tipo']:<9} {r['cn']:<16} {r['status']:<9} {r['expira_em'][:10]}")


if __name__ == "__main__":
    executar(main)

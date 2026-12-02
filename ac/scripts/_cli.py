"""Tratamento uniforme de erros para os scripts de linha de comando da AC."""
import sys

from pki import ErroAC


def executar(funcao) -> None:
    try:
        funcao()
    except ErroAC as erro:
        print(f"[AC] ERRO: {erro}", file=sys.stderr)
        sys.exit(1)

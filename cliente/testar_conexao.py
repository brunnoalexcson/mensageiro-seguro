"""Testa a conexão mTLS com o proxy, identificando-se como <usuario>.

Uso: python testar_conexao.py <usuario> [caminho]   (padrão: /eu)
Equivale a: python mensageiro.py -u <usuario> conexao [caminho]
"""
import sys

import mensageiro

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    argumentos = ["-u", sys.argv[1], "conexao"] + sys.argv[2:3]
    sys.exit(mensageiro.main(argumentos))

"""Testa a conexão mTLS com o proxy, identificando-se como <usuario>.

Uso: python testar_conexao.py <usuario> [caminho]   (padrão: /eu)
"""
import re
import ssl
import sys

import requests

import rede


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    usuario = sys.argv[1]
    caminho = sys.argv[2] if len(sys.argv) > 2 else "/eu"
    try:
        resposta = rede.sessao(usuario).get(rede.URL_BASE + caminho, timeout=10)
    except (FileNotFoundError, ssl.SSLError):
        sys.exit(f"[cliente] ERRO: não foi possível carregar o certificado ou a chave de {usuario}")
    except RuntimeError as erro:
        sys.exit(f"[cliente] ERRO: {erro}")
    except requests.exceptions.SSLError as erro:
        sys.exit(f"[cliente] ERRO TLS: {erro}")
    except requests.exceptions.ConnectionError:
        sys.exit(f"[cliente] ERRO: proxy inacessível em {rede.URL_BASE}")
    corpo = resposta.text.strip()
    titulo = re.search(r"<title>(.*?)</title>", corpo)   # páginas de erro do nginx
    print(f"[cliente] {usuario} -> {caminho}: HTTP {resposta.status_code} "
          f"{titulo.group(1) if titulo else corpo}")


if __name__ == "__main__":
    main()

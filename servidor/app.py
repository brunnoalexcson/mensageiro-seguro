"""Servidor de aplicação do Mensageiro Seguro.

Fica atrás do proxy (nginx), que termina o TLS e valida o certificado do
cliente. O servidor confia na identidade repassada pelo proxy somente quando:
  1) a requisição veio de fato do contêiner do proxy; e
  2) o cabeçalho X-SSL-Client-Verify é SUCCESS.
"""
import logging
import re
import socket

from flask import Flask, g, jsonify, request

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="[servidor] %(message)s")
log = logging.getLogger(__name__)

PADRAO_CN = re.compile(r"(?:^|,)CN=([^,]+)")


def ips_do_proxy() -> set[str]:
    try:
        return set(socket.gethostbyname_ex("proxy")[2])
    except OSError:
        return set()


def recusar(motivo: str):
    log.warning("recusado (%s): %s %s de %s", motivo, request.method, request.path, request.remote_addr)
    return jsonify(erro=motivo), 403


@app.before_request
def exigir_mtls():
    # Defesa em profundidade: outro contêiner da rede (ex.: Eva no cliente)
    # poderia enviar cabeçalhos forjados direto ao servidor, sem passar pelo proxy.
    if request.remote_addr not in ips_do_proxy():
        return recusar("acesso permitido somente através do proxy")
    if request.headers.get("X-SSL-Client-Verify") != "SUCCESS":
        return recusar("certificado de cliente não verificado")
    encontrado = PADRAO_CN.search(request.headers.get("X-SSL-Client-S-DN", ""))
    if not encontrado:
        return recusar("identidade do cliente ausente")
    g.usuario = encontrado.group(1)
    g.serial = request.headers.get("X-SSL-Client-Serial", "")


@app.get("/saude")
def saude():
    return jsonify(status="ok")


@app.get("/eu")
def eu():
    """Mostra a identidade que o servidor recebeu do proxy."""
    return jsonify(usuario=g.usuario, serial=g.serial)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

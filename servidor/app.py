"""Servidor de aplicação do Mensageiro Seguro.

Fica atrás do proxy (nginx), que termina o TLS e valida o certificado do
cliente. O servidor confia na identidade repassada pelo proxy somente quando:
  1) a requisição veio de fato do contêiner do proxy; e
  2) o cabeçalho X-SSL-Client-Verify é SUCCESS.

O servidor guarda apenas dados públicos (diretório de chaves) ou cifrados
(envelopes, a partir da Etapa 5). Ele não possui nenhuma chave capaz de
decifrar ou assinar mensagens.
"""
import base64
import json
import logging
import os
import re
import socket
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import NameOID
from flask import Flask, g, jsonify, request

app = Flask(__name__)
app.json.ensure_ascii = False
logging.basicConfig(level=logging.INFO, format="[servidor] %(message)s")
log = logging.getLogger(__name__)

PROTOCOLO = "mensageiro-v1"
DADOS = Path(os.environ.get("SERVIDOR_DADOS", "/dados"))
DIRETORIO = DADOS / "diretorio"
CAIXAS = DADOS / "caixas"
PADRAO_ID = re.compile(r"^[0-9a-f]{32}$")
PADRAO_CN = re.compile(r"(?:^|,)CN=([^,]+)")
PADRAO_USUARIO = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")


# ------------------------------------------------------------ autenticação

def ips_do_proxy() -> set[str]:
    try:
        return set(socket.gethostbyname_ex("proxy")[2])
    except OSError:
        return set()


def recusar(motivo: str, codigo: int = 403):
    log.warning("recusado (%s): %s %s de %s", motivo, request.method, request.path, request.remote_addr)
    return jsonify(erro=motivo), codigo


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


# --------------------------------------------------------------- utilidades

def canonico(objeto) -> bytes:
    return json.dumps(objeto, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def gravar_json(caminho: Path, objeto) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    temporario = caminho.with_suffix(".tmp")
    temporario.write_text(json.dumps(objeto, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporario, caminho)


class PacoteInvalido(Exception):
    pass


def conferir_pacote(envelope: dict) -> dict:
    """Confere o pacote publicado contra a identidade do mTLS.

    - o identificador do pacote é o nome comum do certificado do mTLS;
    - o certificado dentro do pacote é o mesmo apresentado no mTLS (serial);
    - as chaves estão vinculadas ao certificado e o pacote está assinado.
    """
    try:
        pacote = envelope["pacote"]
        usuario = pacote["usuario"]
        cert = x509.load_pem_x509_certificate(pacote["certificado"].encode("ascii"))
        ed_pub = base64.b64decode(pacote["ed25519"], validate=True)
        x_pub = base64.b64decode(pacote["x25519"], validate=True)
        vinculo = base64.b64decode(pacote["vinculo"], validate=True)
        assinatura = base64.b64decode(envelope["assinatura"], validate=True)
        chave_ed = Ed25519PublicKey.from_public_bytes(ed_pub)
    except (KeyError, TypeError, ValueError):
        raise PacoteInvalido("pacote de chaves malformado")

    if usuario != g.usuario:
        raise PacoteInvalido(
            f"o identificador do pacote ('{usuario}') difere do certificado apresentado ('{g.usuario}')")
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    try:
        mesmo_serial = int(g.serial, 16) == cert.serial_number
    except ValueError:
        mesmo_serial = False
    if not cn or cn[0].value != g.usuario or not mesmo_serial:
        raise PacoteInvalido("o certificado do pacote não é o certificado usado na conexão")
    try:
        cert.public_key().verify(vinculo, f"{PROTOCOLO}|vinculo|{usuario}|".encode() + ed_pub + x_pub,
                                 ec.ECDSA(hashes.SHA256()))
        chave_ed.verify(assinatura, f"{PROTOCOLO}|pacote|".encode() + canonico(pacote))
    except (InvalidSignature, TypeError):
        raise PacoteInvalido("assinatura ou vínculo do pacote inválidos")
    return pacote


# ------------------------------------------------------------------- rotas

@app.get("/saude")
def saude():
    return jsonify(status="ok")


@app.get("/eu")
def eu():
    """Mostra a identidade que o servidor recebeu do proxy."""
    return jsonify(usuario=g.usuario, serial=g.serial)


@app.post("/chaves")
def publicar_chaves():
    envelope = request.get_json(silent=True)
    if not isinstance(envelope, dict):
        return recusar("corpo JSON ausente", 400)
    try:
        pacote = conferir_pacote(envelope)
    except PacoteInvalido as erro:
        return recusar(str(erro))
    gravar_json(DIRETORIO / f"{pacote['usuario']}.json", envelope)
    log.info("pacote de chaves publicado por %s", g.usuario)
    return jsonify(mensagem=f"pacote de {pacote['usuario']} publicado"), 201


@app.get("/chaves")
def listar_chaves():
    usuarios = []
    for arquivo in sorted(DIRETORIO.glob("*.json")):
        pacote = json.loads(arquivo.read_text(encoding="utf-8")).get("pacote", {})
        usuarios.append({"usuario": arquivo.stem, "publicado_em": pacote.get("publicado_em", "?")})
    return jsonify(usuarios=usuarios)


@app.get("/chaves/<usuario>")
def obter_chaves(usuario: str):
    if not PADRAO_USUARIO.match(usuario):
        return recusar("identificador inválido", 400)
    arquivo = DIRETORIO / f"{usuario}.json"
    if not arquivo.exists():
        return jsonify(erro=f"{usuario} não publicou chaves"), 404
    return app.response_class(arquivo.read_text(encoding="utf-8"), mimetype="application/json")


# ---------------------------------------------------------------- mensagens
#
# O servidor apenas guarda e entrega envelopes. Ele lê o cabeçalho (endereço),
# mas não tem chave para abrir o conteúdo nem para forjar a assinatura.

def conferir_envelope(envelope) -> dict:
    try:
        cabecalho = envelope["cabecalho"]
        for campo in ("nonce", "cifrado", "assinatura"):
            base64.b64decode(envelope[campo], validate=True)
        remetente, destinatario, ident = cabecalho["de"], cabecalho["para"], cabecalho["id"]
    except (KeyError, TypeError, ValueError):
        raise PacoteInvalido("envelope malformado")
    if remetente != g.usuario:
        raise PacoteInvalido(
            f"o remetente do cabeçalho ('{remetente}') difere do certificado apresentado ('{g.usuario}')")
    if not isinstance(destinatario, str) or not PADRAO_USUARIO.match(destinatario):
        raise PacoteInvalido("destinatário inválido")
    if not isinstance(ident, str) or not PADRAO_ID.match(ident):
        raise PacoteInvalido("identificador da mensagem inválido")
    return cabecalho


@app.post("/mensagens")
def receber_envelope():
    envelope = request.get_json(silent=True)
    if not isinstance(envelope, dict):
        return recusar("corpo JSON ausente", 400)
    try:
        cabecalho = conferir_envelope(envelope)
    except PacoteInvalido as erro:
        return recusar(str(erro))
    destino = CAIXAS / cabecalho["para"] / f"{cabecalho['id']}.json"
    if destino.exists():
        return recusar("identificador de mensagem já utilizado", 409)
    gravar_json(destino, envelope)
    log.info("envelope %s: %s -> %s", cabecalho["id"], cabecalho["de"], cabecalho["para"])
    return jsonify(mensagem=f"envelope entregue à caixa de {cabecalho['para']}", id=cabecalho["id"]), 201


@app.get("/mensagens")
def listar_envelopes():
    """Envelopes pendentes na caixa de quem está conectado."""
    caixa = CAIXAS / g.usuario
    arquivos = sorted(caixa.glob("*.json"), key=lambda a: a.stat().st_mtime) if caixa.exists() else []
    envelopes = []
    for arquivo in arquivos:
        try:
            envelope = json.loads(arquivo.read_text(encoding="utf-8"))
        except ValueError:
            envelope = None        # arquivo corrompido: o cliente descarta como malformado
        envelopes.append({"id": arquivo.stem, "envelope": envelope})
    return jsonify(envelopes=envelopes)


@app.delete("/mensagens/<ident>")
def confirmar_recebimento(ident: str):
    """Remove da caixa de quem está conectado um envelope já processado."""
    if not PADRAO_ID.match(ident):
        return recusar("identificador inválido", 400)
    arquivo = CAIXAS / g.usuario / f"{ident}.json"
    if not arquivo.exists():
        return jsonify(erro="envelope não encontrado"), 404
    arquivo.unlink()
    return jsonify(mensagem="recebimento confirmado")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

"""Conexão HTTPS com autenticação mútua (mTLS) entre o cliente e o proxy.

- Confia SOMENTE na AC raiz do projeto (/pki/raiz.pem), não nas ACs do sistema.
- Exige TLS 1.3.
- Apresenta o certificado do usuário; a chave privada continua cifrada em
  disco e é aberta em memória com a senha do usuário.
"""
import os
import ssl
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter

URL_BASE = os.environ.get("MENSAGEIRO_URL", "https://mensageiro.lab:8443")
RAIZ = Path("/pki/raiz.pem")
DADOS = Path("/dados")


class AdaptadorTLS(HTTPAdapter):
    """Faz o requests usar um SSLContext próprio (necessário para chave cifrada)."""

    def __init__(self, contexto: ssl.SSLContext, **kwargs):
        self._contexto = contexto
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self._contexto
        return super().init_poolmanager(*args, **kwargs)


def senha_do_usuario(usuario: str) -> str:
    senha = os.environ.get(f"SENHA_{usuario.upper()}")
    if not senha:
        raise RuntimeError(f"variável SENHA_{usuario.upper()} não definida (conferir o .env)")
    return senha


def contexto_tls(usuario: str, senha: str) -> ssl.SSLContext:
    contexto = ssl.create_default_context(cafile=str(RAIZ))
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    pasta = DADOS / usuario
    contexto.load_cert_chain(pasta / "certificado.pem", pasta / "certificado.key", password=senha)
    return contexto


def sessao(usuario: str, senha: str | None = None) -> requests.Session:
    """Sessão HTTP que se identifica como <usuario> no mTLS."""
    contexto = contexto_tls(usuario, senha or senha_do_usuario(usuario))
    s = requests.Session()
    s.mount("https://", AdaptadorTLS(contexto))
    s.verify = str(RAIZ)
    return s

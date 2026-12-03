"""Conexão HTTPS com autenticação mútua (mTLS) entre o cliente e o proxy.

- Confia SOMENTE na AC raiz do projeto (/pki/raiz.pem), não nas ACs do sistema.
- Exige TLS 1.3.
- Apresenta o certificado do usuário. A chave privada vem do cofre (Etapa 4):
  como o módulo ssl só lê chaves de arquivo, ela é exportada por um instante
  para um arquivo temporário em memória (/dev/shm), cifrado com uma senha
  aleatória de uso único, e apagada logo após o carregamento.
"""
import os
import secrets
import ssl
import tempfile
from pathlib import Path

import requests
from cryptography.hazmat.primitives import serialization
from requests.adapters import HTTPAdapter

URL_BASE = os.environ.get("MENSAGEIRO_URL", "https://mensageiro.lab:8443")
RAIZ = Path(os.environ.get("MENSAGEIRO_PKI", "/pki")) / "raiz.pem"


class AdaptadorTLS(HTTPAdapter):
    """Faz o requests usar um SSLContext próprio."""

    def __init__(self, contexto: ssl.SSLContext, **kwargs):
        self._contexto = contexto
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self._contexto
        return super().init_poolmanager(*args, **kwargs)


def contexto_tls(caminho_certificado: Path, chave_privada) -> ssl.SSLContext:
    contexto = ssl.create_default_context(cafile=str(RAIZ))
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    senha_temporaria = secrets.token_bytes(32)
    pem = chave_privada.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(senha_temporaria))
    pasta = "/dev/shm" if os.path.isdir("/dev/shm") else None
    with tempfile.NamedTemporaryFile(dir=pasta, suffix=".key") as temporario:  # modo 0600
        temporario.write(pem)
        temporario.flush()
        contexto.load_cert_chain(str(caminho_certificado), temporario.name, password=senha_temporaria)
    return contexto


def sessao(caminho_certificado: Path, chave_privada) -> requests.Session:
    """Sessão HTTP que se identifica pelo certificado informado no mTLS."""
    s = requests.Session()
    s.mount("https://", AdaptadorTLS(contexto_tls(caminho_certificado, chave_privada)))
    s.verify = str(RAIZ)
    return s

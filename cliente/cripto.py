"""Funções criptográficas do cliente do Mensageiro Seguro.

Todas as primitivas vêm da biblioteca `cryptography`; aqui elas são apenas
combinadas. Nada de algoritmo implementado à mão.

Conteúdo:
    - Cofre: arquivo único com as chaves privadas do usuário, cifrado com
      AES-256-GCM sob uma chave derivada da senha por scrypt.
    - Pacote de chaves públicas: montagem, assinatura e validação.
    - Validação de certificados: cadeia até a raiz do projeto, validade e LCR.
"""
import base64
import datetime as dt
import hashlib
import json
import os
import re
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROTOCOLO = "mensageiro-v1"
DADOS = Path(os.environ.get("MENSAGEIRO_DADOS", "/dados"))
PKI = Path(os.environ.get("MENSAGEIRO_PKI", "/pki"))
PADRAO_USUARIO = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")

# Parâmetros do scrypt exigidos pelo enunciado (n = 2^15, r = 8, p = 1).
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
VERSAO_COFRE = b"\x01"


class ErroMensageiro(Exception):
    """Erro exibido ao usuário."""


class ErroValidacao(ErroMensageiro):
    """Falha ao validar certificado ou pacote de outra pessoa."""


# ------------------------------------------------------------- utilidades

def b64e(dados: bytes) -> str:
    return base64.b64encode(dados).decode("ascii")


def b64d(texto: str) -> bytes:
    return base64.b64decode(texto, validate=True)


def canonico(objeto) -> bytes:
    """Serialização determinística: a mesma estrutura gera sempre os mesmos bytes."""
    return json.dumps(objeto, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def agora() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def pasta_usuario(usuario: str) -> Path:
    if not PADRAO_USUARIO.match(usuario):
        raise ErroMensageiro(f"identificador de usuário inválido: {usuario!r}")
    return DADOS / usuario


def _publica_raw(chave) -> bytes:
    return chave.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def impressao_digital(ed25519_pub: bytes, x25519_pub: bytes) -> str:
    """SHA-256 das duas chaves públicas, usada na fixação de chaves (Etapa 5)."""
    return hashlib.sha256(ed25519_pub + x25519_pub).hexdigest()


# ------------------------------------------------------------------ cofre

class Cofre:
    """Arquivo único com as chaves privadas do usuário.

    Formato binário (nenhum trecho legível):
        versão (1 byte) || sal (16 bytes) || nonce (12 bytes) || AES-256-GCM(conteúdo)

    - chave AES = scrypt(senha, sal, n=2^15, r=8, p=1), 32 bytes;
    - AAD = identificador do usuário: um cofre copiado para outro usuário não abre;
    - a cada gravação, sal e nonce novos.
    """

    NOME = "chaves.cofre"

    def __init__(self, usuario: str, senha: bytes, conteudo: dict):
        self.usuario = usuario
        self._senha = senha
        self.conteudo = conteudo

    @staticmethod
    def caminho(usuario: str) -> Path:
        return pasta_usuario(usuario) / Cofre.NOME

    @staticmethod
    def _derivar(senha: bytes, sal: bytes) -> bytes:
        return Scrypt(salt=sal, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(senha)

    @classmethod
    def existe(cls, usuario: str) -> bool:
        return cls.caminho(usuario).exists()

    @classmethod
    def abrir(cls, usuario: str, senha: bytes) -> "Cofre":
        try:
            dados = cls.caminho(usuario).read_bytes()
            if dados[:1] != VERSAO_COFRE or len(dados) < 1 + 16 + 12 + 16:
                raise ValueError
            sal, nonce, cifrado = dados[1:17], dados[17:29], dados[29:]
            claro = AESGCM(cls._derivar(senha, sal)).decrypt(nonce, cifrado, usuario.encode())
            return cls(usuario, senha, json.loads(claro))
        except (OSError, ValueError, InvalidTag, ErroMensageiro):
            # Mensagem única: não revela se o arquivo existe nem qual etapa falhou.
            raise ErroMensageiro("não foi possível abrir as chaves: usuário ou senha incorretos")

    def salvar(self) -> None:
        sal, nonce = os.urandom(16), os.urandom(12)
        cifrado = AESGCM(self._derivar(self._senha, sal)).encrypt(
            nonce, canonico(self.conteudo), self.usuario.encode())
        caminho = self.caminho(self.usuario)
        temporario = caminho.with_suffix(".tmp")
        fd = os.open(temporario, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as arquivo:
            arquivo.write(VERSAO_COFRE + sal + nonce + cifrado)
        os.replace(temporario, caminho)       # gravação atômica

    # Chaves privadas guardadas no cofre ------------------------------------
    @property
    def chave_certificado(self) -> ec.EllipticCurvePrivateKey:
        return serialization.load_der_private_key(b64d(self.conteudo["chaves"]["certificado"]), None)

    @property
    def chave_assinatura(self) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(b64d(self.conteudo["chaves"]["ed25519"]))

    @property
    def chave_troca(self) -> X25519PrivateKey:
        return X25519PrivateKey.from_private_bytes(b64d(self.conteudo["chaves"]["x25519"]))


def gerar_chaves() -> dict:
    """Três pares: P-256 (certificado/mTLS), Ed25519 (assinatura), X25519 (troca)."""
    certificado = ec.generate_private_key(ec.SECP256R1())
    assinatura = Ed25519PrivateKey.generate()
    troca = X25519PrivateKey.generate()
    return {
        "certificado": b64e(certificado.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),       # protegida pelo cofre, não em claro no disco
        "ed25519": b64e(assinatura.private_bytes_raw()),
        "x25519": b64e(troca.private_bytes_raw()),
    }


def criar_csr(usuario: str, email: str, chave: ec.EllipticCurvePrivateKey) -> bytes:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, usuario)]))
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
        .sign(chave, hashes.SHA256())             # assinatura do CSR = prova de posse
    )
    return csr.public_bytes(serialization.Encoding.PEM)


# ------------------------------------------------- validação de certificado

def _carregar_lcrs() -> list[x509.CertificateRevocationList]:
    texto = (PKI / "lcrs.pem").read_bytes()
    blocos = re.findall(rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----", texto, re.S)
    return [x509.load_pem_x509_crl(bloco) for bloco in blocos]


def _checar_lcr(cert: x509.Certificate, emissor: x509.Certificate,
                lcrs: list[x509.CertificateRevocationList]) -> None:
    for lcr in lcrs:
        if lcr.issuer != emissor.subject:
            continue
        if not lcr.is_signature_valid(emissor.public_key()):
            raise ErroValidacao("LCR com assinatura inválida")
        if lcr.next_update_utc and lcr.next_update_utc < agora():
            raise ErroValidacao("LCR vencida; não é possível confirmar a revogação")
        if lcr.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            raise ErroValidacao("certificado revogado")
        return
    raise ErroValidacao("LCR do emissor não encontrada")


def _checar_validade(cert: x509.Certificate) -> None:
    if not (cert.not_valid_before_utc <= agora() <= cert.not_valid_after_utc):
        raise ErroValidacao("certificado fora do período de validade")


def validar_certificado(cert: x509.Certificate, usuario: str) -> None:
    """Cadeia até a raiz do projeto, validade, LCR, uso (clientAuth) e nome comum."""
    try:
        raiz = x509.load_pem_x509_certificate((PKI / "raiz.pem").read_bytes())
        inter = x509.load_pem_x509_certificate((PKI / "intermediaria.pem").read_bytes())
        lcrs = _carregar_lcrs()
    except (OSError, ValueError):
        raise ErroValidacao("material público da AC indisponível em /pki")
    try:
        inter.verify_directly_issued_by(raiz)
        cert.verify_directly_issued_by(inter)
    except (InvalidSignature, ValueError, TypeError):
        raise ErroValidacao("certificado não emitido pela AC do projeto")
    for item in (inter, cert):
        _checar_validade(item)
    _checar_lcr(inter, raiz, lcrs)
    _checar_lcr(cert, inter, lcrs)

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        raise ErroValidacao("certificado sem as extensões obrigatórias")
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku or bc.ca:
        raise ErroValidacao("certificado não é de usuário")
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn or cn[0].value != usuario:
        raise ErroValidacao(f"certificado pertence a outro usuário, e não a '{usuario}'")


# ------------------------------------------------ pacote de chaves públicas

def _dados_vinculo(usuario: str, ed_pub: bytes, x_pub: bytes) -> bytes:
    return f"{PROTOCOLO}|vinculo|{usuario}|".encode() + ed_pub + x_pub


def montar_pacote(cofre: Cofre, cert_pem: bytes) -> dict:
    """Pacote JSON assinado com Ed25519; as chaves são vinculadas ao certificado.

    vinculo    = ECDSA(chave do certificado, protocolo|vinculo|usuario|ed25519_pub|x25519_pub)
    assinatura = Ed25519(protocolo|pacote|JSON canônico do pacote)
    """
    ed_priv, x_priv = cofre.chave_assinatura, cofre.chave_troca
    ed_pub, x_pub = _publica_raw(ed_priv.public_key()), _publica_raw(x_priv.public_key())
    vinculo = cofre.chave_certificado.sign(
        _dados_vinculo(cofre.usuario, ed_pub, x_pub), ec.ECDSA(hashes.SHA256()))
    pacote = {
        "versao": 1,
        "usuario": cofre.usuario,
        "ed25519": b64e(ed_pub),
        "x25519": b64e(x_pub),
        "certificado": cert_pem.decode("ascii"),
        "publicado_em": agora().isoformat(timespec="seconds"),
        "vinculo": b64e(vinculo),
    }
    assinatura = ed_priv.sign(f"{PROTOCOLO}|pacote|".encode() + canonico(pacote))
    return {"pacote": pacote, "assinatura": b64e(assinatura)}


def validar_pacote(envelope: dict, usuario: str) -> dict:
    """Valida o pacote de <usuario> sem confiar no servidor.

    Retorna as chaves públicas prontas para uso e a impressão digital.
    """
    try:
        pacote = envelope["pacote"]
        if pacote["usuario"] != usuario:
            raise ErroValidacao(f"o pacote pertence a '{pacote['usuario']}', e não a '{usuario}'")
        cert = x509.load_pem_x509_certificate(pacote["certificado"].encode("ascii"))
        ed_pub, x_pub = b64d(pacote["ed25519"]), b64d(pacote["x25519"])
        chave_ed = Ed25519PublicKey.from_public_bytes(ed_pub)
        chave_x = X25519PublicKey.from_public_bytes(x_pub)
        vinculo, assinatura = b64d(pacote["vinculo"]), b64d(envelope["assinatura"])
    except ErroValidacao:
        raise
    except (KeyError, TypeError, ValueError):
        raise ErroValidacao("pacote de chaves malformado")

    validar_certificado(cert, usuario)
    try:
        cert.public_key().verify(vinculo, _dados_vinculo(usuario, ed_pub, x_pub),
                                 ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, TypeError):
        raise ErroValidacao("as chaves do pacote não estão vinculadas ao certificado")
    try:
        chave_ed.verify(assinatura, f"{PROTOCOLO}|pacote|".encode() + canonico(pacote))
    except InvalidSignature:
        raise ErroValidacao("assinatura do pacote inválida")

    return {
        "usuario": usuario,
        "ed25519": chave_ed,
        "x25519": chave_x,
        "certificado": cert,
        "impressao_digital": impressao_digital(ed_pub, x_pub),
        "publicado_em": pacote["publicado_em"],
    }

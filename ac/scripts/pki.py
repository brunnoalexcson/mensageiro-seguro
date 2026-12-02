"""Funções comuns da Autoridade Certificadora (AC) do Mensageiro Seguro.

Organização dos dados (volume dados_ac, montado em /ac):

    /ac/privado/     chaves privadas da raiz e da intermediária (cifradas com senha)
    /ac/publico/     material público: certificados das ACs, cadeia e LCRs
                     (volume pki_publica, compartilhado com cliente e proxy)
    /ac/emitidos/    cópia de cada certificado emitido, nomeado pelo número de série
    /ac/servidor/    chave e certificado do servidor (volume certs_proxy, lido pelo proxy)
    /ac/indice.json  base de certificados emitidos e revogados

Regra de uso das chaves:
    - a chave da RAIZ só é carregada em criar_intermediaria() (cerimônia da raiz);
    - emissão, revogação e LCR rotineiras usam somente a chave da INTERMEDIÁRIA.
"""
import datetime as dt
import json
import os
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MATRICULA = "2024.1.0028.0240-5"
ORGANIZACAO = "Rede Cerrado Saude"

BASE = Path(os.environ.get("AC_DIR", "/ac"))
PRIVADO = BASE / "privado"
PUBLICO = BASE / "publico"
EMITIDOS = BASE / "emitidos"
SERVIDOR = BASE / "servidor"
INDICE = BASE / "indice.json"

RAIZ_KEY = PRIVADO / "raiz.key"
INTER_KEY = PRIVADO / "intermediaria.key"
RAIZ_CERT = PUBLICO / "raiz.pem"
INTER_CERT = PUBLICO / "intermediaria.pem"
CADEIA = PUBLICO / "cadeia.pem"              # intermediária + raiz
RAIZ_LCR = PUBLICO / "raiz.crl.pem"
INTER_LCR = PUBLICO / "intermediaria.crl.pem"
LCRS = PUBLICO / "lcrs.pem"                  # raiz + intermediária, usado pelo proxy (ssl_crl)

VALIDADE_RAIZ = 3650          # 10 anos
VALIDADE_INTER = 1825         # 5 anos
VALIDADE_SERVIDOR = 90
VALIDADE_USUARIO = 365
VALIDADE_LCR_RAIZ = 365       # a raiz só assina LCR na cerimônia
VALIDADE_LCR_INTER = 30       # renovar com gerar_lcr.py antes de vencer

SERVIDOR_DNS = "mensageiro.lab"
PADRAO_USUARIO = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
PADRAO_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ErroAC(Exception):
    """Erro de negócio da AC: a mensagem é exibida ao operador."""


# ---------------------------------------------------------------- utilidades

def agora() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def senha(variavel: str) -> bytes:
    valor = os.environ.get(variavel)
    if not valor:
        raise ErroAC(f"variável de ambiente {variavel} não definida (conferir o arquivo .env)")
    return valor.encode()


def escrever(caminho: Path, dados: bytes, privado: bool = False) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if privado else 0o644)
    with os.fdopen(fd, "wb") as arquivo:
        arquivo.write(dados)


def salvar_chave(chave, caminho: Path, variavel: str) -> None:
    """Grava a chave privada em PKCS#8 cifrado com a senha da variável de ambiente."""
    pem = chave.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(senha(variavel)),
    )
    escrever(caminho, pem, privado=True)


def carregar_chave(caminho: Path, variavel: str):
    if not caminho.exists():
        raise ErroAC(f"chave não encontrada: {caminho}")
    try:
        return serialization.load_pem_private_key(caminho.read_bytes(), senha(variavel))
    except (ValueError, TypeError):
        raise ErroAC(f"não foi possível abrir {caminho.name}: senha incorreta ({variavel})")


def salvar_cert(cert: x509.Certificate, caminho: Path) -> None:
    escrever(caminho, cert.public_bytes(serialization.Encoding.PEM))


def carregar_cert(caminho: Path) -> x509.Certificate:
    if not caminho.exists():
        raise ErroAC(f"certificado não encontrado: {caminho}")
    return x509.load_pem_x509_certificate(caminho.read_bytes())


def nome(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZACAO),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def serial_hex(numero: int) -> str:
    texto = format(numero, "X")
    return texto if len(texto) % 2 == 0 else "0" + texto


def normalizar_serial(texto: str) -> str:
    """Aceita o serial com ou sem ':' (como o openssl exibe) e em qualquer caixa."""
    limpo = texto.replace(":", "").strip().upper()
    if not re.fullmatch(r"[0-9A-F]+", limpo):
        raise ErroAC(f"número de série inválido: {texto}")
    return serial_hex(int(limpo, 16))


def ler_indice() -> dict:
    if not INDICE.exists():
        return {"numero_lcr": 0, "certificados": []}
    return json.loads(INDICE.read_text(encoding="utf-8"))


def salvar_indice(indice: dict) -> None:
    escrever(INDICE, json.dumps(indice, indent=2, ensure_ascii=False).encode())


def _ku(cert_sign: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not cert_sign, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=cert_sign,
        crl_sign=cert_sign, encipher_only=False, decipher_only=False,
    )


# ------------------------------------------------------- cerimônia da raiz

def criar_raiz(forcar: bool = False) -> x509.Certificate:
    if RAIZ_CERT.exists() and not forcar:
        raise ErroAC("a AC raiz já existe (use --forcar para recriar TODA a PKI)")
    chave = ec.generate_private_key(ec.SECP384R1())
    sujeito = nome(f"AC Raiz Mensageiro {MATRICULA}")
    inicio = agora() - dt.timedelta(minutes=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujeito)
        .issuer_name(sujeito)                       # autoassinado
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(inicio)
        .not_valid_after(inicio + dt.timedelta(days=VALIDADE_RAIZ))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_ku(cert_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(chave.public_key()), critical=False)
        .sign(chave, hashes.SHA384())
    )
    salvar_chave(chave, RAIZ_KEY, "SENHA_RAIZ")
    salvar_cert(cert, RAIZ_CERT)
    if forcar:  # PKI nova: a base antiga deixa de valer
        for arquivo in (INTER_KEY, INTER_CERT, CADEIA, RAIZ_LCR, INTER_LCR, LCRS, INDICE):
            arquivo.unlink(missing_ok=True)
        for pasta in (EMITIDOS, SERVIDOR):
            if pasta.exists():
                for arquivo in pasta.iterdir():
                    arquivo.unlink()
    return cert


def criar_intermediaria() -> x509.Certificate:
    """Único uso da chave da raiz: emitir a intermediária e assinar a LCR da raiz."""
    if INTER_CERT.exists():
        raise ErroAC("a AC intermediária já existe")
    chave_raiz = carregar_chave(RAIZ_KEY, "SENHA_RAIZ")
    cert_raiz = carregar_cert(RAIZ_CERT)
    chave = ec.generate_private_key(ec.SECP256R1())
    inicio = agora() - dt.timedelta(minutes=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(nome(f"AC Intermediaria Mensageiro {MATRICULA}"))
        .issuer_name(cert_raiz.subject)
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(inicio)
        .not_valid_after(inicio + dt.timedelta(days=VALIDADE_INTER))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_ku(cert_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(chave.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(cert_raiz.public_key()), critical=False)
        .sign(chave_raiz, hashes.SHA384())
    )
    salvar_chave(chave, INTER_KEY, "SENHA_INTERMEDIARIA")
    salvar_cert(cert, INTER_CERT)
    escrever(CADEIA, cert.public_bytes(serialization.Encoding.PEM)
             + cert_raiz.public_bytes(serialization.Encoding.PEM))

    # LCR da raiz (vazia): o proxy exige uma LCR para cada nível da cadeia.
    lcr_raiz = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert_raiz.subject)
        .last_update(agora())
        .next_update(agora() + dt.timedelta(days=VALIDADE_LCR_RAIZ))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(cert_raiz.public_key()), critical=False)
        .sign(chave_raiz, hashes.SHA384())
    )
    escrever(RAIZ_LCR, lcr_raiz.public_bytes(serialization.Encoding.PEM))
    del chave_raiz  # a partir daqui, nenhum script rotineiro usa a raiz

    salvar_indice({"numero_lcr": 0, "certificados": []})
    gerar_lcr()
    return cert


# ------------------------------------------------- operações rotineiras

def validar_csr(csr: x509.CertificateSigningRequest) -> None:
    # 1) Prova de posse: o CSR é assinado com a chave privada correspondente.
    if not csr.is_signature_valid:
        raise ErroAC("CSR recusado: assinatura inválida (falha na prova de posse)")
    # 2) Tipo de chave aceito para certificados finais.
    chave = csr.public_key()
    if not (isinstance(chave, ec.EllipticCurvePublicKey) and isinstance(chave.curve, ec.SECP256R1)):
        raise ErroAC("CSR recusado: a chave deve ser ECDSA P-256")
    # 3) Um certificado final jamais pode ser AC.
    try:
        bc = csr.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            raise ErroAC("CSR recusado: pede CA:TRUE")
    except x509.ExtensionNotFound:
        pass


def _cn(csr: x509.CertificateSigningRequest) -> str:
    atributos = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return atributos[0].value if atributos else ""


def emitir(csr: x509.CertificateSigningRequest, tipo: str,
           identificador: str | None = None, email: str | None = None) -> x509.Certificate:
    """Emite um certificado final a partir de um CSR, assinado pela intermediária.

    A AC não copia extensões do CSR: o perfil (EKU, SAN, validade) é decidido aqui.
    Do CSR aproveita-se apenas a chave pública, depois de validada.
    """
    validar_csr(csr)

    if tipo == "servidor":
        cn, dias = SERVIDOR_DNS, VALIDADE_SERVIDOR
        san = x509.SubjectAlternativeName([x509.DNSName(SERVIDOR_DNS)])
        eku = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH])
    elif tipo == "usuario":
        if not identificador or not PADRAO_USUARIO.match(identificador):
            raise ErroAC("identificador de usuário inválido (use minúsculas, ex.: alice)")
        if not email or not PADRAO_EMAIL.match(email):
            raise ErroAC("endereço de e-mail inválido")
        if _cn(csr) != identificador:
            raise ErroAC(f"CSR recusado: nome comum '{_cn(csr)}' difere do usuário '{identificador}'")
        cn, dias = identificador, VALIDADE_USUARIO
        san = x509.SubjectAlternativeName([x509.RFC822Name(email)])
        eku = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])
    else:
        raise ErroAC(f"tipo de certificado desconhecido: {tipo}")

    chave_inter = carregar_chave(INTER_KEY, "SENHA_INTERMEDIARIA")
    cert_inter = carregar_cert(INTER_CERT)
    inicio = agora() - dt.timedelta(minutes=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(nome(cn))
        .issuer_name(cert_inter.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(inicio)
        .not_valid_after(inicio + dt.timedelta(days=dias))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_ku(cert_sign=False), critical=True)
        .add_extension(eku, critical=False)
        .add_extension(san, critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(cert_inter.public_key()), critical=False)
        .sign(chave_inter, hashes.SHA256())
    )

    serial = serial_hex(cert.serial_number)
    salvar_cert(cert, EMITIDOS / f"{serial}.pem")
    indice = ler_indice()
    indice["certificados"].append({
        "serial": serial,
        "tipo": tipo,
        "cn": cn,
        "email": email,
        "emitido_em": inicio.isoformat(timespec="seconds"),
        "expira_em": cert.not_valid_after_utc.isoformat(timespec="seconds"),
        "status": "valido",
    })
    salvar_indice(indice)
    return cert


MOTIVOS = {
    "nao-especificado": x509.ReasonFlags.unspecified,
    "chave-comprometida": x509.ReasonFlags.key_compromise,
    "desligamento": x509.ReasonFlags.affiliation_changed,
    "substituido": x509.ReasonFlags.superseded,
    "fim-de-uso": x509.ReasonFlags.cessation_of_operation,
}


def revogar(serial: str, motivo: str = "nao-especificado") -> dict:
    serial = normalizar_serial(serial)
    if motivo not in MOTIVOS:
        raise ErroAC(f"motivo inválido; opções: {', '.join(MOTIVOS)}")
    indice = ler_indice()
    for registro in indice["certificados"]:
        if registro["serial"] == serial:
            if registro["status"] == "revogado":
                raise ErroAC(f"o certificado {serial} já está revogado")
            registro.update(status="revogado", motivo=motivo,
                            revogado_em=agora().isoformat(timespec="seconds"))
            salvar_indice(indice)
            gerar_lcr()
            return registro
    raise ErroAC(f"certificado {serial} não consta na base de emitidos")


def gerar_lcr() -> x509.CertificateRevocationList:
    """Gera a LCR da intermediária a partir da base de emitidos."""
    chave_inter = carregar_chave(INTER_KEY, "SENHA_INTERMEDIARIA")
    cert_inter = carregar_cert(INTER_CERT)
    indice = ler_indice()
    indice["numero_lcr"] += 1

    construtor = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert_inter.subject)
        .last_update(agora())
        .next_update(agora() + dt.timedelta(days=VALIDADE_LCR_INTER))
        .add_extension(x509.CRLNumber(indice["numero_lcr"]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(cert_inter.public_key()), critical=False)
    )
    for registro in indice["certificados"]:
        if registro["status"] != "revogado":
            continue
        revogado = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(registro["serial"], 16))
            .revocation_date(dt.datetime.fromisoformat(registro["revogado_em"]))
        )
        motivo = MOTIVOS.get(registro.get("motivo"), x509.ReasonFlags.unspecified)
        if motivo != x509.ReasonFlags.unspecified:  # RFC 5280: não incluir "unspecified"
            revogado = revogado.add_extension(x509.CRLReason(motivo), critical=False)
        construtor = construtor.add_revoked_certificate(revogado.build())

    lcr = construtor.sign(chave_inter, hashes.SHA256())
    pem = lcr.public_bytes(serialization.Encoding.PEM)
    escrever(INTER_LCR, pem)
    # O proxy verifica a cadeia inteira (ssl_verify_depth 2) e exige a LCR de cada nível.
    escrever(LCRS, RAIZ_LCR.read_bytes() + pem)
    salvar_indice(indice)
    return lcr

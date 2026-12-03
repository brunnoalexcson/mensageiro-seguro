"""Mensageiro Seguro: interface de linha de comando do cliente.

Uso (dentro do contêiner do cliente):
    python mensageiro.py registrar <usuario> <email>  > usuario.csr
    python mensageiro.py -u <usuario> certificado      < usuario.pem
    python mensageiro.py -u <usuario> publicar
    python mensageiro.py -u <usuario> diretorio
    python mensageiro.py -u <usuario> conexao [caminho]
    python mensageiro.py -u <usuario> atacar <cenario>

A senha do usuário vem da variável SENHA_<USUARIO> (definida no .env) ou é
pedida no terminal quando a variável não existe.
"""
import argparse
import getpass
import os
import re
import sys
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

import cripto
import rede
from cripto import Cofre, ErroMensageiro

USUARIO_PADRAO = os.environ.get("MENSAGEIRO_USUARIO")


# ------------------------------------------------------------- utilidades

def info(texto: str) -> None:
    print(f"[mensageiro] {texto}", file=sys.stderr)


def senha_do_usuario(usuario: str) -> bytes:
    senha = os.environ.get(f"SENHA_{usuario.upper()}")
    if not senha:
        if not sys.stdin.isatty():
            raise ErroMensageiro(f"defina SENHA_{usuario.upper()} ou execute em um terminal interativo")
        senha = getpass.getpass(f"Senha de {usuario}: ")
    return senha.encode()


def abrir_cofre(usuario: str) -> Cofre:
    return Cofre.abrir(usuario, senha_do_usuario(usuario))


def caminho_certificado(usuario: str) -> Path:
    return cripto.pasta_usuario(usuario) / "certificado.pem"


def ler_certificado(usuario: str) -> bytes:
    caminho = caminho_certificado(usuario)
    if not caminho.exists():
        raise ErroMensageiro(f"{usuario} ainda não tem certificado (executar o comando certificado)")
    return caminho.read_bytes()


def conectar(cofre: Cofre) -> requests.Session:
    ler_certificado(cofre.usuario)
    return rede.sessao(caminho_certificado(cofre.usuario), cofre.chave_certificado)


def resumo_resposta(resposta: requests.Response) -> str:
    try:
        corpo = resposta.json()
        return corpo.get("erro") or corpo.get("mensagem") or str(corpo)
    except ValueError:
        titulo = re.search(r"<title>(.*?)</title>", resposta.text)   # páginas de erro do nginx
        return titulo.group(1) if titulo else resposta.text.strip()


def requisicao(cofre: Cofre, metodo: str, caminho: str, **kwargs) -> requests.Response:
    try:
        return conectar(cofre).request(metodo, rede.URL_BASE + caminho, timeout=15, **kwargs)
    except requests.exceptions.SSLError as erro:
        raise ErroMensageiro(f"falha no TLS com o proxy: {erro}")
    except requests.exceptions.ConnectionError:
        raise ErroMensageiro(f"proxy inacessível em {rede.URL_BASE}")


# --------------------------------------------------------------- comandos

def cmd_registrar(args) -> None:
    """Gera os três pares de chaves, cria o cofre e imprime o CSR."""
    usuario = args.usuario
    pasta = cripto.pasta_usuario(usuario)
    if not pasta.is_dir():
        raise ErroMensageiro(f"volume do usuário não encontrado: {pasta}")
    if Cofre.existe(usuario) and not args.forcar:
        raise ErroMensageiro(f"{usuario} já está registrado neste cliente (use --forcar para recriar)")

    cofre = Cofre(usuario, senha_do_usuario(usuario), {
        "usuario": usuario,
        "criado_em": cripto.agora().isoformat(timespec="seconds"),
        "chaves": cripto.gerar_chaves(),
    })
    cofre.salvar()
    caminho_certificado(usuario).unlink(missing_ok=True)   # certificado antigo não vale mais
    sys.stdout.buffer.write(cripto.criar_csr(usuario, args.email, cofre.chave_certificado))
    info(f"chaves de {usuario} geradas (P-256, Ed25519, X25519) e guardadas em {Cofre.caminho(usuario)}")
    info("CSR na saída padrão: enviar à AC para emissão do certificado")


def cmd_certificado(args) -> None:
    """Instala o certificado emitido pela AC, depois de conferi-lo."""
    # Lê a entrada ANTES de abrir o cofre: num pipeline (registrar | emitir | certificado)
    # os três processos começam juntos, e o cofre só existe depois que o registrar termina.
    dados = sys.stdin.buffer.read()
    cofre = abrir_cofre(args.usuario)
    try:
        cert = x509.load_pem_x509_certificate(dados)
    except ValueError:
        raise ErroMensageiro("nenhum certificado válido recebido")
    publica = serialization.PublicFormat.SubjectPublicKeyInfo
    if (cert.public_key().public_bytes(serialization.Encoding.DER, publica)
            != cofre.chave_certificado.public_key().public_bytes(serialization.Encoding.DER, publica)):
        raise ErroMensageiro("o certificado não corresponde à chave guardada no cofre")
    cripto.validar_certificado(cert, args.usuario)
    caminho_certificado(args.usuario).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    info(f"certificado de {args.usuario} instalado (serial {cert.serial_number:0{2 * ((cert.serial_number.bit_length() + 7) // 8)}X})")


def cmd_publicar(args) -> None:
    """Monta, assina e publica o pacote de chaves públicas."""
    cofre = abrir_cofre(args.usuario)
    envelope = cripto.montar_pacote(cofre, ler_certificado(args.usuario))
    validado = cripto.validar_pacote(envelope, args.usuario)          # autoverificação
    resposta = requisicao(cofre, "POST", "/chaves", json=envelope)
    if resposta.status_code != 201:
        raise ErroMensageiro(f"publicação recusada (HTTP {resposta.status_code}): {resumo_resposta(resposta)}")
    info(f"pacote de {args.usuario} publicado; impressão digital {validado['impressao_digital'][:16]}…")


def cmd_diretorio(args) -> None:
    """Lista o diretório de chaves públicas do servidor, validando cada pacote."""
    cofre = abrir_cofre(args.usuario)
    resposta = requisicao(cofre, "GET", "/chaves")
    if resposta.status_code != 200:
        raise ErroMensageiro(f"HTTP {resposta.status_code}: {resumo_resposta(resposta)}")
    usuarios = resposta.json()["usuarios"]
    if not usuarios:
        print("Diretório vazio.")
        return
    print(f"{'USUÁRIO':<10} {'PUBLICADO EM':<26} {'IMPRESSÃO DIGITAL':<20} SITUAÇÃO")
    for item in usuarios:
        nome = item["usuario"]
        pacote = requisicao(cofre, "GET", f"/chaves/{nome}").json()
        try:
            validado = cripto.validar_pacote(pacote, nome)
            situacao, digital = "válido", validado["impressao_digital"][:16] + "…"
        except ErroMensageiro as erro:
            situacao, digital = f"INVÁLIDO ({erro})", "-"
        print(f"{nome:<10} {item['publicado_em']:<26} {digital:<20} {situacao}")


def cmd_conexao(args) -> None:
    """Testa a conexão mTLS e mostra a identidade que o servidor recebeu."""
    cofre = abrir_cofre(args.usuario)
    resposta = requisicao(cofre, "GET", args.caminho)
    print(f"[cliente] {args.usuario} -> {args.caminho}: HTTP {resposta.status_code} {resumo_resposta(resposta)}"
          if resposta.status_code != 200 else
          f"[cliente] {args.usuario} -> {args.caminho}: HTTP 200 {resposta.text.strip()}")


# ----------------------------------------------------------------- ataques

def ataque_publicar_como_bruno(args) -> str:
    """Eva publica um pacote com o identificador 'bruno', assinado com as chaves dela."""
    cofre = abrir_cofre(args.usuario)
    envelope = cripto.montar_pacote(cofre, ler_certificado(args.usuario))
    envelope["pacote"]["usuario"] = "bruno"
    envelope["assinatura"] = cripto.b64e(cofre.chave_assinatura.sign(
        f"{cripto.PROTOCOLO}|pacote|".encode() + cripto.canonico(envelope["pacote"])))
    resposta = requisicao(cofre, "POST", "/chaves", json=envelope)
    if resposta.status_code == 201:
        return "VULNERÁVEL — o servidor aceitou o pacote"
    return f"BLOQUEADO — {resumo_resposta(resposta)} (HTTP {resposta.status_code})"


ATAQUES = {
    "publicar-como-bruno": ataque_publicar_como_bruno,
}


def cmd_atacar(args) -> None:
    resultado = ATAQUES[args.cenario](args)
    print(f"[ataque {args.cenario}] {resultado}")


# -------------------------------------------------------------------- main

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mensageiro.py", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-u", "--usuario", default=USUARIO_PADRAO,
                        help="usuário que executa o comando (ou MENSAGEIRO_USUARIO)")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("registrar", help="gera as chaves e o CSR do usuário")
    p.add_argument("usuario")
    p.add_argument("email")
    p.add_argument("--forcar", action="store_true", help="recria as chaves de um usuário existente")
    p.set_defaults(funcao=cmd_registrar)

    sub.add_parser("certificado", help="instala o certificado emitido (entrada padrão)").set_defaults(
        funcao=cmd_certificado)
    sub.add_parser("publicar", help="publica o pacote de chaves públicas").set_defaults(funcao=cmd_publicar)
    sub.add_parser("diretorio", help="lista e valida o diretório de chaves").set_defaults(funcao=cmd_diretorio)
    p = sub.add_parser("conexao", help="testa a conexão mTLS")
    p.add_argument("caminho", nargs="?", default="/eu")
    p.set_defaults(funcao=cmd_conexao)
    p = sub.add_parser("atacar", help="executa um cenário de ataque")
    p.add_argument("cenario", choices=list(ATAQUES))
    p.set_defaults(funcao=cmd_atacar)

    args = parser.parse_args(argv)
    if args.comando != "registrar" and not args.usuario:
        parser.error("informe o usuário com -u (ex.: -u alice)")
    try:
        args.funcao(args)
    except ErroMensageiro as erro:
        print(f"[mensageiro] ERRO: {erro}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

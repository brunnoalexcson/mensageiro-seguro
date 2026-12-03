"""Mensageiro Seguro: interface de linha de comando do cliente.

Uso (dentro do contêiner do cliente):
    python mensageiro.py registrar <usuario> <email>   > usuario.csr
    python mensageiro.py -u <usuario> certificado       < usuario.pem
    python mensageiro.py -u <usuario> publicar
    python mensageiro.py -u <usuario> diretorio
    python mensageiro.py -u <usuario> enviar <destinatario> "<texto>"
    python mensageiro.py -u <usuario> receber
    python mensageiro.py -u <usuario> historico
    python mensageiro.py -u <usuario> conexao [caminho]
    python mensageiro.py atacar <cenario>              (executado como eva)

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
from cripto import ChaveAlterada, Cofre, EnvelopeRecusado, ErroMensageiro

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


def registrar_log(usuario: str, texto: str) -> None:
    """Detalhes técnicos vão para um arquivo de registro, nunca o conteúdo das mensagens."""
    with open(cripto.pasta_usuario(usuario) / "registro.log", "a", encoding="utf-8") as arquivo:
        arquivo.write(f"{cripto.agora().isoformat(timespec='seconds')} {texto}\n")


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


# ------------------------------------------------- contatos e chaves fixadas

def alertar_troca(usuario: str, fixada: dict, atual: str | None) -> None:
    print(f"""
[mensageiro] ALERTA: as chaves de {usuario} MUDARAM desde o primeiro uso!
    impressão fixada   : {fixada['impressao_digital']}  (em {fixada['fixada_em']})
    impressão publicada: {atual or 'ilegível'}
    Pode ser um novo registro legítimo de {usuario} ou um servidor comprometido
    tentando substituir a chave. Confirme a nova impressão digital por outro canal.
""", file=sys.stderr)


def confirmar_troca(erro: ChaveAlterada, aceitar: bool) -> bool:
    alertar_troca(erro.usuario, erro.fixada, erro.atual)
    if aceitar:
        info("--confiar-nova-chave informado: a nova chave será aceita")
        return True
    if not sys.stdin.isatty():
        return False
    return input("Digite CONFIAR para aceitar a nova chave: ").strip() == "CONFIAR"


def obter_contato(cofre: Cofre, usuario: str, aceitar_troca: bool = False) -> dict:
    """Baixa o pacote de <usuario>, valida localmente e confere a chave fixada.

    Nada do que o servidor devolve é aceito sem validação: cadeia até a raiz do
    projeto, validade, LCR, vínculo com o certificado, assinatura e fixação.
    """
    resposta = requisicao(cofre, "GET", f"/chaves/{usuario}")
    if resposta.status_code == 404:
        raise ErroMensageiro(f"{usuario} não publicou chaves no servidor")
    if resposta.status_code != 200:
        raise ErroMensageiro(f"HTTP {resposta.status_code}: {resumo_resposta(resposta)}")
    try:
        envelope = resposta.json()
    except ValueError:
        raise ErroMensageiro("o servidor devolveu um pacote ilegível")

    fixada = cofre.conteudo.get("fixadas", {}).get(usuario)
    try:
        validado = cripto.validar_pacote(envelope, usuario)        # cadeia, LCR, assinaturas
    except ErroMensageiro as erro:
        atual = cripto.impressao_digital_bruta(envelope)
        if fixada and atual != fixada["impressao_digital"]:
            alertar_troca(usuario, fixada, atual)
        raise ErroMensageiro(f"pacote de {usuario} rejeitado: {erro}")

    try:
        situacao = cripto.conferir_fixacao(cofre, validado)        # fixação no primeiro uso
    except ChaveAlterada as erro:
        if not confirmar_troca(erro, aceitar_troca):
            raise ErroMensageiro(f"chave de {usuario} diferente da fixada e não confirmada")
        situacao = cripto.conferir_fixacao(cofre, validado, aceitar_troca=True)
    digital = validado["impressao_digital"]
    info({
        "fixada": f"chave de {usuario} fixada no primeiro uso: {digital[:16]}…",
        "conferida": f"chave de {usuario} confere com a fixada ({digital[:16]}…)",
        "substituida": f"nova chave de {usuario} aceita e fixada: {digital[:16]}…",
    }[situacao])
    return validado


# ---------------------------------------------------- envio e recebimento

def enviar(cofre: Cofre, destinatario: str, texto: str, aceitar_troca: bool = False) -> dict:
    if destinatario == cofre.usuario:
        raise ErroMensageiro("o destinatário deve ser outro usuário")
    contato = obter_contato(cofre, destinatario, aceitar_troca)
    envelope = cripto.montar_envelope(cofre, destinatario, contato["x25519"], texto)
    resposta = requisicao(cofre, "POST", "/mensagens", json=envelope)
    if resposta.status_code != 201:
        raise ErroMensageiro(f"envio recusado (HTTP {resposta.status_code}): {resumo_resposta(resposta)}")
    return envelope


def processar_caixa(cofre: Cofre, ids: set[str] | None = None, aceitar_troca: bool = False) -> list[dict]:
    """Baixa, verifica e decifra os envelopes pendentes (todos ou só os `ids`).

    Retorna uma lista de resultados {id, de, aceito, texto | motivo}. Envelopes
    aceitos e descartados são removidos do servidor; os aceitos ficam no cofre.
    """
    resposta = requisicao(cofre, "GET", "/mensagens")
    if resposta.status_code != 200:
        raise ErroMensageiro(f"HTTP {resposta.status_code}: {resumo_resposta(resposta)}")
    contatos: dict[str, dict] = {}

    def obter_remetente(usuario: str) -> dict:
        if usuario not in contatos:
            contatos[usuario] = obter_contato(cofre, usuario, aceitar_troca)
        return contatos[usuario]

    resultados = []
    for item in resposta.json()["envelopes"]:
        if ids is not None and item["id"] not in ids:
            continue
        envelope = item["envelope"]
        de = (envelope or {}).get("cabecalho", {}).get("de", "?") if isinstance(envelope, dict) else "?"
        try:
            mensagem = cripto.abrir_envelope(cofre, envelope, obter_remetente)
            resultados.append({"id": item["id"], "de": mensagem["de"], "aceito": True,
                               "texto": mensagem["texto"], "momento": mensagem["momento"]})
            registrar_log(cofre.usuario, f"ACEITO   id={item['id']} de={mensagem['de']}")
        except EnvelopeRecusado as erro:
            resultados.append({"id": item["id"], "de": de, "aceito": False, "motivo": erro.motivo})
            registrar_log(cofre.usuario, f"RECUSADO id={item['id']} de={de} motivo={erro.motivo!r} "
                                         f"detalhe={erro.detalhe!r}")

    if any(r["aceito"] for r in resultados):
        cofre.salvar()          # grava mensagens e identificadores ANTES de confirmar ao servidor
    for resultado in resultados:
        requisicao(cofre, "DELETE", f"/mensagens/{resultado['id']}")
    return resultados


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
    (pasta / "registro.log").unlink(missing_ok=True)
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
    serial = format(cert.serial_number, "X")
    info(f"certificado de {args.usuario} instalado (serial {serial.zfill(len(serial) + len(serial) % 2)})")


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
    fixadas = cofre.conteudo.get("fixadas", {})
    print(f"{'USUÁRIO':<10} {'PUBLICADO EM':<26} {'IMPRESSÃO DIGITAL':<20} {'FIXAÇÃO':<10} SITUAÇÃO")
    for item in usuarios:
        nome = item["usuario"]
        pacote = requisicao(cofre, "GET", f"/chaves/{nome}").json()
        try:
            validado = cripto.validar_pacote(pacote, nome)
            situacao, digital = "válido", validado["impressao_digital"][:16] + "…"
            fixada = fixadas.get(nome, {}).get("impressao_digital")
            fixacao = "-" if not fixada else ("confere" if fixada == validado["impressao_digital"]
                                              else "MUDOU")
        except ErroMensageiro as erro:
            situacao, digital, fixacao = f"INVÁLIDO ({erro})", "-", "-"
        print(f"{nome:<10} {item['publicado_em']:<26} {digital:<20} {fixacao:<10} {situacao}")


def cmd_enviar(args) -> None:
    """Envia uma mensagem cifrada de ponta a ponta e assinada."""
    cofre = abrir_cofre(args.usuario)
    envelope = enviar(cofre, args.destinatario, args.texto, args.confiar_nova_chave)
    info(f"mensagem {envelope['cabecalho']['id']} enviada a {args.destinatario} "
         f"({len(cripto.b64d(envelope['cifrado']))} bytes cifrados)")


def cmd_receber(args) -> None:
    """Baixa, verifica e decifra as mensagens pendentes."""
    cofre = abrir_cofre(args.usuario)
    resultados = processar_caixa(cofre, aceitar_troca=args.confiar_nova_chave)
    if not resultados:
        print("Nenhuma mensagem nova.")
        return
    for r in resultados:
        if r["aceito"]:
            print(f"── mensagem de {r['de']} · {r['momento']} · id {r['id'][:8]}…\n   {r['texto']}")
        else:
            print(f"[descartada] envelope {r['id'][:8]}… de {r['de']}: {r['motivo']}")
    aceitos = sum(r["aceito"] for r in resultados)
    info(f"{aceitos} aceita(s), {len(resultados) - aceitos} descartada(s); "
         f"detalhes técnicos em {cripto.pasta_usuario(args.usuario) / 'registro.log'}")


def cmd_historico(args) -> None:
    """Lista as mensagens já recebidas, guardadas cifradas no cofre."""
    cofre = abrir_cofre(args.usuario)
    mensagens = cofre.conteudo.get("mensagens", [])
    if not mensagens:
        print("Nenhuma mensagem recebida.")
    for m in mensagens:
        print(f"── {m['momento']} · de {m['de']} · id {m['id'][:8]}…\n   {m['texto']}")


def cmd_conexao(args) -> None:
    """Testa a conexão mTLS e mostra a identidade que o servidor recebeu."""
    cofre = abrir_cofre(args.usuario)
    resposta = requisicao(cofre, "GET", args.caminho)
    corpo = resposta.text.strip() if resposta.status_code == 200 else resumo_resposta(resposta)
    print(f"[cliente] {args.usuario} -> {args.caminho}: HTTP {resposta.status_code} {corpo}")


def cmd_atacar(args) -> int:
    import ataques           # importado aqui para evitar importação circular
    return ataques.executar(args.cenario)


# -------------------------------------------------------------------- main

def main(argv=None) -> int:
    import ataques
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

    p = sub.add_parser("enviar", help="envia uma mensagem cifrada de ponta a ponta")
    p.add_argument("destinatario")
    p.add_argument("texto")
    p.add_argument("--confiar-nova-chave", action="store_true",
                   help="aceita, sem perguntar, chaves diferentes das fixadas")
    p.set_defaults(funcao=cmd_enviar)

    p = sub.add_parser("receber", help="baixa, verifica e decifra as mensagens pendentes")
    p.add_argument("--confiar-nova-chave", action="store_true",
                   help="aceita, sem perguntar, chaves diferentes das fixadas")
    p.set_defaults(funcao=cmd_receber)

    sub.add_parser("historico", help="mostra as mensagens recebidas").set_defaults(funcao=cmd_historico)

    p = sub.add_parser("conexao", help="testa a conexão mTLS")
    p.add_argument("caminho", nargs="?", default="/eu")
    p.set_defaults(funcao=cmd_conexao)

    p = sub.add_parser("atacar", help="executa um cenário de ataque da Eva (Etapa 7)")
    p.add_argument("cenario", choices=list(ataques.CENARIOS) + ["todos"])
    p.set_defaults(funcao=cmd_atacar)

    args = parser.parse_args(argv)
    if args.comando not in ("registrar", "atacar") and not args.usuario:
        parser.error("informe o usuário com -u (ex.: -u alice)")
    try:
        return args.funcao(args) or 0
    except ErroMensageiro as erro:
        print(f"[mensageiro] ERRO: {erro}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

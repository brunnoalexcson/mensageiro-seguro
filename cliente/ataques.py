"""Etapa 7: a atacante Eva.

Cada cenário tem três partes, exibidas na tela:
    preparação  ações legítimas de Alice/Bruno que criam a situação do ataque;
    ataque      o que Eva faz;
    verificação a reação do sistema (proxy, servidor ou cliente da vítima).

O resultado termina com uma linha no formato pedido pelo enunciado, por exemplo:
    [ataque redirecionar] BLOQUEADO — destinatário não confere

Cenários que exigem privilégios que Eva não teria (ler ou alterar o banco do
servidor) usam o volume do servidor montado em /servidor-invadido, simulando
um servidor comprometido: o objetivo é mostrar que, mesmo assim, o sigilo e a
autenticidade das mensagens se mantêm.
"""
import datetime as dt
import json
import os
import sys
import tempfile
from pathlib import Path

import requests
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import cripto
import mensageiro as m
import rede
from cripto import ErroMensageiro

ATACANTE = "eva"
SERVIDOR = Path(os.environ.get("SERVIDOR_INVADIDO", "/servidor-invadido"))


def passo(rotulo: str, texto: str) -> None:
    print(f"  {rotulo:<12} {texto}")


def exigir_servidor_invadido() -> None:
    if not (SERVIDOR / "diretorio").is_dir():
        raise ErroMensageiro(f"volume do servidor não montado em {SERVIDOR} (simulação de servidor invadido)")


def caixa(usuario: str) -> Path:
    return SERVIDOR / "caixas" / usuario


def ler_json(caminho: Path) -> dict:
    return json.loads(caminho.read_text(encoding="utf-8"))


def gravar_json(caminho: Path, objeto: dict) -> None:
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(objeto, ensure_ascii=False, indent=2), encoding="utf-8")


def preparar_mensagem(remetente: str, destinatario: str, texto: str) -> str:
    """Envio legítimo usado como preparação; devolve o id do envelope."""
    cofre = m.abrir_cofre(remetente)
    envelope = m.enviar(cofre, destinatario, texto)
    ident = envelope["cabecalho"]["id"]
    passo("preparação", f"{remetente} enviou a {destinatario}: \"{texto}\" (id {ident[:8]}…)")
    return ident


def receber_como(usuario: str, ids: set[str]) -> list[dict]:
    resultados = m.processar_caixa(m.abrir_cofre(usuario), ids)
    for r in resultados:
        situacao = f"aceitou: \"{r['texto']}\"" if r["aceito"] else f"RECUSOU — {r['motivo']}"
        passo("verificação", f"cliente de {usuario} {situacao} (id {r['id'][:8]}…)")
    return resultados


def titulo_resposta(resposta: requests.Response) -> str:
    return f"HTTP {resposta.status_code}: {m.resumo_resposta(resposta)}"


def conectar_com(cert: x509.Certificate | None, chave=None) -> requests.Response:
    """Requisição ao proxy com o certificado informado (ou nenhum)."""
    if cert is None:
        return requests.get(rede.URL_BASE + "/eu", verify=str(rede.RAIZ), timeout=10)
    with tempfile.NamedTemporaryFile(dir="/dev/shm" if os.path.isdir("/dev/shm") else None,
                                     suffix=".pem") as arquivo:
        arquivo.write(cert.public_bytes(serialization.Encoding.PEM))
        arquivo.flush()
        sessao = rede.sessao(Path(arquivo.name), chave)
    return sessao.get(rede.URL_BASE + "/eu", timeout=10)


# ----------------------------------------------------------------- cenários

def sem_certificado() -> tuple[bool, str]:
    """Eva conecta-se ao proxy sem certificado de cliente."""
    passo("ataque", "Eva conecta-se ao proxy sem apresentar certificado de cliente")
    try:
        resposta = conectar_com(None)
    except requests.exceptions.SSLError:
        return True, "conexão recusada pelo proxy no handshake TLS"
    passo("verificação", f"proxy respondeu {titulo_resposta(resposta)}")
    return resposta.status_code != 200, f"conexão recusada pelo proxy ({titulo_resposta(resposta)})"


def ac_falsa() -> tuple[bool, str]:
    """Eva cria a própria AC e um certificado com o nome 'alice'."""
    agora = dt.datetime.now(dt.timezone.utc)
    nome = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
    chave_ac = ec.generate_private_key(ec.SECP256R1())
    ac = (x509.CertificateBuilder().subject_name(nome("AC Raiz Mensageiro (falsa)"))
          .issuer_name(nome("AC Raiz Mensageiro (falsa)")).public_key(chave_ac.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(agora)
          .not_valid_after(agora + dt.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(chave_ac, hashes.SHA256()))
    chave = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(nome("alice")).issuer_name(ac.subject)
            .public_key(chave.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(agora).not_valid_after(agora + dt.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(chave_ac, hashes.SHA256()))
    passo("ataque", "Eva cria a própria AC e emite um certificado com o nome 'alice'")
    try:
        resposta = conectar_com(cert, chave)
    except requests.exceptions.SSLError:
        return True, "conexão recusada pelo proxy no handshake TLS"
    passo("verificação", f"proxy respondeu {titulo_resposta(resposta)}")
    return resposta.status_code != 200, f"certificado de outra AC recusado pelo proxy ({titulo_resposta(resposta)})"


def publicar_como_bruno() -> tuple[bool, str]:
    """Eva publica um pacote de chaves com o identificador 'bruno'."""
    cofre = m.abrir_cofre(ATACANTE)
    envelope = cripto.montar_pacote(cofre, m.ler_certificado(ATACANTE))
    envelope["pacote"]["usuario"] = "bruno"
    envelope["assinatura"] = cripto.b64e(cofre.chave_assinatura.sign(
        f"{cripto.PROTOCOLO}|pacote|".encode() + cripto.canonico(envelope["pacote"])))
    passo("ataque", "Eva publica um pacote com o identificador 'bruno' e as chaves dela")
    resposta = m.requisicao(cofre, "POST", "/chaves", json=envelope)
    passo("verificação", f"servidor respondeu {titulo_resposta(resposta)}")
    return resposta.status_code != 201, f"recusado pelo servidor: {m.resumo_resposta(resposta)}"


def ler_servidor() -> tuple[bool, str]:
    """Eva lê os envelopes armazenados no servidor (servidor comprometido)."""
    exigir_servidor_invadido()
    texto = "Prontuário 8812: paciente alérgico a dipirona"
    ident = preparar_mensagem("alice", "bruno", texto)
    passo("ataque", f"Eva, com acesso ao disco do servidor, lê todos os arquivos de {SERVIDOR}")
    envelopes = sorted(SERVIDOR.glob("caixas/*/*.json"))
    bruto = b"".join(a.read_bytes() for a in SERVIDOR.rglob("*.json"))
    vazou = texto.encode() in bruto
    cofre_eva = m.abrir_cofre(ATACANTE)
    decifrados = 0
    for arquivo in envelopes:
        e = ler_json(arquivo)
        cab = e["cabecalho"]
        try:      # tentativa de decifrar com a chave X25519 da própria Eva
            segredo = cofre_eva.chave_troca.exchange(
                cripto.X25519PublicKey.from_public_bytes(cripto.b64d(cab["efemera_pub"])))
            chave = cripto.derivar_chave_mensagem(segredo, cripto.b64d(cab["sal"]), cab["de"], cab["para"])
            AESGCM(chave).decrypt(cripto.b64d(e["nonce"]), cripto.b64d(e["cifrado"]), cripto.canonico(cab))
            decifrados += 1
        except (InvalidTag, KeyError, ValueError):
            pass
    exemplo = ler_json(caixa("bruno") / f"{ident}.json")
    passo("verificação", f"{len(envelopes)} envelope(s) lidos; cabeçalho visível: "
                         f"de={exemplo['cabecalho']['de']} para={exemplo['cabecalho']['para']} "
                         f"momento={exemplo['cabecalho']['momento']}")
    passo("", f"cifrado: {exemplo['cifrado'][:40]}…")
    passo("", f"texto encontrado no disco do servidor? {'SIM' if vazou else 'não'}; "
              f"envelopes decifrados com as chaves de Eva: {decifrados}")
    receber_como("bruno", {ident})        # o destinatário legítimo continua lendo normalmente
    return (not vazou and decifrados == 0,
            f"nenhum texto legível em {len(envelopes)} envelope(s); só metadados (remetente, destinatário, horário)")


def adulterar() -> tuple[bool, str]:
    """Eva altera um byte do cifrado e do cabeçalho de envelopes de Alice."""
    exigir_servidor_invadido()
    id_cifrado = preparar_mensagem("alice", "bruno", "Glicose em jejum: 98 mg/dL")
    id_cabecalho = preparar_mensagem("alice", "bruno", "Potássio: 4,1 mEq/L")

    arquivo = caixa("bruno") / f"{id_cifrado}.json"
    e = ler_json(arquivo)
    cifrado = bytearray(cripto.b64d(e["cifrado"]))
    cifrado[len(cifrado) // 2] ^= 0x01
    e["cifrado"] = cripto.b64e(bytes(cifrado))
    gravar_json(arquivo, e)
    passo("ataque", f"Eva inverte 1 bit no meio do texto cifrado do envelope {id_cifrado[:8]}…")

    arquivo = caixa("bruno") / f"{id_cabecalho}.json"
    e = ler_json(arquivo)
    momento = dt.datetime.fromisoformat(e["cabecalho"]["momento"]) - dt.timedelta(hours=1)
    e["cabecalho"]["momento"] = momento.isoformat(timespec="seconds")
    gravar_json(arquivo, e)
    passo("ataque", f"Eva altera o horário no cabeçalho do envelope {id_cabecalho[:8]}…")

    resultados = receber_como("bruno", {id_cifrado, id_cabecalho})
    recusados = [r for r in resultados if not r["aceito"]]
    motivos = sorted({r["motivo"] for r in recusados})
    return len(recusados) == 2, f"Bruno recusou os 2 envelopes alterados: {', '.join(motivos)}"


def redirecionar() -> tuple[bool, str]:
    """Eva troca o destinatário de um envelope."""
    exigir_servidor_invadido()
    ident = preparar_mensagem("alice", "bruno", "Biópsia 3307: aguardando laudo")
    original = ler_json(caixa("bruno") / f"{ident}.json")

    gravar_json(caixa(ATACANTE) / f"{ident}.json", original)
    passo("ataque", "Eva copia o envelope de Bruno para a própria caixa, sem alterá-lo")
    r1 = receber_como(ATACANTE, {ident})

    alterado = json.loads(json.dumps(original))
    alterado["cabecalho"]["para"] = ATACANTE
    gravar_json(caixa(ATACANTE) / f"{ident}.json", alterado)
    passo("ataque", "Eva troca o destinatário do cabeçalho para 'eva' e tenta de novo")
    r2 = receber_como(ATACANTE, {ident})

    receber_como("bruno", {ident})        # o envelope original continua íntegro para Bruno
    motivos = [r["motivo"] for r in r1 + r2 if not r["aceito"]]
    return len(motivos) == 2, "; ".join(motivos)


def repetir() -> tuple[bool, str]:
    """Eva reenvia a Bruno um envelope legítimo já entregue."""
    exigir_servidor_invadido()
    ident = preparar_mensagem("alice", "bruno", "Prescrição: amoxicilina 500 mg, 1 caixa")
    copia = ler_json(caixa("bruno") / f"{ident}.json")
    passo("ataque", "Eva copia o envelope legítimo antes da entrega")
    primeira = receber_como("bruno", {ident})
    gravar_json(caixa("bruno") / f"{ident}.json", copia)
    passo("ataque", "Eva recoloca a cópia na caixa de Bruno (reenvio da prescrição)")
    segunda = receber_como("bruno", {ident})
    ok = bool(primeira and primeira[0]["aceito"] and segunda and not segunda[0]["aceito"])
    return ok, (segunda[0]["motivo"] if segunda else "envelope não encontrado") + " (a primeira entrega foi aceita)"


def falsificar() -> tuple[bool, str]:
    """Eva envia a Bruno uma mensagem com remetente 'alice', assinada com a chave dela."""
    cofre_eva = m.abrir_cofre(ATACANTE)
    contato = m.obter_contato(cofre_eva, "bruno")
    envelope = cripto.montar_envelope(cofre_eva, "bruno", contato["x25519"],
                                      "Aqui é a Alice: pode liberar o resultado para a Eva.", remetente="alice")
    passo("ataque", "Eva monta um envelope com remetente 'alice', assinado com a chave dela")
    resposta = m.requisicao(cofre_eva, "POST", "/mensagens", json=envelope)
    passo("verificação", f"servidor respondeu {titulo_resposta(resposta)}")
    pelo_servidor = resposta.status_code != 201

    exigir_servidor_invadido()
    ident = envelope["cabecalho"]["id"]
    gravar_json(caixa("bruno") / f"{ident}.json", envelope)
    passo("ataque", "com o servidor invadido, Eva grava o envelope direto na caixa de Bruno")
    resultados = receber_como("bruno", {ident})
    pelo_cliente = bool(resultados) and not resultados[0]["aceito"]
    motivo = resultados[0]["motivo"] if resultados else "?"
    return pelo_servidor and pelo_cliente, f"recusada: {motivo} (o servidor também recusou o envio pela API)"


def trocar_chave() -> tuple[bool, str]:
    """Eva substitui no servidor o pacote de Bruno por um com as chaves dela."""
    exigir_servidor_invadido()
    cofre_alice = m.abrir_cofre("alice")
    m.obter_contato(cofre_alice, "bruno")
    passo("preparação", "Alice já conhece e fixou a chave de Bruno")

    arquivo = SERVIDOR / "diretorio" / "bruno.json"
    original = arquivo.read_bytes()
    cofre_eva = m.abrir_cofre(ATACANTE)
    falso = cripto.montar_pacote(cofre_eva, m.ler_certificado(ATACANTE))
    falso["pacote"]["usuario"] = "bruno"
    falso["pacote"]["certificado"] = ler_json(arquivo)["pacote"]["certificado"]   # certificado real de Bruno
    falso["assinatura"] = cripto.b64e(cofre_eva.chave_assinatura.sign(
        f"{cripto.PROTOCOLO}|pacote|".encode() + cripto.canonico(falso["pacote"])))
    gravar_json(arquivo, falso)
    passo("ataque", "Eva substitui no servidor o pacote de Bruno por um com as chaves dela")

    try:
        m.enviar(m.abrir_cofre("alice"), "bruno", "Resultado do exame de Bruno")
        bloqueado, detalhe = False, "Alice enviou usando a chave falsa"
    except ErroMensageiro as erro:
        bloqueado, detalhe = True, f"alerta de chave alterada no cliente de Alice; envio cancelado ({erro})"
        passo("verificação", f"cliente de Alice: {erro}")
    finally:
        arquivo.write_bytes(original)
        passo("limpeza", "pacote original de Bruno restaurado no servidor")
    return bloqueado, detalhe


def revogado() -> tuple[bool, str]:
    """Após a revogação do certificado de Eva pela AC, ela tenta conectar-se."""
    cofre = m.abrir_cofre(ATACANTE)
    cert = x509.load_pem_x509_certificate(m.ler_certificado(ATACANTE))
    passo("ataque", f"Eva tenta conectar-se com o próprio certificado (serial {cert.serial_number:X})")
    try:
        resposta = conectar_com(cert, cofre.chave_certificado)
    except requests.exceptions.SSLError:
        return True, "conexão recusada pelo proxy no handshake TLS"
    passo("verificação", f"proxy respondeu {titulo_resposta(resposta)}")
    if resposta.status_code == 200:
        return False, ("certificado de Eva ainda aceito: revogá-lo na AC (revogar.py) "
                       "e recarregar o proxy (nginx -s reload)")
    try:
        cripto.validar_certificado(cert, ATACANTE)
        no_cliente = ""
    except ErroMensageiro as erro:
        no_cliente = f"; clientes também rejeitam o pacote de Eva ({erro})"
    return True, f"conexão recusada pela LCR ({titulo_resposta(resposta)}){no_cliente}"


CENARIOS = {
    "sem-certificado": sem_certificado,
    "ac-falsa": ac_falsa,
    "publicar-como-bruno": publicar_como_bruno,
    "ler-servidor": ler_servidor,
    "adulterar": adulterar,
    "redirecionar": redirecionar,
    "repetir": repetir,
    "falsificar": falsificar,
    "trocar-chave": trocar_chave,
    "revogado": revogado,
}


def executar(cenario: str) -> int:
    """Executa um cenário (ou todos, exceto 'revogado', que depende da AC)."""
    nomes = [c for c in CENARIOS if c != "revogado"] if cenario == "todos" else [cenario]
    falhas = 0
    for nome in nomes:
        print(f"[ataque {nome}] {CENARIOS[nome].__doc__}")
        try:
            bloqueado, detalhe = CENARIOS[nome]()
        except ErroMensageiro as erro:
            bloqueado, detalhe = False, f"não foi possível executar o cenário: {erro}"
        print(f"[ataque {nome}] {'BLOQUEADO' if bloqueado else 'FALHOU'} — {detalhe}\n")
        sys.stdout.flush()
        falhas += not bloqueado
    return 1 if falhas else 0

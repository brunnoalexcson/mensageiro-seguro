"""Testes unitários das funções de cripto.py (executar com: python -m pytest -q tests)."""
import datetime as dt
import shutil

import pytest

import cripto
from cripto import Cofre, EnvelopeRecusado, ErroMensageiro


@pytest.fixture(autouse=True)
def pasta_temporaria(tmp_path, monkeypatch):
    monkeypatch.setattr(cripto, "DADOS", tmp_path)
    for usuario in ("alice", "bruno", "eva"):
        (tmp_path / usuario).mkdir()
    return tmp_path


def novo_cofre(usuario: str, senha: bytes = b"senha-forte") -> Cofre:
    cofre = Cofre(usuario, senha, {"usuario": usuario, "chaves": cripto.gerar_chaves()})
    cofre.salvar()
    return cofre


def chaves_publicas(cofre: Cofre) -> dict:
    return {"ed25519": cofre.chave_assinatura.public_key(), "x25519": cofre.chave_troca.public_key()}


@pytest.fixture
def trio():
    return {u: novo_cofre(u) for u in ("alice", "bruno", "eva")}


def abrir(cofre_destino: Cofre, envelope: dict, trio: dict) -> dict:
    return cripto.abrir_envelope(cofre_destino, envelope, lambda u: chaves_publicas(trio[u]))


# ----------------------------------------------------------------- cofre

def test_cofre_ida_e_volta():
    original = novo_cofre("alice")
    aberto = Cofre.abrir("alice", b"senha-forte")
    assert aberto.conteudo == original.conteudo


def test_cofre_sem_trecho_legivel(pasta_temporaria):
    novo_cofre("alice")
    dados = (pasta_temporaria / "alice" / Cofre.NOME).read_bytes()
    for trecho in (b"alice", b"chaves", b"ed25519", b"x25519", b"PRIVATE", b"usuario"):
        assert trecho not in dados


def test_cofre_senha_errada_e_arquivo_inexistente_tem_a_mesma_mensagem():
    novo_cofre("alice")
    with pytest.raises(ErroMensageiro) as senha_errada:
        Cofre.abrir("alice", b"errada")
    with pytest.raises(ErroMensageiro) as inexistente:
        Cofre.abrir("bruno", b"senha-forte")
    assert str(senha_errada.value) == str(inexistente.value)


def test_cofre_identificador_entra_como_aad(pasta_temporaria):
    novo_cofre("alice")
    shutil.copy(pasta_temporaria / "alice" / Cofre.NOME, pasta_temporaria / "eva" / Cofre.NOME)
    with pytest.raises(ErroMensageiro):
        Cofre.abrir("eva", b"senha-forte")     # mesma senha, outro usuário: não abre


def test_cofre_sal_e_nonce_novos_a_cada_gravacao(pasta_temporaria):
    cofre = novo_cofre("alice")
    primeiro = (pasta_temporaria / "alice" / Cofre.NOME).read_bytes()
    cofre.salvar()
    segundo = (pasta_temporaria / "alice" / Cofre.NOME).read_bytes()
    assert primeiro[1:29] != segundo[1:29] and primeiro != segundo


# --------------------------------------------------------------- envelope

def test_envelope_ida_e_volta(trio):
    envelope = cripto.montar_envelope(trio["alice"], "bruno", trio["bruno"].chave_troca.public_key(), "laudo")
    mensagem = abrir(trio["bruno"], envelope, trio)
    assert mensagem["texto"] == "laudo" and mensagem["de"] == "alice"


def test_mesmo_texto_gera_envelopes_diferentes(trio):
    x = trio["bruno"].chave_troca.public_key()
    a = cripto.montar_envelope(trio["alice"], "bruno", x, "igual")
    b = cripto.montar_envelope(trio["alice"], "bruno", x, "igual")
    for campo in ("nonce", "cifrado", "assinatura"):
        assert a[campo] != b[campo]
    for campo in ("id", "efemera_pub", "sal"):
        assert a["cabecalho"][campo] != b["cabecalho"][campo]


def test_texto_nao_aparece_no_envelope(trio):
    envelope = cripto.montar_envelope(trio["alice"], "bruno", trio["bruno"].chave_troca.public_key(),
                                      "hemoglobina 13,5")
    assert "hemoglobina" not in cripto.canonico(envelope).decode()


@pytest.mark.parametrize("alteracao", ["cifrado", "nonce", "cabecalho"])
def test_adulteracao_e_recusada(trio, alteracao):
    envelope = cripto.montar_envelope(trio["alice"], "bruno", trio["bruno"].chave_troca.public_key(), "laudo")
    if alteracao == "cabecalho":
        envelope["cabecalho"]["sal"] = cripto.b64e(b"\x00" * 16)
    else:
        dados = bytearray(cripto.b64d(envelope[alteracao]))
        dados[0] ^= 1
        envelope[alteracao] = cripto.b64e(bytes(dados))
    with pytest.raises(EnvelopeRecusado, match="assinatura inválida"):
        abrir(trio["bruno"], envelope, trio)


def test_envelope_redirecionado_e_recusado(trio):
    envelope = cripto.montar_envelope(trio["alice"], "bruno", trio["bruno"].chave_troca.public_key(), "laudo")
    with pytest.raises(EnvelopeRecusado, match="destinatário não confere"):
        abrir(trio["eva"], envelope, trio)
    envelope["cabecalho"]["para"] = "eva"
    with pytest.raises(EnvelopeRecusado, match="assinatura inválida"):
        abrir(trio["eva"], envelope, trio)


def test_remetente_falso_e_recusado(trio):
    envelope = cripto.montar_envelope(trio["eva"], "bruno", trio["bruno"].chave_troca.public_key(),
                                      "sou a alice", remetente="alice")
    with pytest.raises(EnvelopeRecusado, match="assinatura inválida"):
        abrir(trio["bruno"], envelope, trio)


def test_repeticao_e_recusada(trio):
    envelope = cripto.montar_envelope(trio["alice"], "bruno", trio["bruno"].chave_troca.public_key(), "laudo")
    abrir(trio["bruno"], envelope, trio)
    with pytest.raises(EnvelopeRecusado, match="mensagem repetida"):
        abrir(trio["bruno"], envelope, trio)


@pytest.mark.parametrize("deslocamento,motivo", [
    (dt.timedelta(days=8), "antiga demais"),
    (-dt.timedelta(minutes=10), "no futuro"),
])
def test_janela_de_tempo(trio, monkeypatch, deslocamento, motivo):
    real = cripto.agora
    monkeypatch.setattr(cripto, "agora", lambda: real() - deslocamento)
    envelope = cripto.montar_envelope(trio["alice"], "bruno", trio["bruno"].chave_troca.public_key(), "x")
    monkeypatch.setattr(cripto, "agora", real)
    with pytest.raises(EnvelopeRecusado, match=motivo):
        abrir(trio["bruno"], envelope, trio)


def test_eva_nao_decifra_com_a_propria_chave(trio):
    envelope = cripto.montar_envelope(trio["alice"], "bruno", trio["bruno"].chave_troca.public_key(), "laudo")
    envelope["cabecalho"]["para"] = "eva"          # mesmo que passasse pelo cabeçalho...
    e = cripto._ler_envelope(envelope)
    segredo = trio["eva"].chave_troca.exchange(e["efemera"])
    chave = cripto.derivar_chave_mensagem(segredo, e["sal"], "alice", "bruno")
    with pytest.raises(Exception):
        cripto.AESGCM(chave).decrypt(e["nonce"], e["cifrado"], cripto.canonico(envelope["cabecalho"]))


# ------------------------------------------------------------- derivação

def test_info_da_hkdf_vincula_o_par():
    segredo, sal = b"\x01" * 32, b"\x02" * 16
    k1 = cripto.derivar_chave_mensagem(segredo, sal, "alice", "bruno")
    assert k1 != cripto.derivar_chave_mensagem(segredo, sal, "alice", "eva")
    assert k1 != cripto.derivar_chave_mensagem(segredo, sal, "bruno", "alice")
    assert len(k1) == 32


def test_dados_assinados_delimitam_o_cabecalho():
    a = cripto.dados_assinados(b'{"a":1}', b"N" * 12, b"XYZ")
    b = cripto.dados_assinados(b'{"a":1}N', b"N" * 11 + b"X", b"YZ")
    assert a != b


# ----------------------------------------------------------------- fixação

def test_fixacao_no_primeiro_uso_e_alerta_na_troca(trio):
    validado = {"usuario": "bruno", "impressao_digital": "aa" * 32}
    assert cripto.conferir_fixacao(trio["alice"], validado) == "fixada"
    assert cripto.conferir_fixacao(trio["alice"], validado) == "conferida"
    with pytest.raises(cripto.ChaveAlterada):
        cripto.conferir_fixacao(trio["alice"], {"usuario": "bruno", "impressao_digital": "bb" * 32})

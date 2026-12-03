#!/usr/bin/env bash
# =============================================================================
# Testes automatizados do Mensageiro Seguro (Etapa 8)
#
# Uso, a partir de um clone limpo:
#     docker compose up -d --build
#     ./testar.sh
#
# O script recria a AC do zero, registra Alice, Bruno e Eva, troca mensagens
# nos dois sentidos e executa todos os cenários de ataque da Etapa 7.
# Cada teste imprime OK ou FALHOU; ao final, mostra o total de aprovados.
# Se o arquivo .env não existir, ele é criado com senhas aleatórias.
# =============================================================================
set -u
cd "$(dirname "$0")"

APROVADOS=0
REPROVADOS=0
TEMP="$(mktemp -d)"
trap 'rm -rf "$TEMP"' EXIT

secao()  { printf '\n== %s\n' "$1"; }
ok()     { printf 'OK      %s\n' "$1"; APROVADOS=$((APROVADOS + 1)); }
falhou() { printf 'FALHOU  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"
           REPROVADOS=$((REPROVADOS + 1)); }
ex()     { docker compose exec -T "$@"; }

# contem <descrição> <texto esperado> <comando...>: OK se a saída contém o texto
contem() {
    local descricao="$1" esperado="$2" saida; shift 2
    saida="$("$@" 2>&1)"
    if grep -qF -- "$esperado" <<<"$saida"; then ok "$descricao"
    else falhou "$descricao" "esperado '$esperado'; obtido: $(tail -n 2 <<<"$saida" | tr '\n' ' ')"; fi
}

# sucesso <descrição> <comando...>: OK se o comando termina com código 0
sucesso() {
    local descricao="$1" saida; shift
    if saida="$("$@" 2>&1)"; then ok "$descricao"
    else falhou "$descricao" "$(tail -n 2 <<<"$saida" | tr '\n' ' ')"; fi
}

# ------------------------------------------------------------------ preparação
secao "Preparação"
if [ ! -f .env ]; then
    cp .env.exemplo .env
    for v in SENHA_RAIZ SENHA_INTERMEDIARIA SENHA_SERVIDOR SENHA_ALICE SENHA_BRUNO SENHA_EVA; do
        senha="$(openssl rand -hex 24 2>/dev/null || od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
        sed -i "s|^$v=.*|$v=$senha|" .env
    done
    echo "[testar] .env criado com senhas aleatórias"
fi
sed -i 's/\r$//' .env 2>/dev/null || true
docker compose up -d >/dev/null 2>&1 || { echo "[testar] docker compose up falhou"; exit 1; }

# ------------------------------------------------------------- 1. ambiente
secao "Etapa 1 — Ambiente Docker"
em_execucao="$(docker compose ps --status running --services | sort | tr '\n' ' ')"
if [ "$em_execucao" = "ac cliente proxy servidor " ]; then ok "os quatro serviços estão em execução"
else falhou "os quatro serviços estão em execução" "em execução: $em_execucao"; fi
if [ -z "$(docker compose port servidor 5000 2>/dev/null | grep -v ':0$')" ]; then
    ok "a porta do servidor não é publicada no hospedeiro"
else falhou "a porta do servidor não é publicada no hospedeiro"; fi
if command -v curl >/dev/null; then
    if curl -s --max-time 3 http://localhost:5000/ >/dev/null 2>&1; then
        falhou "o servidor não é alcançável a partir do hospedeiro"
    else ok "o servidor não é alcançável a partir do hospedeiro"; fi
fi

# ---------------------------------------------------------------- 2. PKI
secao "Etapa 2 — Infraestrutura de chaves públicas (recriada do zero)"
ex servidor sh -c 'rm -rf /dados/diretorio /dados/caixas'
contem "AC raiz criada (P-384, 10 anos)" "Raiz criada" ex ac python criar_raiz.py --forcar
contem "AC intermediária emitida pela raiz" "Intermediária criada" ex ac python criar_intermediaria.py
contem "certificado do servidor emitido" "Certificado do servidor emitido" ex ac python emitir_servidor.py

docker compose restart proxy >/dev/null 2>&1
for _ in $(seq 1 30); do
    codigo="$(ex cliente curl -s -o /dev/null -w '%{http_code}' --cacert /pki/raiz.pem \
              https://mensageiro.lab:8443/eu 2>/dev/null)"
    [ "$codigo" = "400" ] && break
    sleep 1
done

for u in alice bruno eva; do
    saida="$(ex cliente python mensageiro.py registrar --forcar "$u" "$u@cerradosaude.lab" 2>/dev/null |
             tee "$TEMP/$u.csr" |
             ex ac python emitir.py usuario "$u" "$u@cerradosaude.lab" 2>/dev/null |
             ex cliente python mensageiro.py -u "$u" certificado 2>&1)"
    if grep -q "instalado" <<<"$saida"; then ok "registro de $u: chaves no cliente, CSR à AC, certificado instalado"
    else falhou "registro de $u" "$saida"; fi
done

verificados="$(ex ac sh -c 'for f in /ac/emitidos/*.pem; do openssl verify -CAfile /ac/publico/raiz.pem \
               -untrusted /ac/publico/intermediaria.pem "$f"; done' 2>&1 | grep -c ': OK$')"
if [ "$verificados" = "4" ]; then ok "openssl verify: OK para o servidor e os três usuários"
else falhou "openssl verify: OK para o servidor e os três usuários" "$verificados de 4"; fi
contem "raiz: CA:TRUE crítico, keyCertSign e cRLSign" "Certificate Sign, CRL Sign" \
    ex ac openssl x509 -in /ac/publico/raiz.pem -noout -text
contem "intermediária: CA:TRUE, pathlen:0" "CA:TRUE, pathlen:0" \
    ex ac openssl x509 -in /ac/publico/intermediaria.pem -noout -text
contem "servidor: SAN DNS:mensageiro.lab" "DNS:mensageiro.lab" \
    ex ac openssl x509 -in /ac/servidor/servidor.pem -noout -ext subjectAltName
contem "usuário: extendedKeyUsage clientAuth" "TLS Web Client Authentication" \
    ex cliente openssl x509 -in /dados/alice/certificado.pem -noout -text
contem "usuário: e-mail no SAN" "email:alice@cerradosaude.lab" \
    ex cliente openssl x509 -in /dados/alice/certificado.pem -noout -ext subjectAltName
saida="$(ex ac python testes/csr_adulterado.py < "$TEMP/alice.csr" 2>/dev/null |
         ex ac python emitir.py usuario alice alice@cerradosaude.lab 2>&1)"
if grep -q "prova de posse" <<<"$saida"; then ok "CSR adulterado é recusado (prova de posse)"
else falhou "CSR adulterado é recusado (prova de posse)" "$saida"; fi
saida="$(ex ac python testes/csr_pedindo_ca.py eva 2>/dev/null |
         ex ac python emitir.py usuario eva eva@cerradosaude.lab 2>&1)"
if grep -q "pede CA:TRUE" <<<"$saida"; then ok "CSR que pede CA:TRUE é recusado"
else falhou "CSR que pede CA:TRUE é recusado" "$saida"; fi

# --------------------------------------------------------------- 3. mTLS
secao "Etapa 3 — HTTPS com TLS 1.3 e mTLS"
contem "sem certificado de cliente: HTTP 400" "400" \
    ex cliente curl -s -o /dev/null -w '%{http_code}' --cacert /pki/raiz.pem https://mensageiro.lab:8443/eu
contem "com o certificado de Alice: aceito" '"usuario":"alice"' \
    ex cliente python mensageiro.py -u alice conexao
contem "protocolo negociado: TLS 1.3" "Protocol version: TLSv1.3" \
    ex cliente sh -c 'openssl s_client -connect mensageiro.lab:8443 -CAfile /pki/raiz.pem -brief </dev/null 2>&1'
contem "cadeia com três níveis (depth=2)" "depth=2" \
    ex cliente sh -c 'openssl s_client -connect mensageiro.lab:8443 -CAfile /pki/raiz.pem </dev/null 2>&1'
contem "TLS 1.2 é recusado" "alert protocol version" \
    ex cliente sh -c 'openssl s_client -tls1_2 -connect mensageiro.lab:8443 </dev/null 2>&1'
contem "cabeçalho forjado direto no servidor é recusado" "somente através do proxy" \
    ex cliente curl -s -H 'X-SSL-Client-Verify: SUCCESS' -H 'X-SSL-Client-S-DN: CN=bruno' http://servidor:5000/eu

# ------------------------------------------------------------ 4. chaves
secao "Etapa 4 — Chaves dos usuários e publicação"
contem "o cofre de chaves não contém trecho legível" "0" \
    ex cliente sh -c 'grep -a -c -E "alice|BEGIN|PRIVATE|ed25519|x25519" /dados/alice/chaves.cofre || true'
contem "senha incorreta é recusada com mensagem clara" "usuário ou senha incorretos" \
    docker compose exec -T -e SENHA_ALICE=senha-errada cliente python mensageiro.py -u alice conexao
for u in alice bruno eva; do
    contem "$u publica o pacote de chaves assinado" "publicado" ex cliente python mensageiro.py -u "$u" publicar
done
saida="$(ex cliente python mensageiro.py -u eva diretorio 2>&1)"
if grep -q "^alice .*válido" <<<"$saida" && grep -q "^bruno .*válido" <<<"$saida"; then
    ok "o diretório lista Alice e Bruno com pacotes válidos"
else falhou "o diretório lista Alice e Bruno com pacotes válidos" "$saida"; fi

# ---------------------------------------------------------- 5 e 6. mensagens
secao "Etapas 5 e 6 — Troca de mensagens de ponta a ponta"
marca="$(date +%s)"
texto1="Laudo $marca: hemoglobina 13,5 g/dL"
texto2="Recebido $marca, laudo arquivado"
sucesso "Alice envia a Bruno (1ª vez)" ex cliente python mensageiro.py -u alice enviar bruno "$texto1"
sucesso "Alice envia a Bruno o mesmo texto (2ª vez)" ex cliente python mensageiro.py -u alice enviar bruno "$texto1"
if ex servidor grep -rqF "$texto1" /dados; then falhou "o envelope armazenado no servidor não contém o texto"
else ok "o envelope armazenado no servidor não contém o texto"; fi
distintos="$(ex servidor sh -c 'cat /dados/caixas/bruno/*.json' | grep '"cifrado"' | sort -u | wc -l)"
if [ "$distintos" = "2" ]; then ok "mesmo texto, envelopes completamente diferentes"
else falhou "mesmo texto, envelopes completamente diferentes" "$distintos cifrados distintos"; fi
saida="$(ex cliente python mensageiro.py -u bruno receber 2>&1)"
if [ "$(grep -cF "$texto1" <<<"$saida")" = "2" ]; then ok "Bruno recebe, verifica e decifra as duas mensagens"
else falhou "Bruno recebe, verifica e decifra as duas mensagens" "$saida"; fi
sucesso "Bruno responde a Alice" ex cliente python mensageiro.py -u bruno enviar alice "$texto2"
contem "Alice recebe a resposta de Bruno" "$texto2" ex cliente python mensageiro.py -u alice receber
contem "mensagens recebidas ficam guardadas no cofre" "$texto1" ex cliente python mensageiro.py -u bruno historico

# ------------------------------------------------------------- 7. ataques
secao "Etapa 7 — Cenários de ataque"
for cenario in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar redirecionar \
               repetir falsificar trocar-chave; do
    saida="$(ex cliente python mensageiro.py atacar "$cenario" 2>&1)"
    linha="$(grep "^\[ataque $cenario\] \(BLOQUEADO\|FALHOU\)" <<<"$saida" | tail -n 1)"
    if grep -q "BLOQUEADO" <<<"$linha"; then ok "$linha"
    else falhou "[ataque $cenario]" "${linha:-$(tail -n 2 <<<"$saida" | tr '\n' ' ')}"; fi
done

secao "Revogação"
serial="$(ex cliente openssl x509 -in /dados/eva/certificado.pem -noout -serial | cut -d= -f2 | tr -d '\r')"
contem "a AC revoga o certificado de Eva e publica nova LCR" "Revogado: eva" \
    ex ac python revogar.py "$serial" --motivo desligamento
ex proxy nginx -s reload >/dev/null 2>&1
sleep 2
saida="$(ex cliente python mensageiro.py atacar revogado 2>&1)"
linha="$(grep '^\[ataque revogado\] \(BLOQUEADO\|FALHOU\)' <<<"$saida")"
if grep -q "BLOQUEADO" <<<"$linha"; then ok "$linha"; else falhou "[ataque revogado]" "$linha"; fi
contem "clientes passam a rejeitar o pacote de Eva" "certificado revogado" \
    ex cliente python mensageiro.py -u alice diretorio

# ------------------------------------------------------- testes unitários
secao "Testes unitários (pytest)"
saida="$(ex cliente python -m pytest -q -p no:cacheprovider tests 2>&1)"
if grep -q " passed" <<<"$saida" && ! grep -q "failed" <<<"$saida"; then ok "cripto.py: $(tail -n 1 <<<"$saida")"
else falhou "cripto.py (pytest)" "$(tail -n 3 <<<"$saida" | tr '\n' ' ')"; fi

# ------------------------------------------------------------------ total
TOTAL=$((APROVADOS + REPROVADOS))
printf '\n== Resultado: %d de %d testes aprovados\n' "$APROVADOS" "$TOTAL"
[ "$REPROVADOS" -eq 0 ]

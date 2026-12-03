# Mensageiro Seguro com Docker

Projeto final de **Criptografia Aplicada — PUC Goiás**
Aluno: Brunno Alexcson — matrícula 2024.1.0028.0240-5

Protótipo de mensageiro interno para a rede fictícia **Rede Cerrado Saúde**: mensagens cifradas de ponta a ponta e assinadas digitalmente, trocadas por meio de um servidor acessível somente por HTTPS com autenticação mútua (mTLS), apoiado em uma infraestrutura de chaves públicas (PKI) própria.

O modelo de ameaça parte do princípio de que **o próprio servidor não é confiável**: o provedor de nuvem e a equipe de TI armazenam apenas envelopes ilegíveis. A segurança acompanha a mensagem do remetente ao destinatário, em duas camadas independentes:

- **transporte** (TLS 1.3 + mTLS): protege a conexão e controla quem entra no sistema;
- **mensagem** (cifragem de ponta a ponta + assinatura): protege o conteúdo mesmo com o servidor comprometido.

## Arquitetura

```
                         rede interna Docker "mensageiro"
┌──────────────┐  HTTPS + mTLS   ┌───────────┐   HTTP    ┌──────────────┐
│   cliente    │ ──────────────▶ │   proxy   │ ────────▶ │   servidor   │
│ alice / bruno│   porta 8443    │  (nginx)  │  interno  │ (Flask: chaves│
│    / eva     │                 └───────────┘           │  e caixas)   │
└──────────────┘                       ▲                 └──────────────┘
        ▲                              │ cadeia + LCRs
        │ certificados (CSR → AC)      │
┌──────────────┐ ──────────────────────┘
│      ac      │
│ raiz + inter │
└──────────────┘
```

| Serviço | Papel | Tecnologia |
|---|---|---|
| `ac` | AC raiz (P-384, usada uma única vez) e AC intermediária (P-256): emissão, revogação e LCR | Python + `cryptography` |
| `proxy` | Termina o TLS 1.3, exige certificado de cliente, aplica as LCRs e repassa a identidade ao servidor | nginx 1.30.6 |
| `servidor` | Diretório de chaves públicas e caixas de entrada; não possui nenhuma chave capaz de abrir ou assinar mensagens | Python + Flask |
| `cliente` | Linha de comando de cada usuário: gera e guarda as chaves, valida chaves alheias, cifra, assina, verifica e decifra | Python + `cryptography` + `requests` |

- Somente a porta **8443** do proxy é publicada. O servidor usa `expose` e, além disso, recusa qualquer requisição que não venha do contêiner do proxy (um contêiner da rede interna não consegue forjar os cabeçalhos de identidade).
- A chave da raiz só é usada na cerimônia (`criar_intermediaria.py`); emissões e revogações rotineiras usam a intermediária.
- Nenhuma chave privada de usuário sai do volume do cliente: somente o CSR vai para a AC.
- Toda chave privada gravada em disco é protegida por senha: chaves das ACs e do servidor em PKCS#8 cifrado; chaves dos usuários no cofre (scrypt + AES-256-GCM). A senha da chave do servidor fica apenas em memória (tmpfs) no proxy.

### Volumes

| Volume | Conteúdo | Montado em |
|---|---|---|
| `dados_ac` | chaves cifradas das ACs, base de emitidos (`indice.json`) | `ac` |
| `pki_publica` | `raiz.pem`, `intermediaria.pem`, `cadeia.pem`, LCRs | `ac` (escrita), `proxy` e `cliente` (leitura) |
| `certs_proxy` | chave (cifrada) e certificado do servidor | `ac` (escrita), `proxy` (leitura) |
| `dados_servidor` | diretório de chaves públicas e caixas de entrada | `servidor`; no `cliente` apenas para simular um servidor invadido (Etapa 7) |
| `dados_alice`, `dados_bruno`, `dados_eva` | cofre de chaves, certificado e registro de cada usuário | `cliente` |

### Estrutura do repositório

```
mensageiro-seguro/
├── docker-compose.yml
├── .env.exemplo              modelo das senhas (o .env real não é versionado)
├── testar.sh                 testes automatizados de todo o sistema (Etapa 8)
├── ac/
│   ├── Dockerfile, requirements.txt
│   └── scripts/              pki.py, criar_raiz.py, criar_intermediaria.py, emitir.py,
│                             emitir_servidor.py, revogar.py, gerar_lcr.py, listar.py
│                             testes/: csr_adulterado.py, csr_pedindo_ca.py
├── proxy/
│   ├── Dockerfile, nginx.conf
│   └── 40-aguardar-pki.sh    aguarda a PKI e carrega a senha da chave em memória
├── servidor/
│   └── Dockerfile, app.py, requirements.txt
└── cliente/
    ├── Dockerfile, requirements.txt
    ├── mensageiro.py         interface de linha de comando
    ├── cripto.py             funções criptográficas
    ├── rede.py               sessão HTTPS com mTLS
    ├── ataques.py            cenários da atacante Eva (Etapa 7)
    ├── tests/test_cripto.py  testes unitários (pytest)
    └── testes/ac_falsa.py    gera uma AC falsa para testes manuais de mTLS
```

## Como executar

Pré-requisitos: Docker com Docker Compose v2.

```bash
cp .env.exemplo .env              # depois, trocar todas as senhas; por exemplo:
for v in SENHA_RAIZ SENHA_INTERMEDIARIA SENHA_SERVIDOR SENHA_ALICE SENHA_BRUNO SENHA_EVA; do
  sed -i "s|^$v=.*|$v=$(openssl rand -hex 24)|" .env
done

docker compose up -d --build
docker compose ps                 # ac, servidor, proxy e cliente em execução
```

O proxy aguarda a AC publicar os certificados e inicia sozinho depois da cerimônia.

### Cerimônia da AC

```bash
docker compose exec ac python criar_raiz.py           # raiz P-384, 10 anos
docker compose exec ac python criar_intermediaria.py  # intermediária P-256, pathlen:0, e LCR da raiz
docker compose exec ac python emitir_servidor.py      # servidor: SAN mensageiro.lab, serverAuth, 90 dias
```

### Registro dos usuários

As chaves nascem no cliente; somente o CSR passa pela AC, que devolve o certificado.

```bash
for u in alice bruno eva; do
  docker compose exec -T cliente python mensageiro.py registrar $u $u@cerradosaude.lab |
    docker compose exec -T ac python emitir.py usuario $u $u@cerradosaude.lab |
    docker compose exec -T cliente python mensageiro.py -u $u certificado
  docker compose exec cliente python mensageiro.py -u $u publicar
done
```

### Uso

```bash
docker compose exec cliente python mensageiro.py -u alice diretorio
docker compose exec cliente python mensageiro.py -u alice enviar bruno "Laudo 4471: hemoglobina 13,5 g/dL"
docker compose exec cliente python mensageiro.py -u bruno receber
docker compose exec cliente python mensageiro.py -u bruno enviar alice "Recebido, laudo arquivado."
docker compose exec cliente python mensageiro.py -u alice receber
docker compose exec cliente python mensageiro.py -u bruno historico
docker compose exec cliente python mensageiro.py atacar <cenario>    # ou: atacar todos
```

A senha de cada usuário vem da variável `SENHA_<USUARIO>` do `.env`; sem ela, é pedida no terminal.

### Revogação

```bash
docker compose exec ac python listar.py                                   # base de emitidos
docker compose exec ac python revogar.py <serial> --motivo desligamento  # nova LCR
docker compose exec proxy nginx -s reload                                 # proxy aplica a LCR
```

A LCR da intermediária vale 30 dias; para renová-la: `docker compose exec ac python gerar_lcr.py` seguido do `reload`.

## Testes automatizados

```bash
docker compose up -d --build
./testar.sh
```

O script funciona a partir de um clone limpo, sem intervenção manual (cria o `.env` com senhas aleatórias se ele não existir). Ele recria a AC do zero, registra Alice, Bruno e Eva, confere a PKI, o mTLS e o cofre, troca mensagens nos dois sentidos, executa os dez cenários de ataque, revoga o certificado de Eva e roda os testes unitários de `cripto.py` (pytest). Cada teste imprime `OK` ou `FALHOU`, e o script termina com o total de aprovados.

Somente os testes unitários: `docker compose exec cliente python -m pytest -q tests`.

## Criptografia utilizada

Todas as operações usam bibliotecas consolidadas (`cryptography`, OpenSSL e nginx); nenhum algoritmo foi implementado à mão.

| Finalidade | Mecanismo |
|---|---|
| Identidade | Certificados X.509 da AC própria: raiz (P-384) → intermediária (P-256) → servidor e usuários (P-256) |
| Prova de posse | A AC confere a assinatura do CSR e recusa CSR adulterado ou que peça `CA:TRUE`; o perfil do certificado é definido pela AC, não copiado do CSR |
| Transporte | TLS 1.3 com autenticação mútua; o cliente confia somente na raiz do projeto; o proxy aplica as LCRs da raiz e da intermediária |
| Chaves em repouso | Cofre binário: `versão ‖ sal(16) ‖ nonce(12) ‖ AES-256-GCM(chaves)`, chave derivada da senha por scrypt (n = 2^15, r = 8, p = 1), identificador do usuário como AAD |
| Pacote de chaves | Ed25519 assina o pacote; a chave do certificado (ECDSA P-256) assina as chaves Ed25519 e X25519 (vínculo ao certificado) |
| Fixação de chaves | Impressão digital SHA-256 das chaves do contato, gravada dentro do cofre no primeiro uso |
| Mensagens | X25519 efêmera + HKDF-SHA256 + AES-256-GCM (cabeçalho como AAD) + assinatura Ed25519 |

Formato do envelope:

```
envelope = {
  cabecalho:  { versao, de, para, id (16 bytes), momento, efemera_pub, sal (16 bytes) },
  nonce:      12 bytes aleatórios,
  cifrado:    AES-256-GCM(texto) + etiqueta,
  assinatura: Ed25519("mensageiro-v1|envelope|" ‖ tamanho(cabeçalho) ‖ cabeçalho ‖ nonce ‖ cifrado)
}
chave da mensagem = HKDF-SHA256(X25519(efêmera, x25519 do destinatário), sal, info = "mensageiro-v1|de|para")
```

O cabeçalho é serializado em JSON canônico (chaves ordenadas, sem espaços), de modo que remetente e destinatário obtêm exatamente os mesmos bytes. O tamanho do cabeçalho (4 bytes) entra nos dados assinados para que não exista outra divisão dos mesmos bytes que produza um cabeçalho diferente com a mesma assinatura.

## Decisões de projeto (Etapa 5)

### Por que a chave X25519 é efêmera

Cada mensagem usa um par X25519 novo, gerado na hora e descartado depois do envio. Assim:

- cada mensagem tem um segredo compartilhado e uma chave AES próprios: o vazamento da chave de uma mensagem não expõe as demais;
- o comprometimento posterior das chaves de longo prazo do **remetente** não permite decifrar o que ele já enviou, porque a chave privada efêmera não existe mais;
- duas mensagens com o mesmo texto produzem envelopes completamente diferentes (efêmera, sal, nonce e identificador novos), o que impede perceber repetições de conteúdo.

Limite conhecido: quem obtiver a chave X25519 de longo prazo do **destinatário** consegue decifrar as mensagens antigas enviadas a ele. Eliminar isso exige um ratchet de chaves no estilo do Signal (extensão opcional não implementada).

### Por que o cabeçalho entra como AAD, e não é cifrado

O cabeçalho precisa ser legível: o servidor usa `de` e `para` para conferir o remetente com o certificado do mTLS e entregar o envelope na caixa certa; o destinatário precisa de `efemera_pub` e `sal` para derivar a chave antes de decifrar. Como dados associados do AES-GCM, o cabeçalho fica **autenticado sem ser cifrado**: qualquer alteração (destinatário, remetente, horário ou identificador) invalida a etiqueta GCM e a decifragem falha. Isso impede que um envelope seja redirecionado a outra pessoa ou reapresentado com outro identificador.

### Por que se assina o texto cifrado, e não o texto claro

- O destinatário verifica a assinatura **antes** de decifrar: envelopes forjados são descartados sem gastar processamento, e as mensagens de erro da decifragem não servem de oráculo para um atacante.
- Qualquer pessoa, inclusive o servidor ou um auditor, pode verificar a autoria e a integridade de um envelope armazenado sem ter acesso ao conteúdo.
- Assinar o texto claro e depois cifrar permite o *encaminhamento sub-reptício*: Bruno poderia recifrar a mensagem assinada de Alice para outra pessoa, que a receberia como se Alice a tivesse enviado a ela. Aqui a assinatura cobre o cabeçalho, que contém `de` e `para`, e o próprio texto cifrado, que só abre com a chave do par Alice → Bruno.

### Por que o remetente e o destinatário entram no `info` da HKDF

O `info` (`mensageiro-v1|alice|bruno`) vincula a chave derivada à versão do protocolo e ao par, na direção do envio. O mesmo segredo e o mesmo sal, usados em outro contexto (outro remetente, outro destinatário ou outra versão), produzem uma chave diferente. Se alguém alterar `de` ou `para`, o destinatário deriva outra chave e a decifragem falha — uma proteção independente da AAD e da assinatura contra ataques de identidade trocada (*unknown key-share*).

## Recebimento e proteção contra repetição (Etapa 6)

`mensageiro.py receber` executa, para cada envelope e **nesta ordem**, as verificações abaixo; a mensagem só é exibida se todas forem satisfeitas. Caso contrário, é descartada, o motivo aparece na tela (por exemplo, "assinatura inválida" ou "mensagem repetida") e os detalhes técnicos vão para `/dados/<usuario>/registro.log` (que nunca recebe o conteúdo das mensagens).

| Nº | Verificação | Ataque que impede |
|---|---|---|
| 1 | O destinatário do cabeçalho é o próprio usuário | envelope redirecionado |
| 2 | O pacote do remetente é válido: cadeia, validade, LCR e chave fixada | substituição de chave, certificado revogado |
| 3 | A assinatura Ed25519 confere | falsificação de remetente, adulteração |
| 4 | O carimbo de tempo está entre 5 minutos no futuro e 7 dias no passado | mensagens antigas reapresentadas |
| 5 | O identificador ainda não foi recebido | repetição (*replay*) |
| 6 | A decifragem AES-GCM, com o cabeçalho como AAD, não falha | adulteração do cifrado ou do cabeçalho |

- A assinatura é verificada antes de decifrar, para não gastar processamento com envelopes forjados e não oferecer um oráculo de decifragem.
- O registro de identificadores recebidos fica **dentro do cofre** (cifrado e autenticado). Ele só precisa guardar identificadores ainda dentro da janela de 7 dias: um envelope mais antigo já é recusado pela verificação 4, por isso os identificadores antigos são descartados e o registro não cresce sem limite.
- As mensagens aceitas são gravadas no cofre **antes** de o recebimento ser confirmado ao servidor, que então remove o envelope. Se o processo for interrompido entre os dois passos, a nova tentativa é recusada como repetida, e nada se perde.
- A chave derivada existe apenas dentro da função de decifragem e é descartada (`del`) logo depois. Em Python não há como garantir a sobrescrita da memória; a garantia possível é que ela nunca é gravada nem reutilizada.

## A atacante Eva (Etapa 7)

`mensageiro.py atacar <cenario>` executa cada ataque com Eva e mostra a preparação, o ataque, a reação do sistema e uma linha final como `[ataque redirecionar] BLOQUEADO — destinatário não confere`. Para os cenários que exigem privilégios que Eva não teria, o volume do servidor é montado no cliente em `/servidor-invadido`, simulando um servidor comprometido.

| Cenário | O que Eva faz | Mecanismo que bloqueia |
|---|---|---|
| `sem-certificado` | conecta-se ao proxy sem certificado de cliente | `ssl_verify_client on` no proxy (HTTP 400) |
| `ac-falsa` | cria a própria AC e um certificado com o nome `alice` | o proxy só confia na cadeia da AC do projeto |
| `publicar-como-bruno` | publica um pacote com o identificador `bruno` | o servidor exige que o identificador seja o CN do certificado do mTLS |
| `ler-servidor` | lê os envelopes armazenados no servidor | cifragem de ponta a ponta: só a X25519 do destinatário abre o envelope |
| `adulterar` | altera um bit do cifrado e o horário do cabeçalho | assinatura Ed25519 (e AES-GCM com AAD) |
| `redirecionar` | move um envelope para a própria caixa e troca o destinatário | verificação do destinatário e assinatura sobre o cabeçalho |
| `repetir` | reenvia a Bruno um envelope legítimo já entregue | registro de identificadores recebidos |
| `falsificar` | envia como `alice`, assinando com a própria chave | servidor confere o remetente com o mTLS; cliente confere a assinatura com a chave de Alice |
| `trocar-chave` | substitui no servidor o pacote de Bruno pelas chaves dela | vínculo com o certificado e alerta de chave fixada no cliente de Alice |
| `revogado` | tenta conectar-se depois de ter o certificado revogado | LCR no proxy; os clientes também rejeitam o pacote de Eva |

O cenário `revogado` depende da AC: primeiro `revogar.py` e `nginx -s reload`, depois `atacar revogado`. `atacar todos` executa os outros nove.

## Roteiro do vídeo de demonstração

| Item | Comandos |
|---|---|
| 1. Apresentação | `cat docker-compose.yml` |
| 2. Ambiente | `docker compose down -v`, `docker compose up -d --build`, `docker compose ps`, `curl -sS http://localhost:5000/` (falha) |
| 3. AC | cerimônia da AC; `docker compose exec cliente openssl x509 -in /dados/alice/certificado.pem -noout -text` |
| 4. HTTPS e mTLS | `docker compose exec cliente curl -s -o /dev/null -w "%{http_code}\n" --cacert /pki/raiz.pem https://mensageiro.lab:8443/eu` (400); `mensageiro.py -u alice conexao` (200); `openssl s_client -connect mensageiro.lab:8443 -CAfile /pki/raiz.pem -brief` (TLSv1.3) |
| 5. Registro | laço de registro; `docker compose exec cliente sh -c 'od -A x -t x1z /dados/alice/chaves.cofre \| head'` |
| 6. Mensagens | `enviar`; `docker compose exec servidor sh -c 'cat /dados/caixas/bruno/*.json'`; `receber`; resposta de Bruno |
| 7. Ataques | `docker compose exec cliente python mensageiro.py atacar todos` |
| 8. Revogação | `listar.py`, `revogar.py <serial da Eva> --motivo desligamento`, `nginx -s reload`, `atacar revogado` |
| 9. Testes | `./testar.sh` |
| 10. Código | `cliente/cripto.py`: `montar_envelope` (envio) e `abrir_envelope` (recebimento) |

## Limitações

- **Metadados visíveis:** o proxy e o servidor veem quem fala com quem, quando e o tamanho aproximado das mensagens. Esconder metadados exige técnicas adicionais, fora do escopo deste trabalho.
- **Sem sigilo futuro do lado do destinatário:** ver a decisão sobre a chave efêmera.
- **Fixação no primeiro uso (TOFU):** a primeira obtenção da chave de um contato depende da validação pela AC; trocas posteriores geram alerta e exigem confirmação explícita (`CONFIAR` no terminal ou `--confiar-nova-chave`).
- **Um contêiner para os três usuários:** por simplicidade, Alice, Bruno e Eva usam o mesmo contêiner `cliente`, cada um com o próprio volume e a própria senha. Em produção, cada usuário teria o próprio dispositivo.
- **Simulação de servidor invadido:** o volume do servidor montado no cliente existe apenas para os cenários da Etapa 7.
- **Protótipo:** o servidor usa o servidor de desenvolvimento do Flask e guarda os dados em arquivos JSON.

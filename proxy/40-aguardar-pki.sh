#!/bin/sh
# Executado pela imagem oficial do nginx antes de iniciar (/docker-entrypoint.d).
# 1) Aguarda a AC publicar o certificado do servidor, a cadeia e as LCRs.
# 2) Grava a senha da chave do servidor em tmpfs (memória), nunca em disco.
set -e

NECESSARIOS="/etc/nginx/certs/servidor-cadeia.pem /etc/nginx/certs/servidor.key
/etc/nginx/pki/cadeia.pem /etc/nginx/pki/lcrs.pem"

while :; do
    faltando=""
    for arquivo in $NECESSARIOS; do
        [ -s "$arquivo" ] || faltando="$faltando $arquivo"
    done
    [ -z "$faltando" ] && break
    echo "[proxy] aguardando a PKI; faltando:$faltando"
    sleep 5
done

if [ -z "$SENHA_SERVIDOR" ]; then
    echo "[proxy] ERRO: SENHA_SERVIDOR não definida (conferir o .env)" >&2
    exit 1
fi

mkdir -p /run/segredos
chmod 700 /run/segredos
umask 077
printf '%s\n' "$SENHA_SERVIDOR" > /run/segredos/servidor.pass
echo "[proxy] PKI encontrada; senha da chave carregada em memória"

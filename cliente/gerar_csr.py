"""Gera, DENTRO do contêiner do cliente, o par de chaves do certificado do
usuário (ECDSA P-256) e imprime o CSR. Somente o CSR sai do contêiner.

A chave privada fica em /dados/<usuario>/certificado.key, cifrada com a senha
da variável SENHA_<USUARIO> (ex.: SENHA_ALICE).

Uso: python gerar_csr.py <usuario> <email> > usuario.csr

Observação: na Etapa 4 esta função passa a fazer parte de
"mensageiro.py registrar", junto com as chaves Ed25519 e X25519.
"""
import argparse
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def senha_do_usuario(usuario: str) -> bytes:
    variavel = f"SENHA_{usuario.upper()}"
    valor = os.environ.get(variavel)
    if not valor:
        sys.exit(f"[cliente] ERRO: variável {variavel} não definida (conferir o .env)")
    return valor.encode()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("usuario")
    parser.add_argument("email")
    parser.add_argument("--forcar", action="store_true", help="substitui uma chave existente")
    args = parser.parse_args()

    pasta = Path("/dados") / args.usuario
    if not pasta.is_dir():
        sys.exit(f"[cliente] ERRO: volume do usuário não encontrado: {pasta}")
    caminho = pasta / "certificado.key"
    if caminho.exists() and not args.forcar:
        sys.exit(f"[cliente] ERRO: {caminho} já existe (use --forcar para gerar outra chave)")

    chave = ec.generate_private_key(ec.SECP256R1())
    pem = chave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.BestAvailableEncryption(senha_do_usuario(args.usuario)))
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as arquivo:
        arquivo.write(pem)

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.usuario)]))
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(args.email)]), critical=False)
        .sign(chave, hashes.SHA256())        # a assinatura do CSR é a prova de posse
    )
    sys.stdout.buffer.write(csr.public_bytes(serialization.Encoding.PEM))
    print(f"[cliente] Chave de {args.usuario} gerada em {caminho} (cifrada); CSR na saída padrão",
          file=sys.stderr)


if __name__ == "__main__":
    main()

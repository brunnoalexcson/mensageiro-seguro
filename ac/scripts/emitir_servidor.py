"""Gera o par de chaves do servidor (P-256), cria o CSR e o submete à emissão.

A chave fica cifrada com SENHA_SERVIDOR em /ac/servidor/servidor.key e será
entregue ao proxy por volume na Etapa 3. O certificado passa pelas mesmas
validações de qualquer CSR (pki.emitir).

Uso: python emitir_servidor.py
"""
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import pki
from _cli import executar


def main() -> None:
    chave = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(pki.nome(pki.SERVIDOR_DNS))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(pki.SERVIDOR_DNS)]), critical=False)
        .sign(chave, hashes.SHA256())
    )
    cert = pki.emitir(csr, "servidor")
    cert_inter = pki.carregar_cert(pki.INTER_CERT)

    pki.salvar_chave(chave, pki.SERVIDOR / "servidor.key", "SENHA_SERVIDOR")
    pki.salvar_cert(cert, pki.SERVIDOR / "servidor.pem")
    # Para o nginx: certificado do servidor seguido da intermediária.
    pki.escrever(pki.SERVIDOR / "servidor-cadeia.pem",
                 cert.public_bytes(serialization.Encoding.PEM)
                 + cert_inter.public_bytes(serialization.Encoding.PEM))
    print(f"[AC] Certificado do servidor emitido: serial {pki.serial_hex(cert.serial_number)}, "
          f"válido até {cert.not_valid_after_utc:%d/%m/%Y}")
    print(f"[AC] Arquivos em {pki.SERVIDOR}: servidor.key (cifrada), servidor.pem, servidor-cadeia.pem")


if __name__ == "__main__":
    executar(main)

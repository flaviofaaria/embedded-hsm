from pathlib import Path
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import subprocess
import sys
import uuid

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

if len(sys.argv) != 2:
    raise SystemExit("Uso: emitir_certificado.py ARQUIVO_CSR")

pasta = Path(__file__).resolve().parent.parent
origem = Path(sys.argv[1]).expanduser().resolve()
csr_bytes = origem.read_bytes()
csr = x509.load_pem_x509_csr(csr_bytes)

if not csr.is_signature_valid:
    raise SystemExit("ERRO: assinatura da CSR invalida.")

raw = bytes.fromhex((pasta / "publica_slot0.hex").read_text())
publica_hw = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + raw
)
if csr.public_key().public_numbers() != publica_hw.public_numbers():
    raise SystemExit("ERRO: chave da CSR diferente da referencia do chip.")

nomes = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
if len(nomes) != 1 or nomes[0].value != "embedded-hsm.local":
    raise SystemExit("ERRO: identificacao da CSR diferente da esperada.")

identificador = (
    datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
)
saida = pasta / "x509" / ("emissao_" + identificador)
saida.mkdir(mode=0o700)
(saida / "csr_utilizada.pem").write_bytes(csr_bytes)

def uso_chave(ca):
    return x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=None,
        decipher_only=None
    )

agora = datetime.now(timezone.utc)
privada_ca = ec.generate_private_key(ec.SECP256R1())
nome_ca = x509.Name([
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TCC UNAERP"),
    x509.NameAttribute(
        NameOID.COMMON_NAME, "CA Laboratorio TCC Flavio e Mateus"
    )
])

certificado_ca = (
    x509.CertificateBuilder()
    .subject_name(nome_ca)
    .issuer_name(nome_ca)
    .public_key(privada_ca.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(agora - timedelta(minutes=5))
    .not_valid_after(agora + timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
    .add_extension(uso_chave(True), True)
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(privada_ca.public_key()),
        False
    )
    .add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(
            privada_ca.public_key()
        ), False
    )
    .sign(privada_ca, hashes.SHA256())
)

certificado = (
    x509.CertificateBuilder()
    .subject_name(csr.subject)
    .issuer_name(certificado_ca.subject)
    .public_key(csr.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(agora - timedelta(minutes=5))
    .not_valid_after(agora + timedelta(days=90))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
    .add_extension(uso_chave(False), True)
    .add_extension(x509.ExtendedKeyUsage([
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH
    ]), False)
    .add_extension(x509.SubjectAlternativeName([
        x509.DNSName("embedded-hsm.local"),
        x509.DNSName("embedded-hsm")
    ]), False)
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), False
    )
    .add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(
            privada_ca.public_key()
        ), False
    )
    .sign(privada_ca, hashes.SHA256())
)

pem_privada_ca = privada_ca.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()
)
fd = os.open(
    saida / "ca_privada.pem",
    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
    0o600
)
with os.fdopen(fd, "wb") as arquivo:
    arquivo.write(pem_privada_ca)

pem_ca = certificado_ca.public_bytes(serialization.Encoding.PEM)
pem_certificado = certificado.public_bytes(serialization.Encoding.PEM)

arquivo_ca = saida / "ca_certificado.pem"
arquivo_certificado = saida / "embedded-hsm_certificado.pem"
arquivo_ca.write_bytes(pem_ca)
arquivo_certificado.write_bytes(pem_certificado)
(saida / "embedded-hsm_certificado.der").write_bytes(
    certificado.public_bytes(serialization.Encoding.DER)
)
(saida / "cadeia.pem").write_bytes(pem_certificado + pem_ca)

# Verificacao das assinaturas da CA e do certificado emitido.
for item in [certificado_ca, certificado]:
    certificado_ca.public_key().verify(
        item.signature,
        item.tbs_certificate_bytes,
        ec.ECDSA(item.signature_hash_algorithm)
    )

if certificado.public_key().public_numbers() != publica_hw.public_numbers():
    raise SystemExit("ERRO: certificado diferente da chave do chip.")

print("Python: assinaturas e chave publica do certificado conferidas.")

for finalidade in ["sslserver", "sslclient"]:
    comando = [
        "openssl", "verify", "-x509_strict", "-check_ss_sig",
        "-CAfile", str(arquivo_ca),
        "-purpose", finalidade
    ]
    if finalidade == "sslserver":
        comando += ["-verify_hostname", "embedded-hsm.local"]
    comando.append(str(arquivo_certificado))

    resultado = subprocess.run(
        comando, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    (saida / f"verificacao_{finalidade}.log").write_text(resultado.stdout)
    print(f"{finalidade}: {resultado.stdout.strip()}")

    if resultado.returncode != 0:
        raise SystemExit("ERRO: OpenSSL rejeitou o certificado.")

detalhes = subprocess.run(
    ["openssl", "x509", "-in", str(arquivo_certificado), "-noout", "-text"],
    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
)
(saida / "detalhes_certificado.txt").write_text(detalhes.stdout)
if detalhes.returncode != 0:
    raise SystemExit("ERRO: leitura dos detalhes do certificado falhou.")

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "csr_origem": str(origem),
    "sha256_csr_pem": hashlib.sha256(csr_bytes).hexdigest(),
    "subject": certificado.subject.rfc4514_string(),
    "issuer": certificado.issuer.rfc4514_string(),
    "serial_certificado": str(certificado.serial_number),
    "validade_inicio_utc": certificado.not_valid_before_utc.isoformat(),
    "validade_fim_utc": certificado.not_valid_after_utc.isoformat(),
    "sha256_certificado": certificado.fingerprint(hashes.SHA256()).hex(),
    "chave_publica_corresponde_ao_slot0": True,
    "chave_da_ca": "Gerada em software para o laboratorio",
    "csr_assinatura_valida": True,
    "verificacao_python": True,
    "verificacao_openssl_sslserver_hostname": True,
    "verificacao_openssl_sslclient": True
}
(saida / "resultado.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

print("SUCESSO: certificado X.509 emitido e validado.")
print("Chave publica: correspondente ao slot 0 do ATECC608.")
print("Certificado:", arquivo_certificado)
print("CA:", arquivo_ca)
print("Evidencias:", saida)

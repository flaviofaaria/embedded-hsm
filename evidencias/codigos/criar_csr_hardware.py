from pathlib import Path
from datetime import datetime
import hashlib
import json
import shutil
import subprocess
import uuid

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

base = Path(__file__).resolve().parents[2]
pasta = base / "evidencias"

publica_raw = bytes.fromhex((pasta / "publica_slot0.hex").read_text())
if len(publica_raw) != 64:
    raise SystemExit("ERRO: chave publica invalida.")

publica = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + publica_raw
)

def der(tag, conteudo):
    tamanho = len(conteudo)
    if tamanho < 128:
        comprimento = bytes([tamanho])
    else:
        bruto = tamanho.to_bytes((tamanho.bit_length() + 7) // 8, "big")
        comprimento = bytes([0x80 | len(bruto)]) + bruto
    return bytes([tag]) + comprimento + conteudo

identidade = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Sao Paulo"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "Ribeirao Preto"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UNAERP"),
    x509.NameAttribute(
        NameOID.ORGANIZATIONAL_UNIT_NAME, "TCC Engenharia de Computacao"
    ),
    x509.NameAttribute(NameOID.COMMON_NAME, "embedded-hsm.local"),
    x509.NameAttribute(NameOID.SERIAL_NUMBER, "0123C90740F6D263EE")
])

spki = publica.public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo
)

# PKCS#10: versao zero, identidade, chave publica e atributos vazios.
informacao = der(
    0x30,
    b"\x02\x01\x00" + identidade.public_bytes() + spki + b"\xa0\x00"
)

identificador = (
    datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
)
execucao = pasta / "x509" / ("csr_" + identificador)
dados = execucao / "evidencias"
dados.mkdir(parents=True)

(execucao / "certification_request_info.der").write_bytes(informacao)

# Entradas utilizadas pelo programa de assinatura ja validado.
(dados / "mensagem.txt").write_bytes(informacao)
(dados / "mensagem.sha256.bin").write_bytes(
    hashlib.sha256(informacao).digest()
)
(dados / "publica_slot0.hex").write_text(
    publica_raw.hex().upper() + "\n"
)

assinador = execucao / "assinar_hash"
shutil.copy2(base / "assinar_hash", assinador)
shutil.copy2(base / "assinar_hash.c", execucao / "assinar_hash.c")

print("Solicitando assinatura da CSR ao slot 0...", flush=True)
resultado = subprocess.run(
    ["sudo", str(assinador), "--assinar"],
    cwd=execucao,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT
)
(execucao / "assinatura_hardware.log").write_text(resultado.stdout)
print(resultado.stdout, end="", flush=True)

if resultado.returncode != 0:
    raise SystemExit("ERRO: assinatura no hardware falhou.")

raw = (dados / "assinatura_slot0.raw").read_bytes()
if len(raw) != 64:
    raise SystemExit("ERRO: tamanho da assinatura invalido.")

assinatura_der = utils.encode_dss_signature(
    int.from_bytes(raw[:32], "big"),
    int.from_bytes(raw[32:], "big")
)
(execucao / "assinatura_csr.der").write_bytes(assinatura_der)

publica.verify(
    assinatura_der, informacao, ec.ECDSA(hashes.SHA256())
)

# AlgorithmIdentifier: ecdsa-with-SHA256, parametros ausentes.
algoritmo = bytes.fromhex("300A06082A8648CE3D040302")
csr_der = der(
    0x30,
    informacao + algoritmo + der(0x03, b"\x00" + assinatura_der)
)

csr = x509.load_der_x509_csr(csr_der)

if csr.tbs_certrequest_bytes != informacao:
    raise SystemExit("ERRO: conteudo da CSR diferente do assinado.")

if csr.public_key().public_numbers() != publica.public_numbers():
    raise SystemExit("ERRO: chave publica da CSR diferente da referencia.")

if not csr.is_signature_valid:
    raise SystemExit("ERRO: assinatura da CSR invalida.")

(execucao / "embedded-hsm.csr.der").write_bytes(csr_der)
arquivo_csr = execucao / "embedded-hsm.csr.pem"
arquivo_csr.write_bytes(csr.public_bytes(serialization.Encoding.PEM))

verificacao = subprocess.run(
    ["openssl", "req", "-in", str(arquivo_csr), "-noout", "-verify"],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT
)
(execucao / "verificacao_openssl.log").write_text(verificacao.stdout)
print(verificacao.stdout, end="", flush=True)

if verificacao.returncode != 0:
    raise SystemExit("ERRO: OpenSSL rejeitou a CSR.")

detalhes = subprocess.run(
    ["openssl", "req", "-in", str(arquivo_csr), "-noout", "-text"],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT
)
(execucao / "detalhes_csr.txt").write_text(detalhes.stdout)
if detalhes.returncode != 0:
    raise SystemExit("ERRO: leitura dos detalhes da CSR falhou.")

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "tipo": "CSR PKCS#10",
    "slot": 0,
    "subject": csr.subject.rfc4514_string(),
    "algoritmo": "ECDSA P-256 com SHA-256",
    "sha256_informacao_assinada": hashlib.sha256(informacao).hexdigest(),
    "sha256_publica_raw": hashlib.sha256(publica_raw).hexdigest(),
    "sha256_csr_der": hashlib.sha256(csr_der).hexdigest(),
    "sha256_assinador": hashlib.sha256(assinador.read_bytes()).hexdigest(),
    "verificacao_python": True,
    "verificacao_openssl": True
}
(execucao / "resultado.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

print("SUCESSO: CSR assinada no slot 0 e validada por Python e OpenSSL.")
print("Identidade:", csr.subject.rfc4514_string())
print("CSR:", arquivo_csr)
print("Evidencias:", execucao)

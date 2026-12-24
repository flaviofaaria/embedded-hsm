from pathlib import Path
from datetime import datetime
import hashlib
import json
import subprocess
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

base = Path(__file__).resolve().parents[2]
pasta = base / "evidencias"
persistencia = pasta / "persistencia"

antes = json.loads(
    (persistencia / "antes_reinicio.json").read_text()
)
boot_atual = Path(
    "/proc/sys/kernel/random/boot_id"
).read_text().strip()

if boot_atual == antes["boot_id"]:
    raise SystemExit("ERRO: a reinicializacao nao foi confirmada.")

publica = bytes.fromhex(antes["publica_hex"])
if len(publica) != 64:
    raise SystemExit("ERRO: chave publica anterior invalida.")

if hashlib.sha256(publica).hexdigest() != antes["sha256_publica_raw"]:
    raise SystemExit("ERRO: registro anterior inconsistente.")

identificador = (
    datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
)
execucao = persistencia / ("execucao_" + identificador)
arquivos = execucao / "evidencias"
arquivos.mkdir(parents=True)

(arquivos / "publica_slot0.hex").write_text(
    publica.hex().upper() + "\n"
)

mensagem = (
    "TCC - teste de persistencia apos reinicializacao.\n"
    f"Boot ID: {boot_atual}\n"
    f"Execucao: {identificador}\n"
).encode("utf-8")

(arquivos / "mensagem.txt").write_bytes(mensagem)
(arquivos / "mensagem.sha256.bin").write_bytes(
    hashlib.sha256(mensagem).digest()
)

print("Reinicializacao confirmada.", flush=True)
print("Conferindo a chave no chip e assinando nova mensagem...", flush=True)

resultado = subprocess.run(
    ["sudo", str(base / "assinar_hash"), "--assinar"],
    cwd=execucao,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT
)
(arquivos / "assinatura_slot0.log").write_text(resultado.stdout)
print(resultado.stdout, end="", flush=True)

if resultado.returncode != 0:
    raise SystemExit("ERRO: programa de assinatura falhou.")

raw = (arquivos / "assinatura_slot0.raw").read_bytes()
if len(raw) != 64:
    raise SystemExit("ERRO: tamanho da assinatura invalido.")

der = utils.encode_dss_signature(
    int.from_bytes(raw[:32], "big"),
    int.from_bytes(raw[32:], "big")
)
(arquivos / "assinatura_slot0.der").write_bytes(der)

chave = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + publica
)
chave.verify(der, mensagem, ec.ECDSA(hashes.SHA256()))

(arquivos / "publica_slot0.pem").write_bytes(
    chave.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
)
(arquivos / "verificacao_python.log").write_text(
    "Nova assinatura validada com a chave publica anterior: OK\n"
)
print("Python: nova assinatura validada com a chave publica anterior.")

verificacao = subprocess.run(
    [
        "openssl", "dgst", "-sha256",
        "-verify", str(arquivos / "publica_slot0.pem"),
        "-signature", str(arquivos / "assinatura_slot0.der"),
        str(arquivos / "mensagem.txt")
    ],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT
)
(arquivos / "verificacao_openssl.log").write_text(verificacao.stdout)
print(verificacao.stdout, end="")

if verificacao.returncode != 0:
    raise SystemExit("ERRO: verificacao pelo OpenSSL falhou.")

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "boot_id_antes": antes["boot_id"],
    "boot_id_depois": boot_atual,
    "sha256_publica_raw": hashlib.sha256(publica).hexdigest(),
    "sha256_mensagem": hashlib.sha256(mensagem).hexdigest(),
    "reinicializacao_confirmada": True,
    "nova_assinatura_verificada_python": True,
    "nova_assinatura_verificada_openssl": True
}
(execucao / "resultado.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

print("SUCESSO: mesma chave publica e nova assinatura apos reinicializacao.")
print("Evidencias:", execucao)

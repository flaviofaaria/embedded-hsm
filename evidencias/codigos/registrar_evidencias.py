from pathlib import Path
from datetime import datetime
import hashlib
import json
import shutil
import subprocess
import sys
import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

base = Path(__file__).resolve().parents[2]
p = base / "evidencias"
codigos = p / "codigos"
ambiente = p / "ambiente"
ambiente.mkdir(exist_ok=True)

def comando(*args):
    return subprocess.check_output(
        args, text=True, stderr=subprocess.STDOUT
    ).strip()

for nome in [
    "diagnostico.c", "bloquear_config.c", "bloquear_dados.c",
    "gerar_chave.c", "assinar_hash.c"
]:
    shutil.copy2(base / nome, codigos / nome)

for origem in [
    base / "cryptoauthlib/build/CMakeCache.txt",
    base / "cryptoauthlib/build/lib/atca_config.h",
    base / "cryptoauthlib/lib/atca_version.h"
]:
    shutil.copy2(origem, ambiente / origem.name)

data = datetime.now().astimezone().isoformat()
metadata = {
    "data_registro": data,
    "modelo": Path("/proc/device-tree/model").read_bytes()
        .rstrip(b"\x00").decode(),
    "kernel": comando("uname", "-a"),
    "sistema": Path("/etc/os-release").read_text(),
    "compilador": comando("cc", "--version"),
    "cmake": comando("cmake", "--version"),
    "python": sys.version,
    "cryptography": cryptography.__version__,
    "openssl": comando("openssl", "version"),
    "cryptoauthlib_commit": comando(
        "git", "-C", str(base / "cryptoauthlib"), "rev-parse", "HEAD"
    ),
    "biblioteca_instalada": str(
        Path("/usr/local/lib/libcryptoauth.so").resolve()
    )
}
(ambiente / "versoes.json").write_text(
    json.dumps(metadata, indent=2, ensure_ascii=False) + "\n"
)

mensagem = (p / "mensagem.txt").read_bytes()
hash_mensagem = hashlib.sha256(mensagem).digest()
if hash_mensagem != (p / "mensagem.sha256.bin").read_bytes():
    raise SystemExit("ERRO: mensagem e hash salvo nao correspondem.")

publica = bytes.fromhex((p / "publica_slot0.hex").read_text())
raw = (p / "assinatura_slot0.raw").read_bytes()
der = (p / "assinatura_slot0.der").read_bytes()

if len(publica) != 64 or len(raw) != 64:
    raise SystemExit("ERRO: tamanho de chave publica ou assinatura invalido.")

r, s = utils.decode_dss_signature(der)
if r.to_bytes(32, "big") + s.to_bytes(32, "big") != raw:
    raise SystemExit("ERRO: assinaturas RAW e DER nao correspondem.")

chave = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + publica
)
chave.verify(der, mensagem, ec.ECDSA(hashes.SHA256()))

(p / "verificacao_python_registrada.log").write_text(
    f"Data: {data}\n"
    f"SHA-256: {hash_mensagem.hex()}\n"
    "RAW e DER correspondem.\n"
    "VERIFICACAO EXTERNA: OK\n"
)

resultado = subprocess.run(
    [
        "openssl", "dgst", "-sha256",
        "-verify", str(p / "publica_slot0.pem"),
        "-signature", str(p / "assinatura_slot0.der"),
        str(p / "mensagem.txt")
    ],
    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
)
(p / "verificacao_openssl_registrada.log").write_text(
    f"Data: {data}\n" + resultado.stdout
)
if resultado.returncode != 0:
    raise SystemExit("ERRO: verificacao OpenSSL falhou; consulte o log.")

linhas = []
for arquivo in sorted(p.rglob("*")):
    relativo = arquivo.relative_to(p)
    if not arquivo.is_file():
        continue
    if arquivo.name == "SHA256SUMS.txt" or "checkpoints" in relativo.parts:
        continue
    resumo = hashlib.sha256(arquivo.read_bytes()).hexdigest()
    linhas.append(f"{resumo}  {relativo.as_posix()}")

(p / "SHA256SUMS.txt").write_text("\n".join(linhas) + "\n")

print("Codigos e configuracao de compilacao preservados.")
print("Versoes do ambiente registradas.")
print("Assinatura novamente verificada e resultados gravados.")
print(f"Manifesto SHA-256 criado: {len(linhas)} arquivos.")

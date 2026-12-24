from pathlib import Path
from datetime import datetime
import hashlib
import json
import os
import subprocess

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

pasta = Path(__file__).resolve().parents[2] / "evidencias"
mensagem = (pasta / "mensagem.txt").read_bytes()
resumo = hashlib.sha256(mensagem).digest()

if resumo != (pasta / "mensagem.sha256.bin").read_bytes():
    raise SystemExit("ERRO: mensagem e hash registrado nao correspondem.")

saida = pasta / "software"
saida.mkdir(mode=0o700)

def salvar_privada(caminho, conteudo):
    fd = os.open(
        caminho,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )
    with os.fdopen(fd, "wb") as arquivo:
        arquivo.write(conteudo)

chave = ec.generate_private_key(ec.SECP256R1())

pem = chave.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()
)

original = saida / "chave_privada_software.pem"
salvar_privada(original, pem)

publica = chave.public_key()
(saida / "publica_software.pem").write_bytes(
    publica.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
)
(saida / "mensagem.txt").write_bytes(mensagem)
(saida / "mensagem.sha256.bin").write_bytes(resumo)

pasta_copia = saida / "copia"
pasta_copia.mkdir(mode=0o700)
copia = pasta_copia / "chave_privada_copiada.pem"
salvar_privada(copia, original.read_bytes())

if original.read_bytes() != copia.read_bytes():
    raise SystemExit("ERRO: copia diferente do arquivo original.")

print("Chave P-256 gerada em software e salva em PEM.", flush=True)
print("Copia do arquivo privado conferida.", flush=True)

resultados = []

for nome, caminho in [("original", original), ("copia", copia)]:
    carregada = serialization.load_pem_private_key(
        caminho.read_bytes(), password=None
    )

    assinatura = carregada.sign(
        resumo,
        ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    )

    publica.verify(
        assinatura,
        mensagem,
        ec.ECDSA(hashes.SHA256())
    )
    print(f"{nome}: assinatura verificada pelo Python.", flush=True)

    arquivo_assinatura = saida / f"assinatura_{nome}.der"
    arquivo_assinatura.write_bytes(assinatura)

    verificacao = subprocess.run(
        [
            "openssl", "dgst", "-sha256",
            "-verify", str(saida / "publica_software.pem"),
            "-signature", str(arquivo_assinatura),
            str(saida / "mensagem.txt")
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT
    )

    (saida / f"verificacao_openssl_{nome}.log").write_text(
        verificacao.stdout
    )
    print(f"{nome}: OpenSSL: {verificacao.stdout.strip()}", flush=True)

    if verificacao.returncode != 0:
        raise SystemExit(f"ERRO: OpenSSL rejeitou a assinatura de {nome}.")

    resultados.append({
        "origem": nome,
        "verificacao_python": True,
        "verificacao_openssl": True
    })

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "curva": "P-256",
    "hash": "SHA-256",
    "formato_chave_privada": "PKCS8 PEM sem criptografia",
    "permissoes_arquivo_privado": "0600",
    "sha256_mensagem": resumo.hex(),
    "sha256_arquivo_privado": hashlib.sha256(original.read_bytes()).hexdigest(),
    "sha256_copia": hashlib.sha256(copia.read_bytes()).hexdigest(),
    "copia_identica": True,
    "resultados": resultados
}

(saida / "resultados.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

print("SUCESSO: arquivo original e copia produziram assinaturas validas.")
print("Evidencias:", saida)

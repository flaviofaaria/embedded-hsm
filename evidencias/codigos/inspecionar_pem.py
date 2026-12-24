from pathlib import Path
from datetime import datetime
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

pasta = Path(__file__).resolve().parents[2] / "evidencias"

def identificar_publica(chave):
    dados = chave.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(dados).hexdigest()

publica_raw = bytes.fromhex((pasta / "publica_slot0.hex").read_text())
hardware = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + publica_raw
)
software = serialization.load_pem_public_key(
    (pasta / "software/publica_software.pem").read_bytes()
)

id_hardware = identificar_publica(hardware)
id_software = identificar_publica(software)

if id_hardware == id_software:
    raise SystemExit("ERRO: as chaves dos dois cenarios deveriam ser distintas.")

esperados = {
    "software/chave_privada_software.pem",
    "software/copia/chave_privada_copiada.pem"
}

registros = []
privados = set()
problemas = []

for arquivo in sorted(pasta.rglob("*.pem")):
    relativo = arquivo.relative_to(pasta).as_posix()
    if "checkpoints" in arquivo.relative_to(pasta).parts:
        continue

    dados = arquivo.read_bytes()
    item = {
        "arquivo": relativo,
        "sha256_arquivo": hashlib.sha256(dados).hexdigest()
    }

    try:
        chave = serialization.load_pem_private_key(dados, password=None)
    except TypeError:
        item["tipo"] = "inconclusivo_privada_possivelmente_criptografada"
        problemas.append(relativo)
    except ValueError:
        try:
            serialization.load_pem_public_key(dados)
            item["tipo"] = "chave_publica"
        except (ValueError, TypeError):
            item["tipo"] = "pem_nao_reconhecido"
            problemas.append(relativo)
    else:
        privados.add(relativo)
        identidade = identificar_publica(chave.public_key())
        item["tipo"] = "chave_privada"
        item["corresponde_ao_hardware"] = identidade == id_hardware
        item["corresponde_ao_software"] = identidade == id_software

        if identidade == id_hardware or identidade != id_software:
            problemas.append(relativo)

    registros.append(item)
    print(f"{relativo}: {item['tipo']}")
    if item["tipo"] == "chave_privada":
        print("  Corresponde ao hardware:", item["corresponde_ao_hardware"])
        print("  Corresponde ao software:", item["corresponde_ao_software"])

aprovado = privados == esperados and not problemas

resultado = {
    "data": datetime.now().astimezone().isoformat(),
    "escopo": "Arquivos *.pem em evidencias, excluindo checkpoints",
    "arquivos": registros,
    "problemas": problemas,
    "aprovado": aprovado
}

(pasta / "isolamento/inspecao_pem.json").write_text(
    json.dumps(resultado, indent=2, ensure_ascii=False) + "\n"
)

if not aprovado:
    raise SystemExit("INSPECAO NAO APROVADA: envie a saida para analise.")

print("SUCESSO: somente os dois arquivos privados PEM esperados.")
print("Ambos correspondem a chave em software e diferem da chave do chip.")

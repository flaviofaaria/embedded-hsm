from pathlib import Path
from datetime import datetime
import csv
import hashlib
import json
import math
import statistics
import sys
import time
import uuid
import cryptography

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

if len(sys.argv) != 2:
    raise SystemExit("Uso: comparar_desempenho.py PASTA_DA_COLETA_HARDWARE")

pasta = Path(__file__).resolve().parent.parent
hardware = Path(sys.argv[1]).expanduser().resolve()
dados = hardware / "evidencias"

mensagem = (dados / "mensagem.txt").read_bytes()
resumo_hash = hashlib.sha256(mensagem).digest()

if resumo_hash != (dados / "mensagem.sha256.bin").read_bytes():
    raise SystemExit("ERRO: mensagem e hash do hardware nao correspondem.")

if mensagem != (pasta / "mensagem.txt").read_bytes():
    raise SystemExit("ERRO: mensagem diferente da utilizada no projeto.")

publica_raw = bytes.fromhex((dados / "publica_slot0.hex").read_text())
referencia = bytes.fromhex((pasta / "publica_slot0.hex").read_text())
if publica_raw != referencia or len(publica_raw) != 64:
    raise SystemExit("ERRO: chave publica diferente da referencia.")

publica_hw = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + publica_raw
)

csv_hardware = dados / "tempos_hardware.csv"
with csv_hardware.open(newline="") as arquivo:
    linhas = list(csv.DictReader(arquivo))

if len(linhas) != 100:
    raise SystemExit("ERRO: sao necessarias 100 amostras do hardware.")

if [int(item["amostra"]) for item in linhas] != list(range(1, 101)):
    raise SystemExit("ERRO: numeracao das amostras invalida.")

amostras = []

for linha in linhas:
    numero = int(linha["amostra"])
    tempo_ns = int(linha["tempo_ns"])
    raw = bytes.fromhex(linha["assinatura_raw_hex"])

    if linha["status"] != "0" or tempo_ns <= 0 or len(raw) != 64:
        raise SystemExit(f"ERRO: amostra de hardware invalida: {numero}")

    der = utils.encode_dss_signature(
        int.from_bytes(raw[:32], "big"),
        int.from_bytes(raw[32:], "big")
    )
    publica_hw.verify(der, mensagem, ec.ECDSA(hashes.SHA256()))

    amostras.append({
        "cenario": "hardware",
        "amostra": numero,
        "tempo_ns": tempo_ns,
        "assinatura_raw_hex": raw.hex().upper(),
        "verificada": True
    })

print("Hardware: 100/100 assinaturas verificadas.", flush=True)

arquivo_privado = pasta / "software/chave_privada_software.pem"
privada_sw = serialization.load_pem_private_key(
    arquivo_privado.read_bytes(), password=None
)

if not isinstance(privada_sw, ec.EllipticCurvePrivateKey):
    raise SystemExit("ERRO: chave de software nao e uma chave ECC.")

if privada_sw.curve.name != "secp256r1":
    raise SystemExit("ERRO: chave de software nao utiliza P-256.")

publica_sw = privada_sw.public_key()
publica_sw_salva = serialization.load_pem_public_key(
    (pasta / "software/publica_software.pem").read_bytes()
)

if publica_sw.public_numbers() != publica_sw_salva.public_numbers():
    raise SystemExit("ERRO: chave de software diferente da registrada.")

if publica_sw.public_numbers() == publica_hw.public_numbers():
    raise SystemExit("ERRO: os cenarios deveriam utilizar chaves distintas.")

inicio_software = datetime.now().astimezone().isoformat()
algoritmo = ec.ECDSA(utils.Prehashed(hashes.SHA256()))

for _ in range(5):
    privada_sw.sign(resumo_hash, algoritmo)

coleta_sw = []
for numero in range(1, 101):
    inicio = time.perf_counter_ns()
    der = privada_sw.sign(resumo_hash, algoritmo)
    tempo_ns = time.perf_counter_ns() - inicio
    coleta_sw.append((numero, tempo_ns, der))

fim_software = datetime.now().astimezone().isoformat()

for numero, tempo_ns, der in coleta_sw:
    if tempo_ns <= 0:
        raise SystemExit("ERRO: tempo de software invalido.")

    publica_sw.verify(der, mensagem, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")

    amostras.append({
        "cenario": "software",
        "amostra": numero,
        "tempo_ns": tempo_ns,
        "assinatura_raw_hex": raw.hex().upper(),
        "verificada": True
    })

print("Software: 100/100 assinaturas verificadas.", flush=True)

estatisticas = []
for cenario in ["hardware", "software"]:
    tempos = sorted(
        item["tempo_ns"] / 1_000_000
        for item in amostras if item["cenario"] == cenario
    )
    estatisticas.append({
        "cenario": cenario,
        "amostras": len(tempos),
        "media_ms": statistics.mean(tempos),
        "mediana_ms": statistics.median(tempos),
        "desvio_padrao_amostral_ms": statistics.stdev(tempos),
        "minimo_ms": min(tempos),
        "p95_ms": tempos[math.ceil(0.95 * len(tempos)) - 1],
        "maximo_ms": max(tempos)
    })

identificador = (
    datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
)
saida = pasta / "desempenho" / ("comparacao_" + identificador)
saida.mkdir()

with (saida / "amostras.csv").open("w", newline="") as arquivo:
    escritor = csv.DictWriter(arquivo, fieldnames=list(amostras[0]))
    escritor.writeheader()
    escritor.writerows(amostras)

with (saida / "estatisticas.csv").open("w", newline="") as arquivo:
    escritor = csv.DictWriter(arquivo, fieldnames=list(estatisticas[0]))
    escritor.writeheader()
    escritor.writerows(estatisticas)

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "coleta_hardware": str(hardware),
    "sha256_csv_hardware": hashlib.sha256(csv_hardware.read_bytes()).hexdigest(),
    "sha256_mensagem": resumo_hash.hex(),
    "curva": "P-256",
    "hash": "SHA-256",
    "aquecimentos_por_cenario": 5,
    "assinaturas_verificadas": {"hardware": 100, "software": 100},
    "inicio_software": inicio_software,
    "fim_software": fim_software,
    "python": sys.version,
    "cryptography": cryptography.__version__,
    "p95_metodo": "Posto mais proximo: ceil(0.95 * n)",
    "medicao_hardware": "Chamada atcab_sign; CLOCK_MONOTONIC",
    "medicao_software": "Chamada privada_sw.sign sobre hash pronto; perf_counter_ns",
    "escopo": "Latencia das duas implementacoes, com suas bibliotecas",
    "estatisticas": estatisticas
}

(saida / "resultados.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

for item in estatisticas:
    print(f"\n{item['cenario'].upper()}: {item['amostras']} amostras")
    for nome, valor in item.items():
        if nome.endswith("_ms"):
            print(f"  {nome}: {valor:.6f}")

print("\nSUCESSO: 200 assinaturas verificadas e estatisticas salvas.")
print("Evidencias:", saida)

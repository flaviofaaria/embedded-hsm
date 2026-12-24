from pathlib import Path
from datetime import datetime
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

pasta = Path(__file__).resolve().parent.parent
saida = pasta / "testes_negativos"
saida.mkdir(exist_ok=True)

mensagem = (pasta / "mensagem.txt").read_bytes()
assinatura = (pasta / "assinatura_slot0.der").read_bytes()
raw = (pasta / "assinatura_slot0.raw").read_bytes()
publica = bytes.fromhex((pasta / "publica_slot0.hex").read_text())

if len(publica) != 64 or len(raw) != 64:
    raise SystemExit("ERRO: tamanho da chave ou assinatura RAW invalido.")

if hashlib.sha256(mensagem).digest() != (
    pasta / "mensagem.sha256.bin"
).read_bytes():
    raise SystemExit("ERRO: mensagem diferente do hash registrado.")

r, s = utils.decode_dss_signature(assinatura)
if r.to_bytes(32, "big") + s.to_bytes(32, "big") != raw:
    raise SystemExit("ERRO: assinatura DER diferente da RAW.")

chave = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + publica
)

mensagem_alterada = bytes([mensagem[0] ^ 1]) + mensagem[1:]
(saida / "mensagem_alterada.txt").write_bytes(mensagem_alterada)

# Altera r mantendo a estrutura DER valida.
r_alterado = 1 if r != 1 else 2
assinatura_alterada = utils.encode_dss_signature(r_alterado, s)
(saida / "assinatura_alterada.der").write_bytes(assinatura_alterada)

outra_publica = ec.generate_private_key(ec.SECP256R1()).public_key()
(saida / "outra_publica.pem").write_bytes(
    outra_publica.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )
)

casos = [
    ("controle_positivo", chave, assinatura, mensagem, True),
    ("mensagem_alterada", chave, assinatura, mensagem_alterada, False),
    ("assinatura_alterada", chave, assinatura_alterada, mensagem, False),
    ("outra_chave_publica", outra_publica, assinatura, mensagem, False),
]

resultados = []

for nome, chave_teste, assinatura_teste, mensagem_teste, esperado in casos:
    try:
        chave_teste.verify(
            assinatura_teste,
            mensagem_teste,
            ec.ECDSA(hashes.SHA256())
        )
        aceita = True
    except InvalidSignature:
        aceita = False

    passou = aceita == esperado
    resultados.append({
        "teste": nome,
        "aceitacao_esperada": esperado,
        "aceitacao_observada": aceita,
        "passou": passou
    })

    estado = "ACEITA" if aceita else "REJEITADA"
    conclusao = "OK" if passou else "FALHOU"
    print(f"{nome}: {estado} -> {conclusao}")

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "curva": "P-256",
    "hash": "SHA-256",
    "resultados": resultados
}

(saida / "resultados.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n",
    encoding="utf-8"
)

if not all(item["passou"] for item in resultados):
    raise SystemExit("FALHA: houve resultado diferente do esperado.")

print("SUCESSO: controle positivo e tres testes negativos aprovados.")

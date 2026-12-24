from pathlib import Path
from datetime import datetime
import hashlib
import json

pasta = Path(__file__).resolve().parents[2] / "evidencias"
saida = pasta / "persistencia"

publica = bytes.fromhex((pasta / "publica_slot0.hex").read_text())
if len(publica) != 64:
    raise SystemExit("ERRO: tamanho da chave publica invalido.")

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    "publica_hex": publica.hex().upper(),
    "sha256_publica_raw": hashlib.sha256(publica).hexdigest()
}

destino = saida / "antes_reinicio.json"
with destino.open("x", encoding="utf-8") as arquivo:
    json.dump(registro, arquivo, indent=2, ensure_ascii=False)
    arquivo.write("\n")

print("Estado anterior salvo.")
print("Boot ID:", registro["boot_id"])
print("SHA-256 da chave publica:", registro["sha256_publica_raw"])

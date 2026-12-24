#!/usr/bin/env bash
set -euo pipefail

base_hsm="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
fonte_hsm="$base_hsm/cryptoauthlib"
build_hsm="$fonte_hsm/build_pkcs11"
prefixo_hsm="$base_hsm/pkcs11_local"
evidencias_hsm="$base_hsm/evidencias/integracao_tls"

mkdir -p "$evidencias_hsm"

echo "Instalando dependencias..."
sudo apt-get update
sudo apt-get install -y libssl-dev opensc libengine-pkcs11-openssl

git -C "$fonte_hsm" rev-parse HEAD \
  > "$evidencias_hsm/commit_compilacao_pkcs11.txt"

echo "Configurando compilacao PKCS11..."
cmake -S "$fonte_hsm" -B "$build_hsm" \
  -DATCA_HAL_I2C=ON \
  -DATCA_ATECC608_SUPPORT=ON \
  -DATCA_BUILD_SHARED_LIBS=ON \
  -DATCA_USE_ATCAB_FUNCTIONS=ON \
  -DATCA_PKCS11=ON \
  -DATCA_OPENSSL=ON \
  -DPKCS11_TOKEN_INIT_SUPPORT=OFF \
  -DPKCS11_LOCK_PIN_SLOT=OFF \
  -DBUILD_TESTS=OFF \
  -DCMAKE_INSTALL_PREFIX="$prefixo_hsm" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DDEFAULT_LIB_PATH="$prefixo_hsm/lib" \
  -DDEFAULT_INC_PATH="$prefixo_hsm/include/cryptoauthlib" \
  -DDEFAULT_CONF_PATH="$prefixo_hsm/etc/cryptoauthlib" \
  -DDEFAULT_STORE_PATH="$prefixo_hsm/var/lib/cryptoauthlib"

echo "Compilando..."
cmake --build "$build_hsm" -j2

echo "Instalando na pasta do projeto..."
cmake --install "$build_hsm"

cp "$build_hsm/CMakeCache.txt" \
  "$evidencias_hsm/CMakeCache_pkcs11.txt"

cp "$build_hsm/lib/atca_config.h" \
  "$evidencias_hsm/atca_config_pkcs11.h"

cp "$build_hsm/lib/pkcs11_config.h" \
  "$evidencias_hsm/pkcs11_config.h"

python3 - "$prefixo_hsm" "$evidencias_hsm" <<'PY'
from pathlib import Path
from datetime import datetime
import hashlib
import json
import subprocess
import sys

prefixo = Path(sys.argv[1])
evidencias = Path(sys.argv[2])
biblioteca = (prefixo / "lib/libcryptoauth.so").resolve(strict=True)

resultado = subprocess.run(
    ["nm", "-D", "--defined-only", str(biblioteca)],
    text=True, capture_output=True, check=True
)

simbolos = {
    linha.split()[-1]
    for linha in resultado.stdout.splitlines()
    if linha.split()
}

if "C_GetFunctionList" not in simbolos:
    raise SystemExit("ERRO: biblioteca sem a interface PKCS11 esperada.")

selecionados = [
    linha for linha in resultado.stdout.splitlines()
    if any(nome in linha for nome in [
        "C_GetFunctionList", "C_Initialize",
        "C_OpenSession", "C_FindObjects", "C_Sign"
    ])
]
(evidencias / "simbolos_pkcs11.txt").write_text(
    "\n".join(selecionados) + "\n"
)

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "biblioteca": str(biblioteca),
    "sha256_biblioteca": hashlib.sha256(biblioteca.read_bytes()).hexdigest(),
    "C_GetFunctionList_presente": True,
    "configuracao": str(
        prefixo / "etc/cryptoauthlib/cryptoauthlib.conf"
    ),
    "filestore": str(prefixo / "var/lib/cryptoauthlib")
}
(evidencias / "compilacao_pkcs11.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

print("Biblioteca:", biblioteca)
print("C_GetFunctionList: presente")
print("SUCESSO: biblioteca PKCS11 compilada e instalada na pasta do projeto.")
PY

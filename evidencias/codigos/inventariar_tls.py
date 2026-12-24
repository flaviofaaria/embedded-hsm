from pathlib import Path
from datetime import datetime
import json
import shutil
import subprocess

base = Path(__file__).resolve().parents[2]
saida = base / "evidencias/integracao_tls"
saida.mkdir(exist_ok=True)

registros = []

def consultar(nome, comando, filtro=None):
    print(f"\n[{nome}]", flush=True)
    try:
        resultado = subprocess.run(
            comando, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        codigo = resultado.returncode
        texto = resultado.stdout
    except OSError as erro:
        codigo = None
        texto = str(erro)

    registros.append({
        "consulta": nome,
        "comando": comando,
        "retorno": codigo,
        "saida": texto
    })

    exibido = texto
    if filtro is not None and codigo == 0:
        exibido = "\n".join(
            linha for linha in texto.splitlines()
            if any(item in linha for item in filtro)
        )
    print(exibido.strip() or "(nenhum item correspondente)")

consultar("OPENSSL", ["openssl", "version", "-a"])
consultar("PROVIDERS", ["openssl", "list", "-providers"])
consultar("ENGINES", ["openssl", "engine", "-t", "-c"])

ferramentas = {
    nome: shutil.which(nome)
    for nome in ["cc", "cmake", "nm", "pkg-config", "pkcs11-tool", "p11tool"]
}
print("\n[FERRAMENTAS]")
for nome, caminho in ferramentas.items():
    print(f"{nome}: {caminho or 'ausente'}")

cache = base / "cryptoauthlib/build/CMakeCache.txt"
palavras = (
    "PKCS11", "OPENSSL", "MBEDTLS", "ATCA_HAL_I2C",
    "ATCA_ATECC608", "CMAKE_INSTALL_PREFIX", "BUILD_SHARED"
)
opcoes = [
    linha for linha in cache.read_text().splitlines()
    if linha and not linha.startswith(("//", "#"))
    and any(palavra in linha for palavra in palavras)
]
print("\n[COMPILACAO_CRYPTOAUTHLIB]")
print("\n".join(opcoes))

biblioteca = Path("/usr/local/lib/libcryptoauth.so")
if biblioteca.exists() and ferramentas["nm"]:
    consultar(
        "SIMBOLOS_PKCS11",
        ["nm", "-D", "--defined-only", str(biblioteca.resolve())],
        ["C_GetFunctionList", "C_Initialize", "C_OpenSession",
         "C_FindObjects", "C_Sign"]
    )

consultar(
    "PACOTES",
    ["dpkg-query", "-W",
     "-f=${Package} ${Status} ${Version}\n",
     "libssl-dev", "libp11*", "opensc*", "*pkcs11*"]
)

registro = {
    "data": datetime.now().astimezone().isoformat(),
    "ferramentas": ferramentas,
    "opcoes_compilacao": opcoes,
    "consultas": registros
}
(saida / "inventario.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

print("\nINVENTARIO SALVO: ferramentas ausentes serao avaliadas na proxima etapa.")

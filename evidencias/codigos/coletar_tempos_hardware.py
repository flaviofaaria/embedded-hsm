from pathlib import Path
from datetime import datetime
import csv
import hashlib
import json
import shutil
import subprocess
import uuid

base = Path(__file__).resolve().parents[2]
pasta = base / "evidencias"
texto = (base / "assinar_hash.c").read_text()

marcador = "CONSULTAR(atcab_sign(0, hash, assinatura));"
if texto.count(marcador) != 1 or "atcab_genkey(" in texto:
    raise SystemExit("INTERROMPIDO: programa diferente do esperado.")

auxiliar = r'''
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include "cryptoauthlib.h"

static ATCA_STATUS medir_assinaturas(
    const uint8_t hash[32], uint8_t assinatura[64])
{
    FILE *csv = fopen("evidencias/tempos_hardware.csv", "wx");
    if (csv == NULL) {
        perror("Criacao do CSV");
        return ATCA_FUNC_FAIL;
    }

    ATCA_STATUS status = ATCA_SUCCESS;

    for (unsigned i = 0; i < 5; i++) {
        status = atcab_sign(0, hash, assinatura);
        if (status != ATCA_SUCCESS) {
            printf("Falha no aquecimento %u: %d\n", i + 1, (int)status);
            fclose(csv);
            return status;
        }
    }

    fprintf(csv, "amostra,tempo_ns,status,assinatura_raw_hex\n");

    for (unsigned i = 0; i < 100; i++) {
        struct timespec inicio, fim;

        if (clock_gettime(CLOCK_MONOTONIC, &inicio) != 0) {
            perror("Relogio inicial");
            fclose(csv);
            return ATCA_FUNC_FAIL;
        }

        status = atcab_sign(0, hash, assinatura);

        if (clock_gettime(CLOCK_MONOTONIC, &fim) != 0) {
            perror("Relogio final");
            fclose(csv);
            return ATCA_FUNC_FAIL;
        }

        long long ns =
            ((long long)fim.tv_sec - (long long)inicio.tv_sec)
            * 1000000000LL
            + ((long long)fim.tv_nsec - (long long)inicio.tv_nsec);

        if (ns < 0) {
            fclose(csv);
            return ATCA_FUNC_FAIL;
        }

        fprintf(csv, "%u,%lld,%d,", i + 1, ns, (int)status);
        if (status == ATCA_SUCCESS) {
            for (unsigned j = 0; j < 64; j++)
                fprintf(csv, "%02X", (unsigned)assinatura[j]);
        }
        fputc('\n', csv);

        if (status != ATCA_SUCCESS) {
            printf("Falha na amostra %u: %d\n", i + 1, (int)status);
            fclose(csv);
            return status;
        }
    }

    int erro = ferror(csv);
    if (fclose(csv) != 0 || erro)
        return ATCA_FUNC_FAIL;

    puts("Coleta: 5 aquecimentos e 100 assinaturas medidas.");
    return ATCA_SUCCESS;
}
'''

instrumentado = auxiliar + texto.replace(
    marcador,
    "CONSULTAR(medir_assinaturas(hash, assinatura));",
    1
)

identificador = (
    datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
)
execucao = pasta / "desempenho" / ("hardware_" + identificador)
dados = execucao / "evidencias"
dados.mkdir(parents=True)

for nome in [
    "publica_slot0.hex",
    "mensagem.txt",
    "mensagem.sha256.bin"
]:
    shutil.copy2(pasta / nome, dados / nome)

mensagem = (dados / "mensagem.txt").read_bytes()
if hashlib.sha256(mensagem).digest() != (
    dados / "mensagem.sha256.bin"
).read_bytes():
    raise SystemExit("ERRO: mensagem e hash nao correspondem.")

(execucao / "assinar_hash_base.c").write_text(texto)
fonte = execucao / "benchmark_hardware.c"
fonte.write_text(instrumentado)
binario = execucao / "benchmark_hardware"

compilacao = subprocess.run(
    [
        "cc", str(fonte), "-o", str(binario),
        "-iquote" + str(base),
        "-I" + str(base / "cryptoauthlib/lib"),
        "-I" + str(base / "cryptoauthlib/build/lib"),
        "-L/usr/local/lib",
        "-Wl,-rpath,/usr/local/lib",
        "-lcryptoauth"
    ],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT
)
(execucao / "compilacao.log").write_text(compilacao.stdout)

if compilacao.returncode != 0:
    print(compilacao.stdout)
    raise SystemExit("ERRO: compilacao falhou.")

registro = {
    "inicio": datetime.now().astimezone().isoformat(),
    "aquecimentos": 5,
    "amostras_planejadas": 100,
    "operacao_cronometrada": "atcab_sign(0, hash, assinatura)",
    "relogio": "CLOCK_MONOTONIC",
    "unidade_csv": "nanosegundos",
    "sha256_mensagem": hashlib.sha256(mensagem).hexdigest(),
    "sha256_fonte": hashlib.sha256(fonte.read_bytes()).hexdigest(),
    "sha256_binario": hashlib.sha256(binario.read_bytes()).hexdigest()
}

print("Executando coleta no hardware...", flush=True)
resultado = subprocess.run(
    ["sudo", str(binario), "--assinar"],
    cwd=execucao,
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT
)
(execucao / "execucao.log").write_text(resultado.stdout)
print(resultado.stdout, end="", flush=True)

registro["fim"] = datetime.now().astimezone().isoformat()
registro["retorno_programa"] = resultado.returncode
(execucao / "metadados.json").write_text(
    json.dumps(registro, indent=2, ensure_ascii=False) + "\n"
)

if resultado.returncode != 0:
    raise SystemExit("ERRO: coleta interrompida; envie a saida.")

with (dados / "tempos_hardware.csv").open(newline="") as arquivo:
    linhas = list(csv.DictReader(arquivo))

if len(linhas) != 100 or any(linha["status"] != "0" for linha in linhas):
    raise SystemExit("ERRO: quantidade ou retornos diferentes do esperado.")

print("COLETA CONCLUIDA: 100 amostras com retorno de sucesso.")
print("A verificacao criptografica das 100 assinaturas sera a proxima etapa.")
print("Evidencias:", execucao)

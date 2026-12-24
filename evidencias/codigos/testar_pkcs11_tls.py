from pathlib import Path
from datetime import datetime
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

if len(sys.argv) != 2:
    raise SystemExit("Uso: testar_pkcs11_tls.py PASTA_DO_CERTIFICADO")

base = Path(__file__).resolve().parents[2]
pasta = base / "evidencias"
emissao = Path(sys.argv[1]).expanduser().resolve()
certificado = emissao / "embedded-hsm_certificado.pem"
ca = emissao / "ca_certificado.pem"
prefixo = base / "pkcs11_local"
biblioteca = (prefixo / "lib/libcryptoauth.so").resolve(strict=True)

identificador = (
    datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:8]
)
saida = pasta / "integracao_tls" / ("execucao_" + identificador)
saida.mkdir(parents=True)
print("Evidencias desta execucao:", saida, flush=True)

estado = {
    "inicio": datetime.now().astimezone().isoformat(),
    "biblioteca": str(biblioteca),
    "sha256_biblioteca": hashlib.sha256(biblioteca.read_bytes()).hexdigest(),
    "certificado": str(certificado),
    "integracao": "engine pkcs11/libp11 + CryptoAuthLib",
    "etapas": []
}

def salvar():
    (saida / "resultado.json").write_text(
        json.dumps(estado, indent=2, ensure_ascii=False) + "\n"
    )

def executar(nome, comando, ambiente=None):
    resultado = subprocess.run(
        comando, env=ambiente, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=60
    )
    log = saida / (nome + ".log")
    log.write_text(resultado.stdout)
    estado["etapas"].append({
        "nome": nome,
        "comando": comando,
        "retorno": resultado.returncode,
        "log": str(log)
    })
    salvar()
    print(f"{nome}: retorno {resultado.returncode}", flush=True)
    if resultado.returncode != 0:
        print(resultado.stdout, flush=True)
        raise SystemExit(f"ERRO na etapa {nome}. Log: {log}")
    return resultado.stdout

raw_publica = bytes.fromhex((pasta / "publica_slot0.hex").read_text())
publica = ec.EllipticCurvePublicKey.from_encoded_point(
    ec.SECP256R1(), b"\x04" + raw_publica
)
cert = x509.load_pem_x509_certificate(certificado.read_bytes())
if cert.public_key().public_numbers() != publica.public_numbers():
    raise SystemExit("ERRO: certificado diferente da chave de referencia.")

mensagem = (pasta / "mensagem.txt").read_bytes()
resumo = hashlib.sha256(mensagem).digest()
(saida / "mensagem.txt").write_bytes(mensagem)
(saida / "mensagem.sha256.bin").write_bytes(resumo)

# Configuracao local: referencia a chave existente no slot 0.
conf_dir = prefixo / "etc/cryptoauthlib"
store = prefixo / "var/lib/cryptoauthlib"
conf_dir.mkdir(parents=True, exist_ok=True)
store.mkdir(parents=True, exist_ok=True)
conf = conf_dir / "cryptoauthlib.conf"
slot = store / "0.conf"

for arquivo in [conf, slot]:
    if arquivo.exists():
        shutil.copy2(arquivo, saida / ("antes_" + arquivo.name))

conf.write_text(f"filestore = {store}\n")
slot.write_text(
    "interface = i2c,0xC0,1,100000\n"
    "device = ATECC608A\n"
    "label = embedded-hsm\n"
    "object = private,device,0\n"
)
shutil.copy2(conf, saida / "cryptoauthlib.conf")
shutil.copy2(slot, saida / "0.conf")

executar("slots_pkcs11", [
    "pkcs11-tool", "--module", str(biblioteca), "--list-slots"
])

assinatura_raw = saida / "assinatura_pkcs11.raw"
executar("assinatura_pkcs11", [
    "pkcs11-tool", "--module", str(biblioteca),
    "--slot", "0", "--sign", "--mechanism", "ECDSA",
    "--type", "privkey", "--label", "device",
    "--input-file", str(saida / "mensagem.sha256.bin"),
    "--output-file", str(assinatura_raw)
])

raw = assinatura_raw.read_bytes()
if len(raw) != 64:
    raise SystemExit("ERRO: assinatura PKCS11 com tamanho inesperado.")

der = utils.encode_dss_signature(
    int.from_bytes(raw[:32], "big"),
    int.from_bytes(raw[32:], "big")
)
publica.verify(der, mensagem, ec.ECDSA(hashes.SHA256()))
(saida / "assinatura_pkcs11.der").write_bytes(der)
estado["assinatura_pkcs11_verificada"] = True
salvar()
print("ASSINATURA PKCS11: OK", flush=True)

# Localiza o engine instalado pelo pacote Debian.
arquivos_engine = subprocess.check_output(
    ["dpkg", "-L", "libengine-pkcs11-openssl"], text=True
).splitlines()
candidatos = [
    Path(item) for item in arquivos_engine
    if item.endswith(("/pkcs11.so", "/libpkcs11.so"))
    and Path(item).exists()
]
if not candidatos:
    raise SystemExit("ERRO: engine pkcs11 nao encontrado.")
engine = candidatos[0].resolve()

openssl_conf = saida / "openssl_pkcs11.cnf"
openssl_conf.write_text(
    "openssl_conf = openssl_init\n"
    "[openssl_init]\n"
    "engines = engines\n"
    "providers = providers\n"
    "[providers]\n"
    "default = default_provider\n"
    "[default_provider]\n"
    "activate = 1\n"
    "[engines]\n"
    "pkcs11 = pkcs11_engine\n"
    "[pkcs11_engine]\n"
    "engine_id = pkcs11\n"
    f"dynamic_path = {engine}\n"
    f"MODULE_PATH = {biblioteca}\n"
    "init = 0\n"
)
ambiente = dict(os.environ)
ambiente["OPENSSL_CONF"] = str(openssl_conf)

executar(
    "engine_pkcs11",
    ["openssl", "engine", "pkcs11", "-t", "-c"],
    ambiente
)

with socket.socket() as reserva:
    reserva.bind(("127.0.0.1", 0))
    porta = reserva.getsockname()[1]

uri = "pkcs11:token=embedded-hsm;object=device;type=private"
comando_servidor = [
    "openssl", "s_server",
    "-accept", f"127.0.0.1:{porta}",
    "-cert", str(certificado),
    "-engine", "pkcs11", "-keyform", "ENGINE", "-key", uri,
    "-tls1_3", "-www", "-naccept", "1", "-num_tickets", "0"
]
estado["comando_servidor"] = comando_servidor
salvar()

log_servidor = saida / "servidor_tls.log"
print("Iniciando servidor TLS local...", flush=True)

with log_servidor.open("wb") as log:
    servidor = subprocess.Popen(
        comando_servidor,
        env=ambiente,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT
    )
    try:
        for _ in range(100):
            if servidor.poll() is not None:
                raise RuntimeError("Servidor encerrou antes da conexao.")
            if "ACCEPT" in log_servidor.read_text(errors="replace"):
                break
            time.sleep(0.1)
        else:
            raise TimeoutError("Servidor nao ficou pronto em 10 segundos.")

        contexto = ssl.create_default_context(cafile=str(ca))
        contexto.minimum_version = ssl.TLSVersion.TLSv1_3
        contexto.maximum_version = ssl.TLSVersion.TLSv1_3

        with socket.create_connection(("127.0.0.1", porta), timeout=15) as tcp:
            with contexto.wrap_socket(
                tcp, server_hostname="embedded-hsm.local"
            ) as tls:
                recebido = tls.getpeercert(binary_form=True)
                esperado = cert.public_bytes(serialization.Encoding.DER)
                if recebido != esperado:
                    raise RuntimeError("Certificado recebido diferente do emitido.")

                estado["tls_versao"] = tls.version()
                estado["tls_cifra"] = tls.cipher()
                estado["certificado_e_hostname_validados"] = True

                tls.sendall(
                    b"GET / HTTP/1.0\r\nHost: embedded-hsm.local\r\n\r\n"
                )
                partes = []
                while True:
                    parte = tls.recv(16384)
                    if not parte:
                        break
                    partes.append(parte)

        resposta = b"".join(partes)
        (saida / "resposta_http.bin").write_bytes(resposta)
        if not resposta.startswith(b"HTTP/1.0 200"):
            raise RuntimeError("Resposta HTTP diferente da esperada.")

        codigo = servidor.wait(timeout=10)
        if codigo != 0:
            raise RuntimeError(f"Servidor encerrou com retorno {codigo}.")

        estado["tls_concluido"] = True
        estado["http_status"] = resposta.split(b"\r\n", 1)[0].decode()
        estado["offload"] = (
            "Autenticacao ECDSA pela chave PKCS11 do slot 0; "
            "demais operacoes TLS pela pilha de software."
        )
        estado["fim"] = datetime.now().astimezone().isoformat()
        salvar()

    except Exception as erro:
        estado["tls_concluido"] = False
        estado["erro"] = str(erro)
        salvar()
        print(log_servidor.read_text(errors="replace"), flush=True)
        raise
    finally:
        if servidor.poll() is None:
            servidor.terminate()
            try:
                servidor.wait(timeout=5)
            except subprocess.TimeoutExpired:
                servidor.kill()
                servidor.wait(timeout=5)

print("TLS:", estado["tls_versao"])
print("Cifra:", estado["tls_cifra"][0])
print("Certificado e hostname: VALIDADOS")
print("HTTP:", estado["http_status"])
print("SUCESSO: assinatura PKCS11 e conexao TLS com chave do ATECC608.")
print("Evidencias:", saida)

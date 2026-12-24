#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "cryptoauthlib.h"
#include "hsm_lab_config.h"

#define CONSULTAR(chamada) do { \
    status = (chamada); \
    printf("%s -> 0x%02X\n", #chamada, (unsigned)status); \
    if (status != ATCA_SUCCESS) goto finalizar; \
} while (0)

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "--assinar") != 0) {
        puts("Uso: ./assinar_hash --assinar");
        return 2;
    }

    ATCAIfaceCfg cfg = cfg_ateccx08a_i2c_default;
    ATCA_IFACECFG_VALUE(&cfg, atcai2c.bus) = 1;
    ATCA_IFACECFG_VALUE(&cfg, atcai2c.baud) = 100000;
    ATCA_IFACECFG_I2C_ADDRESS(&cfg) = 0xC0;
    cfg.wake_delay = 3000;

    uint8_t serial[9], config[128], publica[64], releitura[64];
    const uint8_t esperado[9] = HSM_LAB_SERIAL;
    FILE *arquivo = NULL;
    int resultado = 1;
    ATCA_STATUS status = atcab_init(&cfg);
    printf("Inicializacao -> 0x%02X\n", (unsigned)status);
    if (status != ATCA_SUCCESS) return 1;

    CONSULTAR(atcab_read_serial_number(serial));
    CONSULTAR(atcab_read_config_zone(config));
    if (memcmp(serial, esperado, sizeof(serial)) != 0 ||
        config[86] != 0x00 || config[87] != 0x00 ||
        config[20] != 0x83 || config[21] != 0x20 ||
        config[96] != 0x33 || config[97] != 0x00) {
        puts("INTERROMPIDO: dispositivo ou estado do slot diferente do esperado.");
        goto finalizar;
    }


    uint8_t hash[32], assinatura[64];

    arquivo = fopen("evidencias/publica_slot0.hex", "r");
    if (arquivo == NULL) {
        perror("Leitura da chave publica");
        goto finalizar;
    }
    for (size_t i = 0; i < sizeof(publica); i++) {
        if (fscanf(arquivo, "%2hhx", &publica[i]) != 1) {
            puts("ERRO: arquivo de chave publica invalido.");
            goto finalizar;
        }
    }
    fclose(arquivo);
    arquivo = NULL;

    CONSULTAR(atcab_get_pubkey(0, releitura));
    if (memcmp(publica, releitura, sizeof(publica)) != 0) {
        puts("ERRO: chave do chip diferente da chave publica salva.");
        goto finalizar;
    }
    puts("Chave publica do slot 0 conferida.");

    arquivo = fopen("evidencias/mensagem.sha256.bin", "rb");
    if (arquivo == NULL) {
        perror("Leitura do hash");
        goto finalizar;
    }
    if (fread(hash, 1, sizeof(hash), arquivo) != sizeof(hash) ||
        fgetc(arquivo) != EOF || ferror(arquivo)) {
        puts("ERRO: o hash deve conter exatamente 32 bytes.");
        goto finalizar;
    }
    fclose(arquivo);
    arquivo = NULL;

    CONSULTAR(atcab_sign(0, hash, assinatura));

    arquivo = fopen("evidencias/assinatura_slot0.raw", "wb");
    if (arquivo == NULL) {
        perror("Gravacao da assinatura");
        goto finalizar;
    }
    if (fwrite(assinatura, 1, sizeof(assinatura), arquivo) !=
            sizeof(assinatura) ||
        fflush(arquivo) != 0 || fsync(fileno(arquivo)) != 0) {
        puts("ERRO: falha ao salvar assinatura.");
        goto finalizar;
    }
    int falha = fclose(arquivo);
    arquivo = NULL;
    if (falha != 0) goto finalizar;

    puts("SUCESSO: hash assinado no slot 0; assinatura salva (64 bytes).");
    resultado = 0;

finalizar:
    if (arquivo != NULL) fclose(arquivo);
    atcab_release();
    return resultado;
}

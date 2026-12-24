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
    if (argc != 2 || strcmp(argv[1], "--gerar") != 0) {
        puts("Uso: ./gerar_chave --gerar");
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
        config[96] != 0x33 || config[97] != 0x00 ||
        (config[88] & 1) == 0) {
        puts("INTERROMPIDO: dispositivo ou estado do slot diferente do esperado.");
        goto finalizar;
    }

    arquivo = fopen("evidencias/publica_slot0.hex", "wx");
    if (arquivo == NULL) {
        perror("Geracao impedida: arquivo existente ou erro de acesso");
        goto finalizar;
    }
    if (fflush(arquivo) != 0 || fsync(fileno(arquivo)) != 0) {
        perror("Falha ao preparar registro");
        goto finalizar;
    }

    CONSULTAR(atcab_genkey(0, publica));
    CONSULTAR(atcab_get_pubkey(0, releitura));
    if (memcmp(publica, releitura, sizeof(publica)) != 0) {
        puts("INTERROMPIDO: chave publica diferente na releitura.");
        goto finalizar;
    }

    for (size_t i = 0; i < sizeof(publica); i++) {
        if (fprintf(arquivo, "%02X", (unsigned)publica[i]) < 0)
            goto finalizar;
    }
    if (fputc('\n', arquivo) == EOF || fflush(arquivo) != 0 ||
        fsync(fileno(arquivo)) != 0) {
        perror("Falha ao salvar chave publica");
        goto finalizar;
    }
    int erro_fechamento = fclose(arquivo);
    arquivo = NULL;
    if (erro_fechamento != 0) goto finalizar;

    printf("Chave publica, X seguido de Y: ");
    for (size_t i = 0; i < sizeof(publica); i++)
        printf("%02X", (unsigned)publica[i]);
    puts("\nSUCESSO: chave gerada no slot 0 e chave publica conferida e salva.");
    resultado = 0;

finalizar:
    if (arquivo != NULL) fclose(arquivo);
    atcab_release();
    return resultado;
}

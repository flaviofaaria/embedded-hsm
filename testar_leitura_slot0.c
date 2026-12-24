#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "cryptoauthlib.h"
#include "hsm_lab_config.h"

#define CONSULTAR(chamada) do { \
    status = (chamada); \
    printf("%s -> %d (0x%02X)\n", #chamada, \
           (int)status, (unsigned)(uint8_t)status); \
    if (status != ATCA_SUCCESS) goto finalizar; \
} while (0)

int main(void)
{
    uint8_t referencia[64], publica[64];
    uint8_t serial[9], config[128], buffer[32];
    const uint8_t serial_esperado[9] = HSM_LAB_SERIAL;
    int resultado = 1;
    int rejeicoes = 0;

    FILE *arquivo = fopen("evidencias/publica_slot0.hex", "r");
    if (arquivo == NULL) {
        perror("Leitura da chave publica de referencia");
        return 1;
    }

    for (size_t i = 0; i < sizeof(referencia); i++) {
        if (fscanf(arquivo, "%2hhx", &referencia[i]) != 1) {
            fclose(arquivo);
            puts("ERRO: arquivo de chave publica invalido.");
            return 1;
        }
    }
    fclose(arquivo);

    ATCAIfaceCfg cfg = cfg_ateccx08a_i2c_default;
    ATCA_IFACECFG_VALUE(&cfg, atcai2c.bus) = 1;
    ATCA_IFACECFG_VALUE(&cfg, atcai2c.baud) = 100000;
    ATCA_IFACECFG_I2C_ADDRESS(&cfg) = 0xC0;
    cfg.wake_delay = 3000;

    ATCA_STATUS status = atcab_init(&cfg);
    printf("Inicializacao -> %d (0x%02X)\n",
           (int)status, (unsigned)(uint8_t)status);
    if (status != ATCA_SUCCESS) return 1;

    CONSULTAR(atcab_read_serial_number(serial));
    CONSULTAR(atcab_read_config_zone(config));

    if (memcmp(serial, serial_esperado, sizeof(serial)) != 0 ||
        config[86] != 0x00 || config[87] != 0x00 ||
        config[20] != 0x83 || config[21] != 0x20 ||
        config[96] != 0x33 || config[97] != 0x00) {
        puts("ERRO: identidade ou configuracao diferente da esperada.");
        goto finalizar;
    }

    puts("Identidade e configuracao conferidas.");
    puts("SlotConfig0: 0x2083; KeyConfig0: 0x0033.");
    puts("Zonas de configuracao e dados bloqueadas.");

    CONSULTAR(atcab_get_pubkey(0, publica));
    if (memcmp(publica, referencia, sizeof(publica)) != 0) {
        puts("ERRO: chave publica diferente da referencia.");
        goto finalizar;
    }

    for (unsigned teste = 0; teste < 2; teste++) {
        uint8_t tamanho = teste == 0 ? 32 : 4;
        uint8_t offset = teste == 0 ? 0 : 1;

        memset(buffer, 0, sizeof(buffer));
        printf("\nTentativa Read: slot=0, bloco=0, offset=%u, bytes=%u\n",
               (unsigned)offset, (unsigned)tamanho);

        status = atcab_read_zone(
            ATCA_ZONE_DATA, 0, 0, offset, buffer, tamanho
        );
        printf("Retorno da leitura -> %d (0x%02X)\n",
               (int)status, (unsigned)(uint8_t)status);

        if (status == ATCA_EXECUTION_ERROR) {
            rejeicoes++;
            puts("REJEICAO ESPERADA: ATCA_EXECUTION_ERROR.");
        } else if (status == ATCA_SUCCESS) {
            puts("RESULTADO INESPERADO: leitura retornou sucesso.");
        } else {
            puts("INCONCLUSIVO: retorno diferente da rejeicao esperada.");
        }

        CONSULTAR(atcab_get_pubkey(0, publica));
        if (memcmp(publica, referencia, sizeof(publica)) != 0) {
            puts("ERRO: chave publica diferente apos tentativa.");
            goto finalizar;
        }
        puts("Controle positivo: chave publica conferida.");
    }

    if (rejeicoes == 2) {
        puts("\nSUCESSO: duas leituras rejeitadas e controles positivos aprovados.");
        resultado = 0;
    } else {
        puts("\nTESTE NAO APROVADO: enviar a saida para analise.");
    }

finalizar:
    atcab_release();
    return resultado;
}

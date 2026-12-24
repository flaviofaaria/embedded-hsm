#include <stdio.h>
#include <string.h>
#include "cryptoauthlib.h"
#include "hsm_lab_config.h"
#include "calib/calib_command.h"

static const uint8_t esperado[128] = HSM_CONFIG_BEFORE_CONFIG_LOCK;

#define CONSULTAR(chamada) do { \
    status = (chamada); \
    printf("%s -> 0x%02X\n", #chamada, (unsigned)status); \
    if (status != ATCA_SUCCESS) goto finalizar; \
} while (0)

int main(int argc, char **argv)
{
    int aplicar = argc == 2 && strcmp(argv[1], "--bloquear-config") == 0;
    if (argc != 1 && !aplicar) {
        fprintf(stderr, "Argumento invalido.\n");
        return 2;
    }

    ATCAIfaceCfg cfg = cfg_ateccx08a_i2c_default;
    ATCA_IFACECFG_VALUE(&cfg, atcai2c.bus) = 1;
    ATCA_IFACECFG_VALUE(&cfg, atcai2c.baud) = 100000;
    ATCA_IFACECFG_I2C_ADDRESS(&cfg) = 0xC0;
    cfg.wake_delay = 3000;

    uint8_t serial[9], atual[128], depois[128], crc[2];
    const uint8_t serial_esperado[9] = HSM_LAB_SERIAL;
    int resultado = 1;
    ATCA_STATUS status = atcab_init(&cfg);
    printf("Inicializacao -> 0x%02X\n", (unsigned)status);
    if (status != ATCA_SUCCESS) return 1;

    CONSULTAR(atcab_read_serial_number(serial));
    if (memcmp(serial, serial_esperado, sizeof(serial)) != 0) {
        puts("INTERROMPIDO: numero de serie diferente.");
        goto finalizar;
    }

    CONSULTAR(atcab_read_config_zone(atual));
    if (memcmp(atual, esperado, sizeof(atual)) != 0) {
        puts("INTERROMPIDO: configuracao diferente do diagnostico inicial.");
        goto finalizar;
    }
    puts("VERIFICACAO OK: serial e 128 bytes conferidos.");

    if (!aplicar) {
        puts("Somente leitura: nenhum bloqueio executado.");
        resultado = 0;
        goto finalizar;
    }

    atCRC(sizeof(atual), atual, crc);
    uint16_t resumo = (uint16_t)crc[0] | ((uint16_t)crc[1] << 8);
    CONSULTAR(atcab_lock_config_zone_crc(resumo));
    CONSULTAR(atcab_read_config_zone(depois));

    atual[87] = 0x00;
    if (memcmp(atual, depois, sizeof(atual)) != 0) {
        puts("ATENCAO: leitura apos bloqueio diferente da esperada.");
        goto finalizar;
    }
    puts("SUCESSO: configuracao BLOQUEADA; zona de dados DESBLOQUEADA.");
    resultado = 0;

finalizar:
    atcab_release();
    return resultado;
}

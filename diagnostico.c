#include <stdio.h>
#include <stdbool.h>
#include "cryptoauthlib.h"

static void mostrar_hex(const char *nome,
                        const uint8_t *dados, size_t tamanho)
{
    printf("%s: ", nome);
    for (size_t i = 0; i < tamanho; i++)
        printf("%02X", (unsigned)dados[i]);
    printf("\n");
}

#define CONSULTAR(chamada) do {                                  \
    status = (chamada);                                          \
    printf("%s -> 0x%02X\n", #chamada, (unsigned)status);          \
    if (status != ATCA_SUCCESS) goto finalizar;                  \
} while (0)

int main(void)
{
    ATCAIfaceCfg cfg = cfg_ateccx08a_i2c_default;
    uint8_t revisao[4] = {0};
    uint8_t serial[9] = {0};
    uint8_t config[128] = {0};
    bool config_bloqueada = false;
    bool dados_bloqueados = false;

    ATCA_IFACECFG_VALUE(&cfg, atcai2c.bus) = 1;
    ATCA_IFACECFG_VALUE(&cfg, atcai2c.baud) = 100000;
    ATCA_IFACECFG_I2C_ADDRESS(&cfg) = 0xC0;
    cfg.wake_delay = 3000;

    printf("Diagnostico: I2C-1, endereco de 7 bits 0x60\n");

    ATCA_STATUS status = atcab_init(&cfg);
    printf("Inicializacao -> 0x%02X\n", (unsigned)status);
    if (status != ATCA_SUCCESS)
        return 1;

    CONSULTAR(atcab_info(revisao));
    mostrar_hex("Revisao", revisao, sizeof(revisao));

    CONSULTAR(atcab_read_serial_number(serial));
    mostrar_hex("Numero de serie", serial, sizeof(serial));

    CONSULTAR(atcab_is_config_locked(&config_bloqueada));
    CONSULTAR(atcab_is_data_locked(&dados_bloqueados));

    printf("Zona de configuracao: %s\n",
           config_bloqueada ? "BLOQUEADA" : "DESBLOQUEADA");
    printf("Zona de dados: %s\n",
           dados_bloqueados ? "BLOQUEADA" : "DESBLOQUEADA");

    CONSULTAR(atcab_read_config_zone(config));

    printf("Configuracao completa, em hexadecimal:\n");
    for (size_t i = 0; i < sizeof(config); i++) {
        if (i % 16 == 0)
            printf("%03zu: ", i);
        printf("%02X ", (unsigned)config[i]);
        if (i % 16 == 15)
            printf("\n");
    }

    printf("SUCESSO: consultas concluidas pela CryptoAuthLib.\n");

finalizar:
    atcab_release();
    return status == ATCA_SUCCESS ? 0 : 1;
}

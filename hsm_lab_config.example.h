#ifndef HSM_LAB_CONFIG_H
#define HSM_LAB_CONFIG_H

/*
 * Copy this file to hsm_lab_config.h. Set the serial to the nine bytes
 * reported by your diagnostic. Supply a reviewed 128-byte configuration
 * snapshot for each lock step you plan to perform. Remove #error only
 * after setting and reviewing the values required for your test.
 */
#error "Configure the local lab device in hsm_lab_config.h before building."

#define HSM_LAB_SERIAL { 0 }
#define HSM_CONFIG_BEFORE_CONFIG_LOCK { 0 }
#define HSM_CONFIG_BEFORE_DATA_LOCK { 0 }

#endif

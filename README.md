# Embedded Hardware Security Module

A Computer Engineering capstone by **Flavio Galdona Faria** and **Mateus Barbosa Canevari** at Universidade de Ribeirão Preto (UNAERP), 2026. The prototype connects a Raspberry Pi 4 to a Microchip ATECC608A secure element over I2C and uses a device-generated P-256 private key for signing and TLS authentication.

[Read the monograph in Portuguese](docs/monografia.pdf) · [Build and lab notes](docs/lab-setup.md)

## Architecture

The Raspberry Pi prepares a SHA-256 digest and sends it to the secure element through CryptoAuthLib. The ATECC608A signs it using the private key in slot 0 and returns the signature. OpenSSL and Python verify signatures with the corresponding public key. The TLS experiment uses PKCS#11 to delegate server authentication to the secure element.

| Component | Role |
| --- | --- |
| C utilities in the repository root | Diagnose the secure element, provision the lab device, sign digests, and verify the configured slot rejects direct reads |
| `evidencias/codigos/` | Python and Bash scripts for verification, reboot persistence, benchmarking, X.509 certificate issuance, and PKCS#11/TLS integration |
| `docs/` | Monograph and lab setup notes |

## Reported results

- OpenSSL and Python verified the hardware signatures. Verification rejected altered messages, altered signatures, and a different public key.
- The configured slot rejected direct reads in the lab, and the same public key was returned after reboot.
- The prototype completed a local TLS 1.3 connection with the hardware-backed server key.
- Mean signing time across 100 runs per implementation was **115.114 ms** with the secure element and **0.123 ms** in software. These measurements describe the tested setup.

This is an academic prototype. Host access controls still matter because authorized software can request signatures through the secure element. The study had no certification or physical tamper-resistance evaluation.

## Citation

Flavio Galdona Faria and Mateus Barbosa Canevari. *Implementação de módulo criptográfico embarcado com isolamento de chaves em hardware dedicado*. Computer Engineering undergraduate thesis, Universidade de Ribeirão Preto, 2026. Advisor: Fernando Marco Perez Campos.

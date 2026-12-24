# Build and lab notes

The experiment used a Raspberry Pi 4 running Linux with I2C enabled, an [ATECC608A](https://www.microchip.com/en-us/product/atecc608a) breakout board, and [Microchip CryptoAuthLib](https://github.com/MicrochipTech/cryptoauthlib/commit/d49c7d578efb09d4a498d5ab86839d4c17812f15). The C programs use I2C bus 1 at 100 kHz. Use the wiring and pinout in the monograph and the board documentation.

The commands below assume a Raspberry Pi with Git, a C compiler, CMake, and access to the I2C device. Run them from the repository root.

## Build and run the diagnostic

```sh
git clone https://github.com/MicrochipTech/cryptoauthlib.git
git -C cryptoauthlib checkout d49c7d578efb09d4a498d5ab86839d4c17812f15
cmake -S cryptoauthlib -B cryptoauthlib/build \
  -DATCA_HAL_I2C=ON -DATCA_ATECC608_SUPPORT=ON \
  -DATCA_BUILD_SHARED_LIBS=ON -DATCA_USE_ATCAB_FUNCTIONS=ON \
  -DCMAKE_INSTALL_LIBDIR=lib
cmake --build cryptoauthlib/build
sudo cmake --install cryptoauthlib/build

cc -I cryptoauthlib/lib -I cryptoauthlib/build/lib diagnostico.c \
  -L /usr/local/lib -Wl,-rpath,/usr/local/lib -lcryptoauth -o diagnostico
./diagnostico
```

The diagnostic reports the device revision, serial, lock state, and configuration. Save those values locally for the device you intend to use.

## Configure the lab device

Copy `hsm_lab_config.example.h` to `hsm_lab_config.h` and follow the instructions in that file. The serial compares against the attached device. The two configuration arrays compare against the approved 128-byte configuration before each corresponding lock. Fill each array only from the configuration you have independently reviewed for that provisioning step.

```sh
for program in gerar_chave assinar_hash bloquear_config bloquear_dados testar_leitura_slot0; do
  cc -I cryptoauthlib/lib -I cryptoauthlib/build/lib "$program.c" \
    -L /usr/local/lib -Wl,-rpath,/usr/local/lib -lcryptoauth -o "$program" || exit
done
```

Running either lock utility without an argument checks the attached device and leaves it unchanged. Locking the configuration and data zones is permanent. Use a dedicated lab component and consult the provision flow in the monograph before running a state-changing operation.

For a lab device with a generated slot 0 key and its matching `evidencias/publica_slot0.hex` reference, prepare a test message and a raw 32-byte SHA-256 digest for the signer.

```sh
printf 'Embedded HSM signing test\n' > evidencias/mensagem.txt
openssl dgst -sha256 -binary evidencias/mensagem.txt > evidencias/mensagem.sha256.bin
./assinar_hash --assinar
```

The signer verifies the matching public key and writes a raw 64-byte ECDSA signature to `evidencias/assinatura_slot0.raw`.

## Extended experiments

The Python utilities use Python 3, `cryptography`, and OpenSSL where indicated. The TLS experiment additionally uses `pkcs11-tool` from OpenSC and the Debian `libengine-pkcs11-openssl` package. The local TLS server binds to the loopback interface and uses the test name `embedded-hsm.local`.

1. Run `bash evidencias/codigos/preparar_pkcs11.sh` to build CryptoAuthLib again with PKCS#11 support in a project-local prefix.
2. Run `python3 evidencias/codigos/criar_csr_hardware.py` with the signer built and the slot 0 reference available. The script reports the generated CSR path.
3. Pass the CSR to `python3 evidencias/codigos/emitir_certificado.py PATH_TO_CSR`. This creates a local test CA and its output directory.
4. Pass that directory to `python3 evidencias/codigos/testar_pkcs11_tls.py PATH_TO_CERTIFICATE_DIRECTORY`.

Keep all generated evidence and local configuration files outside version control. The public snapshot contains the authors' source and a monograph edition with the approval sheet, lab identifiers, and selected terminal screenshots removed. Figure captions, results, and references remain available.

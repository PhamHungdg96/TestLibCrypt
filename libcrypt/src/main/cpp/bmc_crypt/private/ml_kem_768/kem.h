#ifndef MLKEM768_KEM_H
#define MLKEM768_KEM_H
#include <bmc_crypt/private/ml_kem_768/params.h>
#include <stdint.h>

#define MLKEM_768_PUBLICKEYBYTES    1184
#define MLKEM_768_SECRETKEYBYTES    2400
#define MLKEM_768_CIPHERTEXTBYTES   1088
#define MLKEM_768_SHAREDKEYBYTES    32

#define MLKEM768_CRYPTO_SECRETKEYBYTES  KYBER_SECRETKEYBYTES
#define MLKEM768_CRYPTO_PUBLICKEYBYTES  KYBER_PUBLICKEYBYTES
#define MLKEM768_CRYPTO_CIPHERTEXTBYTES KYBER_CIPHERTEXTBYTES
#define MLKEM768_CRYPTO_BYTES           KYBER_SSBYTES

#define MLKEM768_CRYPTO_ALGNAME "ML-KEM-768"

int MLKEM768_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);

int MLKEM768_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);

int MLKEM768_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);

int MLKEM768_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);

int MLKEM768_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#endif

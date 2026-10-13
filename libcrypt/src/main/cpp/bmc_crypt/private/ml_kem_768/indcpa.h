#ifndef MLKEM768_INDCPA_H
#define MLKEM768_INDCPA_H
#include <bmc_crypt/private/ml_kem_768/params.h>
#include <bmc_crypt/private/ml_kem_768/polyvec.h>
#include <stdint.h>

void MLKEM768_gen_matrix(polyvec *a, const uint8_t seed[KYBER_SYMBYTES], int transposed);

void MLKEM768_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
        uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES],
        const uint8_t coins[KYBER_SYMBYTES]);

void MLKEM768_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],
                                       const uint8_t m[KYBER_INDCPA_MSGBYTES],
                                       const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
                                       const uint8_t coins[KYBER_SYMBYTES]);

void MLKEM768_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],
                                       const uint8_t c[KYBER_INDCPA_BYTES],
                                       const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES]);

#endif

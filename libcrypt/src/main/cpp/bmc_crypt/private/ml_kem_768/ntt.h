#ifndef MLKEM768_NTT_H
#define MLKEM768_NTT_H
#include <bmc_crypt/private/ml_kem_768/params.h>
#include <stdint.h>

extern const int16_t MLKEM768_zetas[128];

void MLKEM768_ntt(int16_t r[256]);

void MLKEM768_invntt(int16_t r[256]);

void MLKEM768_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);

#endif

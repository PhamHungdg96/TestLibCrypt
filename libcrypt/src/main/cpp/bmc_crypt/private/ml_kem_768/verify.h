#ifndef MLKEM768_VERIFY_H
#define MLKEM768_VERIFY_H
#include <bmc_crypt/private/ml_kem_768/params.h>
#include <stddef.h>
#include <stdint.h>

int MLKEM768_verify(const uint8_t *a, const uint8_t *b, size_t len);

void MLKEM768_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);

void MLKEM768_cmov_int16(int16_t *r, int16_t v, uint16_t b);

#endif

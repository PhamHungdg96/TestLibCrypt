#ifndef MLKEM768_CBD_H
#define MLKEM768_CBD_H
#include <bmc_crypt/private/ml_kem_768/params.h>
#include <bmc_crypt/private/ml_kem_768/poly.h>
#include <stdint.h>

void MLKEM768_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);

void MLKEM768_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);

#endif

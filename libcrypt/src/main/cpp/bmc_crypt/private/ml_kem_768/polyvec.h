#ifndef MLKEM768_POLYVEC_H
#define MLKEM768_POLYVEC_H
#include <bmc_crypt/private/ml_kem_768/params.h>
#include <bmc_crypt/private/ml_kem_768/poly.h>
#include <stdint.h>

typedef struct {
    poly vec[KYBER_K];
} polyvec;

void MLKEM768_polyvec_compress(uint8_t r[KYBER_POLYVECCOMPRESSEDBYTES], const polyvec *a);
void MLKEM768_polyvec_decompress(polyvec *r, const uint8_t a[KYBER_POLYVECCOMPRESSEDBYTES]);

void MLKEM768_polyvec_tobytes(uint8_t r[KYBER_POLYVECBYTES], const polyvec *a);
void MLKEM768_polyvec_frombytes(polyvec *r, const uint8_t a[KYBER_POLYVECBYTES]);

void MLKEM768_polyvec_ntt(polyvec *r);
void MLKEM768_polyvec_invntt_tomont(polyvec *r);

void MLKEM768_polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b);

void MLKEM768_polyvec_reduce(polyvec *r);

void MLKEM768_polyvec_add(polyvec *r, const polyvec *a, const polyvec *b);

#endif

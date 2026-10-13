#ifndef MLKEM768_REDUCE_H
#define MLKEM768_REDUCE_H
#include <bmc_crypt/private/ml_kem_768/params.h>
#include <stdint.h>

#define MONT (-1044) // 2^16 mod q
#define QINV (-3327) // q^-1 mod 2^16

int16_t MLKEM768_montgomery_reduce(int32_t a);

int16_t MLKEM768_barrett_reduce(int16_t a);

#endif

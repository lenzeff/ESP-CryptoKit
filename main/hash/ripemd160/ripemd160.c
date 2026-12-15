#include "ripemd160.h"
#include "mbedtls/ripemd160.h"
int ripemd160_digest(const uint8_t *input, size_t length, uint8_t output[20])
{
    return mbedtls_ripemd160(input, length, output);
}

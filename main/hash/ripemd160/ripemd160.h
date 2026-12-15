#ifndef ESP_CRYPTO_KIT_RIPEMD160_H
#define ESP_CRYPTO_KIT_RIPEMD160_H
#include <stddef.h>
#include <stdint.h>
int ripemd160_digest(const uint8_t *input, size_t length, uint8_t output[20]);
#endif

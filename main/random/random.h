#ifndef ESP_CRYPTO_KIT_RANDOM_H
#define ESP_CRYPTO_KIT_RANDOM_H

#include <stddef.h>
#include <stdint.h>

#define RANDOM_MAX 256

int random_bytes(int count, uint8_t *out, size_t cap);

#endif

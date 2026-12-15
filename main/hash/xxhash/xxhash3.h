#ifndef ESP_CRYPTOKIT_XXHASH3_H
#define ESP_CRYPTOKIT_XXHASH3_H

#include <stddef.h>
#include <stdint.h>

uint64_t xxhash3_64_digest(const void *input, size_t length);
void xxhash3_128_digest(const void *input, size_t length, uint64_t output[2]);

#endif

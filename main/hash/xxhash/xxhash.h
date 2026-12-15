#ifndef ESP_CRYPTOKIT_XXHASH_H
#define ESP_CRYPTOKIT_XXHASH_H

#include <stddef.h>
#include <stdint.h>

uint32_t xxhash32_digest(const void *input, size_t length);
uint64_t xxhash64_digest(const void *input, size_t length);

#endif

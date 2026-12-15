#ifndef ESP_CRYPTOKIT_BLAKE2_H
#define ESP_CRYPTOKIT_BLAKE2_H

#include <stddef.h>
#include <stdint.h>

int blake2s_hash(uint8_t *output, size_t output_len,
                 const uint8_t *input, size_t input_len);
int blake2b_hash(uint8_t *output, size_t output_len,
                 const uint8_t *input, size_t input_len);

#endif

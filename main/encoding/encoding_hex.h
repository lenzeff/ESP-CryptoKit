#ifndef ESP_CRYPTOKIT_ENCODING_HEX_H
#define ESP_CRYPTOKIT_ENCODING_HEX_H

#include <stddef.h>
#include <stdint.h>

int hex_encode(const uint8_t *input, size_t input_len, char *output, size_t output_size);

#endif

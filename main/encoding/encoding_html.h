#ifndef ESP_CRYPTOKIT_ENCODING_HTML_H
#define ESP_CRYPTOKIT_ENCODING_HTML_H

#include <stddef.h>
#include <stdint.h>

int html_encode(const uint8_t *input, size_t input_len, char *output, size_t output_size);
int html_decode(const char *input, size_t input_len, uint8_t *output, size_t output_size, size_t *output_len);

#endif

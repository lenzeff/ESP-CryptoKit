#ifndef ESP_CRYPTOKIT_ENCODING_H
#define ESP_CRYPTOKIT_ENCODING_H

#include <stddef.h>
#include <stdint.h>

#include "encoding_hex.h"
#include "encoding_base.h"
#include "encoding_html.h"

#define ENCODING_INPUT_MAX 32767
#define ENCODING_OUTPUT_MAX (ENCODING_INPUT_MAX * 2 + 1)

int extra_base_encode(unsigned base, const uint8_t *input, size_t input_len, char *output, size_t output_size);

#endif

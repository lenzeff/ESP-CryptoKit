#include "blake2.h"
#include "lib/blake2_lib.h"

int blake2s_hash(uint8_t *output, size_t output_len,
                 const uint8_t *input, size_t input_len)
{
    if (!output || output_len < 1 || output_len > BLAKE2S_OUTBYTES ||
        (!input && input_len)) return -1;
    return blake2s(output, output_len, input, input_len, NULL, 0);
}

int blake2b_hash(uint8_t *output, size_t output_len,
                 const uint8_t *input, size_t input_len)
{
    if (!output || output_len < 1 || output_len > BLAKE2B_OUTBYTES ||
        (!input && input_len)) return -1;
    return blake2b(output, output_len, input, input_len, NULL, 0);
}

#include "encoding.h"

int extra_base_encode(unsigned base, const uint8_t *in, size_t len,
                      char *out, size_t cap)
{
    if (!out || !cap || (!in && len) || len > ENCODING_INPUT_MAX)
        return -1;

    switch (base) {
        case 16: return hex_encode(in, len, out, cap);
        case 32: return base32_encode(in, len, out, cap, 0);
        case 3232: return base32_encode(in, len, out, cap, 1);
        case 64: return base64_encode(in, len, out, cap, 0);
        case 6464: return base64_encode(in, len, out, cap, 1);
        default: return -1;
    }
}

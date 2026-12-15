#include "encoding_hex.h"

int hex_encode(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";

    if (!out || cap == 0 || (!in && len)) return -1;
    if (len > (cap - 1) / 2) return -1;

    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 15];
    }

    out[len * 2] = '\0';
    return 0;
}

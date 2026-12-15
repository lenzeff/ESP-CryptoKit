#include "encoding_base.h"

#include <string.h>

int base32_encode(const uint8_t *in, size_t len, char *out, size_t cap, int hex)
{
    if (!out || cap == 0 || (!in && len)) return -1;

    const char *alphabet = hex ? "0123456789ABCDEFGHIJKLMNOPQRSTUV" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    size_t pos = 0;
    uint32_t buffer = 0;
    unsigned bits = 0;

    for (size_t i = 0; i < len; ++i) {
        buffer = (buffer << 8) | in[i];
        bits += 8;

        while (bits >= 5) {
            bits -= 5;
            if (pos + 1 >= cap) return -1;
            out[pos++] = alphabet[(buffer >> bits) & 31];
        }

        buffer &= (1U << bits) - 1U;
    }

    if (bits) {
        if (pos + 1 >= cap) return -1;
        out[pos++] = alphabet[(buffer << (5 - bits)) & 31];
    }

    while (pos % 8) {
        if (pos + 1 >= cap) return -1;
        out[pos++] = '=';
    }

    if (pos >= cap) return -1;
    out[pos] = '\0';
    return 0;
}

int base64_encode(const uint8_t *in, size_t len, char *out, size_t cap, int url)
{
    if (!out || cap == 0 || (!in && len)) return -1;

    const char *alphabet = url ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" :
                                 "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    size_t pos = 0;

    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        size_t chunk_len = 4;

        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) v |= in[i + 2];

        if (url) chunk_len = i + 1 >= len ? 2 : i + 2 >= len ? 3 : 4;
        if (chunk_len >= cap - pos) return -1;

        out[pos++] = alphabet[(v >> 18) & 63];
        out[pos++] = alphabet[(v >> 12) & 63];
        if (i + 1 < len) out[pos++] = alphabet[(v >> 6) & 63];
        else if (!url) out[pos++] = '=';
        if (i + 2 < len) out[pos++] = alphabet[v & 63];
        else if (!url) out[pos++] = '=';
    }

    if (pos >= cap) return -1;
    out[pos] = '\0';
    return 0;
}

int base64_decode(const char *in, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    if (!in || !out || !out_len || len % 4 == 1) return -1;
    size_t n = 0; unsigned acc = 0, bits = 0; int padding = 0;
    int standard_alphabet = 0, url_alphabet = 0;
    const char *url_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const char *standard_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)in[i]; int v;
        if (c == '=') { padding++; continue; }
        if (padding) return -1;
        if (c == '\0') return -1;
        const char *p = strchr(url_chars, c);
        if (!p) p = strchr(standard_chars, c);
        if (!p) return -1;
        if (c == '+' || c == '/') {
            if (url_alphabet) return -1;
            standard_alphabet = 1;
            v = c == '+' ? 62 : 63;
        } else if (c == '-' || c == '_') {
            if (standard_alphabet) return -1;
            url_alphabet = 1;
            v = c == '-' ? 62 : 63;
        } else {
            v = (int)(p - url_chars);
        }
        acc = (acc << 6) | (unsigned)v; bits += 6;
        if (bits >= 8) { bits -= 8; if (n >= cap) return -1; out[n++] = (uint8_t)(acc >> bits); }
        acc &= (1U << bits) - 1U;
    }
    if (padding > 2 || (padding && len % 4 != 0) || bits == 6 || (bits && acc != 0)) return -1;
    *out_len = n; return 0;
}

#include "fletcher.h"

uint16_t checksum_fletcher16(const uint8_t *data, size_t len)
{
    uint32_t sum1 = 0;
    uint32_t sum2 = 0;

    for (size_t i = 0; i < len; ++i) {
        sum1 = (sum1 + data[i]) % 255U;
        sum2 = (sum2 + sum1) % 255U;
    }

    return (uint16_t)((sum2 << 8) | sum1);
}

uint32_t checksum_fletcher32(const uint8_t *data, size_t len)
{
    uint32_t sum1 = 0;
    uint32_t sum2 = 0;

    for (size_t i = 0; i < len;) {
        uint16_t word = (uint16_t)data[i] << 8;
        size_t bytes = len - i >= 2 ? 2 : 1;
        if (bytes == 2) word |= data[i + 1];
        sum1 = (sum1 + word) % 65535U;
        sum2 = (sum2 + sum1) % 65535U;
        i += bytes;
    }

    return (sum2 << 16) | sum1;
}

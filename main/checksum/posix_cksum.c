#include "posix_cksum.h"

static uint32_t cksum_crc_byte(uint32_t crc, uint8_t byte)
{
    crc ^= (uint32_t)byte << 24;
    for (unsigned bit = 0; bit < 8; ++bit)
        crc = (crc & 0x80000000U) ? (crc << 1) ^ 0x04C11DB7U : crc << 1;
    return crc;
}

uint32_t checksum_posix_cksum(const uint8_t *data, size_t len)
{
    uint32_t crc = 0;
    size_t remaining = len;

    for (size_t i = 0; i < len; ++i) crc = cksum_crc_byte(crc, data[i]);
    while (remaining != 0) {
        crc = cksum_crc_byte(crc, (uint8_t)remaining);
        remaining >>= 8;
    }
    return ~crc;
}

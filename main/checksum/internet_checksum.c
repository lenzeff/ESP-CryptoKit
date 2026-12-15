#include "internet_checksum.h"

uint16_t checksum_internet(const uint8_t *data, size_t len)
{
    uint32_t sum = 0;
    size_t i = 0;

    while (i + 1 < len) {
        sum += ((uint16_t)data[i] << 8) | data[i + 1];
        sum = (sum & 0xFFFFU) + (sum >> 16);
        i += 2;
    }
    if (i < len) {
        sum += (uint16_t)data[i] << 8;
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }

    while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)~sum;
}

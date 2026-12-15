
#include "crc.h"

#include <string.h>

static const crc_profile_t profiles[] = {
    {"smbus", 8, 0x07U, 0x00U, false, false, 0x00U},
    {"maxim-dow", 8, 0x31U, 0x00U, true, true, 0x00U},
    {"autosar", 8, 0x2FU, 0xFFU, false, false, 0xFFU},
    {"sae-j1850", 8, 0x1DU, 0xFFU, false, false, 0xFFU},
    {"dvb-s2", 8, 0xD5U, 0x00U, false, false, 0x00U},
    {"rohc", 8, 0x07U, 0xFFU, true, true, 0x00U},

    {"ccitt-false", 16, 0x1021U, 0xFFFFU, false, false, 0x0000U},
    {"arc", 16, 0x8005U, 0x0000U, true, true, 0x0000U},
    {"modbus", 16, 0x8005U, 0xFFFFU, true, true, 0x0000U},
    {"xmodem", 16, 0x1021U, 0x0000U, false, false, 0x0000U},
    {"kermit", 16, 0x1021U, 0x0000U, true, true, 0x0000U},
    {"usb", 16, 0x8005U, 0xFFFFU, true, true, 0xFFFFU},
    {"x-25", 16, 0x1021U, 0xFFFFU, true, true, 0xFFFFU},

    {"iso-hdlc", 32, 0x04C11DB7U, 0xFFFFFFFFU, true, true, 0xFFFFFFFFU},
    {"crc-32c", 32, 0x1EDC6F41U, 0xFFFFFFFFU, true, true, 0xFFFFFFFFU},
    {"mpeg-2", 32, 0x04C11DB7U, 0xFFFFFFFFU, false, false, 0x00000000U},
    {"bzip2", 32, 0x04C11DB7U, 0xFFFFFFFFU, false, false, 0xFFFFFFFFU},

    {"xz", 64, 0x42F0E1EBA9EA3693ULL, 0xFFFFFFFFFFFFFFFFULL, true, true, 0xFFFFFFFFFFFFFFFFULL},
    {"ecma-182", 64, 0x42F0E1EBA9EA3693ULL, 0x0000000000000000ULL, false, false, 0x0000000000000000ULL},
    {"go-iso", 64, 0x1BULL, 0xFFFFFFFFFFFFFFFFULL, true, true, 0xFFFFFFFFFFFFFFFFULL},
    {"ms", 64, 0x259C84CBA6426349ULL, 0xFFFFFFFFFFFFFFFFULL, true, true, 0x0000000000000000ULL},
    {"nvme", 64, 0xAD93D23594C93659ULL, 0xFFFFFFFFFFFFFFFFULL, true, true, 0xFFFFFFFFFFFFFFFFULL},
};

size_t crc_profile_count(void)
{
    return sizeof(profiles) / sizeof(profiles[0]);
}

int crc_profile_find(const char *name, crc_profile_t *out)
{
    if (!name) return -1;

    for (size_t i = 0; i < crc_profile_count(); ++i) {
        if (!strcmp(name, profiles[i].name)) {
            if (out) *out = profiles[i];
            return 0;
        }
    }

    return -1;
}

static uint64_t reflect_bits(uint64_t value, uint8_t width)
{
    uint64_t result = 0;

    for (uint8_t i = 0; i < width; ++i) {
        if ((value >> i) & 1ULL)
            result |= 1ULL << (width - 1 - i);
    }

    return result;
}

int crc_compute(const crc_profile_t *profile, const uint8_t *data, size_t len,
                uint64_t *result)
{
    if (!profile || !result || (!data && len)) return -1;

    uint8_t width = profile->width;

    if (width != 8 && width != 16 && width != 32 && width != 64)
        return -1;

    uint64_t mask = width == 64 ? UINT64_MAX : (1ULL << width) - 1ULL;
    uint64_t crc = profile->init & mask;
    uint64_t rpoly = reflect_bits(profile->poly, width);

    for (size_t i = 0; i < len; ++i) {
        if (profile->refin) {
            crc ^= data[i];

            for (unsigned b = 0; b < 8; ++b) {
                if (crc & 1ULL)
                    crc = (crc >> 1) ^ rpoly;
                else
                    crc >>= 1;

                crc &= mask;
            }
        } else {
            crc ^= (uint64_t)data[i] << (width - 8);

            for (unsigned b = 0; b < 8; ++b) {
                if (crc & (1ULL << (width - 1)))
                    crc = ((crc << 1) ^ profile->poly) & mask;
                else
                    crc = (crc << 1) & mask;
            }
        }
    }

    if (profile->refin != profile->refout)
        crc = reflect_bits(crc, width);

    *result = (crc ^ profile->xorout) & mask;
    return 0;
}

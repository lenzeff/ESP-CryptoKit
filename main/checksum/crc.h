#ifndef ESP_CRYPTO_KIT_CRC_H
#define ESP_CRYPTO_KIT_CRC_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    const char *name;
    uint8_t width;
    uint64_t poly;
    uint64_t init;
    bool refin;
    bool refout;
    uint64_t xorout;
} crc_profile_t;

size_t crc_profile_count(void);
int crc_profile_find(const char *name, crc_profile_t *out);
int crc_compute(const crc_profile_t *profile, const uint8_t *data, size_t len,
                uint64_t *result);

#endif

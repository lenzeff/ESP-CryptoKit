#ifndef ESP_CRYPTO_KIT_POSIX_CKSUM_H
#define ESP_CRYPTO_KIT_POSIX_CKSUM_H
#include <stddef.h>
#include <stdint.h>
uint32_t checksum_posix_cksum(const uint8_t *data, size_t len);
#endif

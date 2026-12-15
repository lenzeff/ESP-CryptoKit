#ifndef ESP_CRYPTOKIT_INTERNET_CHECKSUM_H
#define ESP_CRYPTOKIT_INTERNET_CHECKSUM_H
#include <stddef.h>
#include <stdint.h>
uint16_t checksum_internet(const uint8_t *data, size_t len);
#endif

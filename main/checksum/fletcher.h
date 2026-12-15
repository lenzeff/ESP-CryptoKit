#ifndef ESP_CRYPTOKIT_FLETCHER_H
#define ESP_CRYPTOKIT_FLETCHER_H

#include <stddef.h>
#include <stdint.h>

uint16_t checksum_fletcher16(const uint8_t *data, size_t len);
uint32_t checksum_fletcher32(const uint8_t *data, size_t len);

#endif

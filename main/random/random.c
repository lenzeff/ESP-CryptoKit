#include "random.h"

#include "esp_random.h"
#include "bootloader_random.h"

int random_bytes(int count, uint8_t *out, size_t cap)
{
    if (!out || cap == 0 || count <= 0 || count > RANDOM_MAX) return -1;
    if ((size_t)count > cap) return -1;

    /* ESP-IDF 5.5.6 documents esp_fill_random as true-random only while RF
     * entropy or the SAR-ADC entropy source is enabled. This application does
     * not start RF, so temporarily enable the documented source. This assumes
     * no ADC/I2S/RF consumer is active concurrently. */
    bootloader_random_enable();
    esp_fill_random(out, (size_t)count);
    bootloader_random_disable();
    return 0;
}

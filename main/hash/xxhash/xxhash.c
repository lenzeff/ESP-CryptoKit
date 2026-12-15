#include "xxhash.h"
#include "lib/xxhash_lib.h"
uint32_t xxhash32_digest(const void *input, size_t length)
{
    return XXH32(input, length, 0);
}

uint64_t xxhash64_digest(const void *input, size_t length)
{
    return XXH64(input, length, 0);
}

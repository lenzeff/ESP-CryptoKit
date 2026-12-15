#include "xxhash3.h"
#include "lib/xxhash_lib.h"

uint64_t xxhash3_64_digest(const void *input, size_t length)
{
    return XXH3_64bits(input, length);
}

void xxhash3_128_digest(const void *input, size_t length, uint64_t output[2])
{
    XXH128_hash_t hash = XXH3_128bits(input, length);
    output[0] = hash.low64;
    output[1] = hash.high64;
}

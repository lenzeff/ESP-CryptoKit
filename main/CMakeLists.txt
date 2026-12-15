idf_component_register(SRCS "ESP-CryptoKit.c"
                    "checksum/crc.c" "checksum/fletcher.c"
                    "checksum/internet_checksum.c" "checksum/posix_cksum.c" "random/random.c"
                    "encoding/encoding.c" "encoding/encoding_hex.c" "encoding/encoding_base.c" "encoding/encoding_html.c" "uuid/uuid.c"
                    "hash/blake2/blake2.c"
                    "hash/ripemd160/ripemd160.c"
                    "hash/xxhash/xxhash.c"
                    "hash/xxhash/xxhash3.c"
                    "hash/xxhash/lib/xxhash_lib.c"
                    "hash/blake2/lib/blake2b_lib.c" "hash/blake2/lib/blake2s_lib.c"
                    INCLUDE_DIRS "." "hash/blake2" "hash/blake2/lib" "hash/xxhash" "hash/xxhash/lib" "hash/ripemd160"
                    REQUIRES esp_common esp_driver_usb_serial_jtag esp_hw_support bootloader_support mbedtls)

set_source_files_properties(hash/xxhash/lib/xxhash_lib.c PROPERTIES COMPILE_OPTIONS "-O2")

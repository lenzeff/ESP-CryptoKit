#include <stdio.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>
#include <errno.h>
#include <stdlib.h>

#include "esp_err.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "freertos/FreeRTOS.h"

#include "mbedtls/md5.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "mbedtls/sha3.h"
#include "hash/ripemd160/ripemd160.h"
#include "hash/xxhash/xxhash.h"
#include "hash/xxhash/xxhash3.h"
#include "encoding/encoding.h"
#include "uuid/uuid.h"
#include "checksum/crc.h"
#include "checksum/fletcher.h"
#include "checksum/internet_checksum.h"
#include "checksum/posix_cksum.h"
#include "random/random.h"
#include "hash/blake2/blake2.h"

#define INPUT_MAX (ENCODING_INPUT_MAX + 1)
#define HTML_CHUNK_INPUT_MAX 256
#define HTML_OUTPUT_MAX (HTML_CHUNK_INPUT_MAX * 6 + 1)
#define VERSION "26.1.33"

static bool skip_lf;
static char command_line[INPUT_MAX];
static uint8_t decoded_output[INPUT_MAX];

static void print_banner(void)
{
    puts("\n========================================");
    puts("           ESP-CRYPTO-KIT v" VERSION);
    puts("========================================\n");
}

static void print_help(void)
{
    puts("ESP-CryptoKit v" VERSION);
    puts("");
    puts("HASH:");
    puts("  md5 <text>                   MD5 (legacy)");
    puts("  sha1|sha224|sha256 <text>");
    puts("  sha384|sha512 <text>");
    puts("  sha3-224|sha3-256 <text>");
    puts("  sha3-384|sha3-512 <text>");
    puts("  blake2s <bits> <text>       BLAKE2s, 8-256 bits (step 8)");
    puts("  blake2b <bits> <text>       BLAKE2b, 8-512 bits (step 8)");
    puts("  ripemd160 <text>");
    puts("  xxhash32|xxhash64|xxhash3-64|xxhash3-128 <text>");
    puts("");
    puts("CHECKSUM:");
    puts("  crc <8|16|32|64> <profile> <text>");
    puts("  crc <8|16|32|64> <text>          (default profile)");
    puts("  adler32 <text>");
    puts("  fletcher16|fletcher32 <text>");
    puts("  internet-checksum <text>");
    puts("  cksum <text>                 POSIX CRC and byte length");
    puts("");
    puts("ENCODING:");
    puts("  hex|base16 <text>");
    puts("  base32 <text>");
    puts("  base64 <text>");
    puts("  base64url|base32hex <text>");
    puts("  base64url-decode|html-decode <text>");
    puts("  html-encode <text>");
    puts("  base <16|32|64> <text>");
    puts("");
    puts("RANDOM:");
    puts("  random <count>               random bytes (hex)");
    puts("");
    puts("UUID:");
    puts("  uuid1|uuid6 <unix-ms>");
    puts("  uuid3|uuid5 <dns|url|oid|x500> <name>");
    puts("  uuid4");
    puts("  uuid7 <unix-ms>");
    puts("");
    puts("CRC profiles:");
    puts("  8:  smbus, maxim-dow, autosar, sae-j1850, dvb-s2, rohc");
    puts("  16: ccitt-false, arc, modbus, xmodem, kermit, usb, x-25");
    puts("  32: iso-hdlc, crc-32c, mpeg-2, bzip2");
    puts("  64: xz, ecma-182, go-iso, ms, nvme");
    puts("");
    puts("SHA-1 and MD5 are not suitable for security-sensitive use.");
}

static void print_hex(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        printf("%02x", data[i]);

    putchar('\n');
}

static int is_hash(const char *name)
{
    static const char *names[] = {
        "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
        "sha3-224", "sha3-256", "sha3-384", "sha3-512", "ripemd160"
    };

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (!strcmp(name, names[i])) return 1;

    return 0;
}

static int hash_command(const char *name, const uint8_t *in, size_t len)
{
    uint8_t out[64];
    size_t out_len = 0;
    int ret = -1;

    if (!strcmp(name, "md5")) {
        out_len = 16;
        ret = mbedtls_md5(in, len, out);
    } else if (!strcmp(name, "sha1")) {
        out_len = 20;
        ret = mbedtls_sha1(in, len, out);
    } else if (!strcmp(name, "sha224") || !strcmp(name, "sha256")) {
        int is224 = !strcmp(name, "sha224");
        out_len = is224 ? 28 : 32;
        ret = mbedtls_sha256(in, len, out, is224);
    } else if (!strcmp(name, "sha384") || !strcmp(name, "sha512")) {
        int is384 = !strcmp(name, "sha384");
        out_len = is384 ? 48 : 64;
        ret = mbedtls_sha512(in, len, out, is384);
    } else if (!strcmp(name, "ripemd160")) {
        out_len = 20;
        ret = ripemd160_digest(in, len, out);
    } else if (!strncmp(name, "sha3-", 5)) {
        static const struct {
            const char *name;
            mbedtls_sha3_id id;
            size_t len;
        } algs[] = {
            {"sha3-224", MBEDTLS_SHA3_224, 28},
            {"sha3-256", MBEDTLS_SHA3_256, 32},
            {"sha3-384", MBEDTLS_SHA3_384, 48},
            {"sha3-512", MBEDTLS_SHA3_512, 64}
        };

        for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); ++i) {
            if (!strcmp(name, algs[i].name)) {
                out_len = algs[i].len;
                ret = mbedtls_sha3(algs[i].id, in, len, out, out_len);
                break;
            }
        }
    }

    if (ret != 0 || out_len == 0) return -1;

    print_hex(out, out_len);
    return 0;
}

static int blake2_command(const char *algorithm, const char *bits_arg,
                          const uint8_t *input, size_t input_len)
{
    char *end;
    errno = 0;
    unsigned long bits = strtoul(bits_arg, &end, 10);
    unsigned long maximum = !strcmp(algorithm, "blake2s") ? 256UL : 512UL;
    if (errno || end == bits_arg || *end || bits < 8 || bits > maximum || bits % 8 != 0)
        return -1;

    uint8_t output[64];
    size_t output_len = (size_t)(bits / 8);
    int result;
    if (!strcmp(algorithm, "blake2s"))
        result = blake2s_hash(output, output_len, input, input_len);
    else
        result = blake2b_hash(output, output_len, input, input_len);
    if (result) return -1;
    print_hex(output, output_len);
    return 0;
}

static int crc_command(const char *width, const char *profile_name,
                       const uint8_t *data, size_t len)
{
    static const struct {
        const char *width;
        const char *default_profile;
    } defaults[] = {
        {"8", "smbus"},
        {"16", "ccitt-false"},
        {"32", "iso-hdlc"},
        {"64", "xz"}
    };

    if (!width || (strcmp(width, "8") && strcmp(width, "16") &&
                   strcmp(width, "32") && strcmp(width, "64"))) return -1;

    const char *profile_name_used = profile_name;
    if (!profile_name_used) {
        profile_name_used = NULL;
        for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); ++i) {
            if (!strcmp(width, defaults[i].width)) {
                profile_name_used = defaults[i].default_profile;
                break;
            }
        }
        if (!profile_name_used) return -1;
    }

    crc_profile_t profile;
    if (crc_profile_find(profile_name_used, &profile)) return -1;

    if (!strcmp(width, "8") && profile.width != 8) return -1;
    if (!strcmp(width, "16") && profile.width != 16) return -1;
    if (!strcmp(width, "32") && profile.width != 32) return -1;
    if (!strcmp(width, "64") && profile.width != 64) return -1;

    uint64_t result;
    if (crc_compute(&profile, data, len, &result)) return -1;

    switch (profile.width) {
        case 8: printf("%02" PRIx8 "\n", (uint8_t)result); break;
        case 16: printf("%04" PRIx16 "\n", (uint16_t)result); break;
        case 32: printf("%08" PRIx32 "\n", (uint32_t)result); break;
        case 64: printf("%016" PRIx64 "\n", result); break;
        default: return -1;
    }

    return 0;
}

static void adler32_command(const uint8_t *data, size_t len)
{
    uint32_t a = 1, b = 0;

    for (size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % 65521;
        b = (b + a) % 65521;
    }

    printf("%08" PRIx32 "\n", (b << 16) | a);
}

static int base_command(unsigned base, const uint8_t *data, size_t len)
{
    size_t output_cap;
    switch (base) {
        case 16: output_cap = len * 2 + 1; break;
        case 32:
        case 3232: output_cap = ((len + 4) / 5) * 8 + 1; break;
        case 64: output_cap = ((len + 2) / 3) * 4 + 1; break;
        case 6464:
            output_cap = (len / 3) * 4 + (len % 3 ? len % 3 + 1 : 0) + 1;
            break;
        default: return -1;
    }

    char *output = malloc(output_cap);
    if (!output) return -1;

    if (extra_base_encode(base, data, len, output, output_cap) != 0) {
        free(output);
        return -1;
    }

    puts(output);
    free(output);
    return 0;
}

static void discard_escape(void)
{
    uint8_t ch;

    if (usb_serial_jtag_read_bytes(&ch, 1, pdMS_TO_TICKS(50)) != 1)
        return;

    if (ch == '[') {
        for (unsigned i = 0; i < 8; ++i) {
            if (usb_serial_jtag_read_bytes(&ch, 1, pdMS_TO_TICKS(50)) != 1)
                break;
            if (ch >= 0x40 && ch <= 0x7E) break;
        }
    } else if (ch == 'O') {
        usb_serial_jtag_read_bytes(&ch, 1, pdMS_TO_TICKS(50));
    }
}

static int utf8_seq_len(uint8_t c)
{
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) return 2;
    if (c >= 0xE0 && c <= 0xEF) return 3;
    if (c >= 0xF0 && c <= 0xF4) return 4;
    return 0;
}

static size_t previous_utf8_start(const char *line, size_t len)
{
    size_t start = len - 1;
    while (start && (((uint8_t)line[start] & 0xC0) == 0x80)) --start;
    return start;
}

/* Approximate terminal cells: CJK/Hangul/fullwidth blocks use two, combining
 * marks and variation selectors use zero; grapheme clusters are not modeled. */
static unsigned utf8_cells(const uint8_t *s, size_t n)
{
    uint32_t cp = s[0] & (n == 1 ? 0x7f : n == 2 ? 0x1f : n == 3 ? 0x0f : 0x07);
    for (size_t i = 1; i < n; ++i) cp = (cp << 6) | (s[i] & 0x3f);
    if ((cp >= 0x0300 && cp <= 0x036F) || (cp >= 0xFE00 && cp <= 0xFE0F)) return 0;
    if ((cp >= 0x1100 && cp <= 0x11FF) || (cp >= 0x2E80 && cp <= 0xA4CF) ||
        (cp >= 0xAC00 && cp <= 0xD7AF) || (cp >= 0xF900 && cp <= 0xFAFF) ||
        (cp >= 0xFE10 && cp <= 0xFE6F) || (cp >= 0xFF01 && cp <= 0xFF60) ||
        (cp >= 0x20000 && cp <= 0x3FFFF)) return 2;
    return 1;
}

static int read_command_line(char *line, size_t cap)
{
    size_t len = 0;
    bool overflow = false;
    bool pending_valid = false;
    uint8_t pending = 0;

    for (;;) {
        uint8_t ch;
        if (pending_valid) { ch = pending; pending_valid = false; }
        else if (usb_serial_jtag_read_bytes(&ch, 1, portMAX_DELAY) <= 0) continue;

        if (skip_lf) {
            skip_lf = false;
            if (ch == '\n') continue;
        }

        if (ch == 0x1B) {
            discard_escape();
            continue;
        }

        if (ch == '\r' || ch == '\n') {
            skip_lf = (ch == '\r');
            putchar('\n');
            line[len] = '\0';
            return overflow ? -1 : 0;
        }

        if (ch == '\b' || ch == 0x7F) {
            if (len && !overflow) {
                size_t start = previous_utf8_start(line, len);
                size_t seq = len - start;
                unsigned cells = utf8_cells((const uint8_t *)line + start, seq);
                len = start;
                line[len] = '\0';
                for (unsigned k = 0; k < cells; ++k) fputs("\b \b", stdout);
                fflush(stdout);
            }
            continue;
        }

        if (ch < 0x20) continue;

        int seq = utf8_seq_len(ch);
        if (seq == 0) continue;

        uint8_t buf[4] = { ch };
        int got = 1;
        while (got < seq) {
            uint8_t b;
            if (usb_serial_jtag_read_bytes(&b, 1, pdMS_TO_TICKS(50)) <= 0) { got = 0; break; }
            if (b < 0x80 || b > 0xBF) {
                got = 0;
                pending = b;
                pending_valid = true;
                break;
            }
            if ((got == 1 && ((ch == 0xE0 && b < 0xA0) ||
                              (ch == 0xED && b > 0x9F) ||
                              (ch == 0xF0 && b < 0x90) ||
                              (ch == 0xF4 && b > 0x8F)))) {
                got = 0;
                break;
            }
            buf[got++] = b;
        }

        if (got < seq) {
            /* Replace an invalid/incomplete lead byte; the non-continuation
             * byte is replayed by the next iteration and is never swallowed. */
            if (len + 1 < cap) { line[len++] = '?'; line[len] = '\0'; putchar('?'); }
            else overflow = true;
            fflush(stdout);
            continue;
        }

        if (len + (size_t)seq < cap) {
            for (int i = 0; i < seq; ++i) {
                line[len++] = (char)buf[i];
                putchar(buf[i]);
            }
            fflush(stdout);
            overflow = false;
        } else {
            overflow = true;
        }
    }
}

static void dispatch(char *line)
{
    while (*line == ' ') ++line;
    if (!*line) return;

    if (!strncmp(line, "uuid", 4)) {
        if (extra_uuid(line))
            puts("Usage: uuid1|uuid3|uuid4|uuid5|uuid6|uuid7 ...");
        return;
    }

    char *arg = strchr(line, ' ');
    if (arg) {
        *arg++ = '\0';
        while (*arg == ' ') ++arg;
        if (!*arg) arg = NULL;
    }

    if (!strcmp(line, "help") || !strcmp(line, "?")) {
        print_help();
    } else if (!strcmp(line, "blake2s") || !strcmp(line, "blake2b")) {
        if (!arg) {
            puts("Usage: blake2s|blake2b <bits> <text>");
            return;
        }
        char *bits_arg = arg;
        char *text = strchr(bits_arg, ' ');
        if (!text) {
            puts("Usage: blake2s|blake2b <bits> <text>");
            return;
        }
        *text++ = '\0';
        while (*text == ' ') ++text;
        if (!*text || blake2_command(line, bits_arg, (const uint8_t *)text, strlen(text)))
            puts("Error: invalid BLAKE2 digest size or input");
    } else if (is_hash(line)) {
        if (!arg || hash_command(line, (const uint8_t *)arg, strlen(arg)))
            puts("Error: hash failed or input missing");
    } else if (!strcmp(line, "crc")) {
        if (!arg) {
            puts("Usage: crc <8|16|32|64> <profile> <text>");
            return;
        }

        char *space = strchr(arg, ' ');
        if (!space) {
            puts("Usage: crc <8|16|32|64> <profile> <text>");
            return;
        }

        *space = '\0';
        const char *width = arg;
        char *rest = space + 1;
        while (*rest == ' ') ++rest;

        char *profile_end = strchr(rest, ' ');
        const char *profile_name = NULL;
        const char *text = rest;

        if (profile_end) {
            *profile_end = '\0';
            if (crc_profile_find(rest, NULL) == 0) {
                profile_name = rest;
                text = profile_end + 1;
                while (*text == ' ') ++text;
            } else {
                puts("Error: unsupported CRC profile");
                return;
            }
        }

        if (!*text) {
            puts("Usage: crc <8|16|32|64> <profile> <text>");
            return;
        }

        if (crc_command(width, profile_name, (const uint8_t *)text, strlen(text)))
            puts("Error: unsupported CRC profile");
    } else if (!strcmp(line, "adler32")) {
        if (arg) adler32_command((const uint8_t *)arg, strlen(arg));
        else puts("Usage: adler32 <text>");
    } else if (!strcmp(line, "fletcher16")) {
        if (arg) printf("%04" PRIx16 "\n", checksum_fletcher16((const uint8_t *)arg, strlen(arg)));
        else puts("Usage: fletcher16 <text>");
    } else if (!strcmp(line, "fletcher32")) {
        if (arg) printf("%08" PRIx32 "\n", checksum_fletcher32((const uint8_t *)arg, strlen(arg)));
        else puts("Usage: fletcher32 <text>");
    } else if (!strcmp(line, "internet-checksum")) {
        if (arg) printf("%04" PRIx16 "\n", checksum_internet((const uint8_t *)arg, strlen(arg)));
        else puts("Usage: internet-checksum <text>");
    } else if (!strcmp(line, "cksum")) {
        if (arg) printf("%" PRIu32 " %zu\n", checksum_posix_cksum((const uint8_t *)arg, strlen(arg)), strlen(arg));
        else puts("Usage: cksum <text>");
    } else if (!strcmp(line, "xxhash32") || !strcmp(line, "xxhash64") ||
               !strcmp(line, "xxhash3-64") || !strcmp(line, "xxhash3-128")) {
        const uint8_t *data = (const uint8_t *)arg;
        size_t len = arg ? strlen(arg) : 0;
        if (!arg) { puts("Error: missing input"); return; }
        if (!strcmp(line, "xxhash32")) printf("%08" PRIx32 "\n", xxhash32_digest(data,len));
        else if (!strcmp(line, "xxhash64")) printf("%016" PRIx64 "\n", xxhash64_digest(data,len));
        else if (!strcmp(line, "xxhash3-64")) printf("%016" PRIx64 "\n", xxhash3_64_digest(data,len));
        else { uint64_t h[2]; xxhash3_128_digest(data,len,h); printf("%016" PRIx64 "%016" PRIx64 "\n",h[1],h[0]); }
    } else if (!strcmp(line, "html-encode")) {
        if (!arg) { puts("Usage: html-encode <text>"); return; }
        static char output[HTML_OUTPUT_MAX];
        size_t len = strlen(arg);
        for (size_t offset = 0; offset < len;) {
            size_t chunk_len = len - offset;
            if (chunk_len > HTML_CHUNK_INPUT_MAX) chunk_len = HTML_CHUNK_INPUT_MAX;
            if (html_encode((const uint8_t *)arg + offset, chunk_len,
                            output, sizeof(output))) {
                puts("Error: HTML encoding failed");
                return;
            }
            fputs(output, stdout);
            offset += chunk_len;
        }
        putchar('\n');
    } else if (!strcmp(line, "html-decode") || !strcmp(line, "base64url-decode")) {
        if (!arg) { puts("Error: missing input"); return; }
        size_t n=0;
        int rc = !strcmp(line,"html-decode") ? html_decode(arg,strlen(arg),decoded_output,sizeof(decoded_output),&n) : base64_decode(arg,strlen(arg),decoded_output,sizeof(decoded_output),&n);
        if (rc) puts("Error: decoding failed"); else { fwrite(decoded_output,1,n,stdout); putchar('\n'); }
    } else if (!strcmp(line, "hex") || !strcmp(line, "base16") ||
               !strcmp(line, "base32") || !strcmp(line, "base32hex") ||
               !strcmp(line, "base64") || !strcmp(line, "base64url")) {
        if (!arg) {
            puts("Error: missing input");
            return;
        }

        unsigned base = !strcmp(line, "base32") ? 32 : !strcmp(line,"base32hex") ? 3232 :
                        !strcmp(line, "base64") ? 64 : !strcmp(line,"base64url") ? 6464 : 16;

        if (base_command(base, (const uint8_t *)arg, strlen(arg)))
            puts("Error: encoding failed");
    } else if (!strcmp(line, "base")) {
        if (!arg) {
            puts("Usage: base <16|32|64> <text>");
            return;
        }

        char *data = strchr(arg, ' ');
        if (!data) {
            puts("Usage: base <16|32|64> <text>");
            return;
        }

        *data++ = '\0';
        while (*data == ' ') ++data;

        unsigned base = !strcmp(arg, "16") ? 16 :
                        !strcmp(arg, "32") ? 32 :
                        !strcmp(arg, "64") ? 64 : 0;

        if (!base || base_command(base, (const uint8_t *)data, strlen(data)))
            puts("Error: use base 16, 32 or 64");
    } else if (!strcmp(line, "random")) {
        if (!arg) {
            puts("Usage: random <count>");
            return;
        }

        errno = 0;
        char *end;
        long count = strtol(arg, &end, 10);
        if (errno || end == arg || *end || count <= 0 || count > RANDOM_MAX) {
            puts("Usage: random <count> (1-256)");
            return;
        }

        uint8_t bytes[RANDOM_MAX];
        if (random_bytes((int)count, bytes, sizeof(bytes))) {
            puts("Error: random generation failed");
            return;
        }

        print_hex(bytes, (size_t)count);
    } else {
        printf("Unknown command: %s (type help)\n", line);
    }
}

void app_main(void)
{
    usb_serial_jtag_driver_config_t config =
        USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();

    esp_err_t err = usb_serial_jtag_driver_install(&config);
    if (err != ESP_OK) {
        printf("USB Serial/JTAG driver install failed: %s\n",
               esp_err_to_name(err));
        return;
    }

    usb_serial_jtag_vfs_use_driver();
    print_banner();
    puts("Type 'help' for commands.");

    for (;;) {
        printf("> ");
        fflush(stdout);

        if (read_command_line(command_line, sizeof(command_line)))
            puts("Error: input line too long");
        else
            dispatch(command_line);
    }
}

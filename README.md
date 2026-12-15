# ESP-CryptoKit

ESP-CryptoKit is a compact serial-console toolkit for ESP32, written in C and built with ESP-IDF. It brings together cryptographic hashes, non-cryptographic checksums, encoders, UUID generation, and data-conversion utilities.

## Features

| Area | Available functionality |
| --- | --- |
| Cryptographic hashes | MD5, SHA-1, SHA-224/256/384/512, SHA-3 (224/256/384/512), RIPEMD-160, BLAKE2s, BLAKE2b |
| Non-cryptographic hashes | xxHash32, xxHash64, XXH3-64, XXH3-128 |
| Checksums | CRC-8/16/32/64 profiles, Adler-32, Fletcher-16/32, Internet Checksum, POSIX `cksum` |
| Encodings | Hex, Base32, Base32hex, Base64, Base64URL, HTML escaping and a limited HTML entity decoder |
| Identifiers | UUIDv1, v3, v4, v5, v6, and v7 |

The serial command-line interface accepts one line of UTF-8 text at a time. It is not a binary-input interface and does not support streaming files or shell-style quoting/escaping.

## Hardware and software

The project was tested on:

- ESP32-C3 development board (the checked-in defaults target ESP32-C3)
- ESP-IDF **5.5.6**
- USB data cable; the default console uses USB Serial/JTAG

It may work on other versions and boards, but that is not guaranteed.

## Build and flash

With the ESP-IDF environment activated, build with:

```sh
idf.py set-target esp32c3
idf.py build
```

Flash and open the serial monitor (replace the port for your system):

```sh
idf.py -p PORT flash monitor
```

On macOS, find the port with `ls /dev/cu.*`. Exit the monitor with `Ctrl+]`.

## Using the console

The firmware prints a prompt and echoes input. Press Enter to run a command. Type `help` for the on-device command list.

```text
sha256 hello
blake2s 256 hello
xxhash3-128 hello
crc 32 hello
base64url hello
html-encode <hello & goodbye>
uuid5 dns www.widgets.com
```

## Behavior and limitations

- The command input buffer is 32,768 bytes including the terminating NUL, so a line can contain up to 32,767 bytes. Longer lines are rejected. UUID named values and random-byte requests have lower command-specific limits.
- Input is text, so arbitrary binary data, embedded NUL bytes, and file hashing are unavailable through the console.
- Base64 follows RFC 4648. Base64URL and Base32hex use the RFC 4648 URL-safe and extended-hex alphabets. Base64URL decoding accepts padded or unpadded input and rejects non-canonical trailing bits.
- `html-encode` escapes `&`, `<`, `>`, double quote, and apostrophe. `html-decode` supports `amp`, `lt`, `gt`, `quot`, `apos`, and `#39`, plus decimal and hexadecimal numeric character references. It does **not** implement the full WHATWG named-character-reference table.
- Fletcher-16 uses modulo-255 byte accumulators. Fletcher-32 uses big-endian 16-bit words, modulo-65535 accumulators, and treats an odd final byte as the high byte of the last word. The Internet Checksum follows RFC 1071, including zero-padding an odd final byte.
- MD5 and SHA-1 are provided for compatibility only. CRC and other unkeyed checksums detect accidental corruption; they do not provide authentication.
- Random byte generation uses the SAR-ADC entropy source; do not use it concurrently with ADC, I2S, Wi-Fi, or Bluetooth. See `main/random/random.c`.

## Third-party code

- **BLAKE2:** [BLAKE2/BLAKE2](https://github.com/BLAKE2/BLAKE2).
- **xxHash:** [Cyan4973/xxHash](https://github.com/Cyan4973/xxHash).

See upstream source headers and [LICENSE](LICENSE) for applicable license details.

## License

Released under the Apache License 2.0. See [LICENSE](LICENSE).

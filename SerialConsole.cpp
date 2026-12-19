/*
 * SerialConsole.cpp
 *
 * SECURITY: the TLS private key is WRITE-ONLY by design. There is intentionally
 * no command to view or dump it; `status` reports only presence/absence. The
 * certificate (public, served to every TLS client) is likewise never dumped.
 */

#include "Config.h"
#include "SerialConsole.h"
#include "Acl.h"
#include "CertStore.h"
#include "AtRestCrypto.h"
#include "Clock.h"
#include "Crypto.h"
#include "EthGate.h"
#include "FrontDoor.h"
#include "PasskeyStore.h"
#include "SafePrint.h"
#include "Log.h"

#include <Arduino.h>
#include <string.h>
#include <time.h>
#include <esp_heap_caps.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/sha512.h>

// Static buffers (not on the 8 KB loopTask stack); the console is single-threaded.
static char s_pem_raw[MAX_CERT_PEM_LEN + 1];
static char s_cert_pem[MAX_CERT_PEM_LEN + 1];
static char s_key_pem[MAX_KEY_PEM_LEN + 1];

static void print_help() {
    Log.println("Commands:");
    Log.println("  import        import the TLS certificate and private key (prompts for both)");
    Log.println("  status        show TLS material status");
    Log.println("  clear-cert    remove the imported certificate");
    Log.println("  clear-key     erase TLS material from NVS (private key and certificate)");
    Log.println("  stats         show heap, socket table and L2 gate telemetry");
    Log.println("  selftest      run the crypto self-test (P-256/P-384 point validation + ES256/ES384)");
    Log.println("  creds         list stored passkeys (and how full the store is)");
    Log.println("  blocks        list blocked IPs (each block also logs its reason)");
    Log.println("  unblock <ip>  remove one IP from the blocklist");
    Log.println("  clear-blocks  remove every blocked IP");
    Log.println("  reset-admin <ip>  replace the admin allowlist with one non-public IPv4");
    Log.println("  wrap-status   show the eFuse wrapping key and how TLS material is stored");
    Log.println("  wrap-key      burn the eFuse wrapping key and re-seal TLS material (one-way)");
    Log.println("  reboot        restart the device");
    Log.println("  help          this list");
}

// Heap headroom, internal RAM (TLS sessions and the httpd stack), PSRAM (for blocklist).
void memory_report(const char* when) {
    const size_t psramTotal = heap_caps_get_total_size(MALLOC_CAP_SPIRAM);
    Log.printf(
        "Memory [%s]: internal free %u B (low-water %u B), PSRAM free %u / %u B%s\n",
        when ? when : "now",
        (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
        (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
        (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
        (unsigned)psramTotal,
        (psramTotal == 0) ? "  <-- PSRAM NOT AVAILABLE (buffers fall back to internal RAM)" : ""
    );
}

// True when a line is exactly END, ignoring surrounding spaces/tabs.
static bool pem_is_end_line(const char* s, size_t n) {
    size_t a = 0, b = n;
    while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
    return (b - a == 3) && (memcmp(s + a, "END", 3) == 0);
}

// Read raw PEM text until an END line, which is removed; buf is NUL-terminated.
// On overflow, discard input until END or a short quiet timeout.
static int read_pem_until_end(char* buf, size_t cap) {
    if (!buf || cap < 2) return -1;
    size_t len = 0;
    bool overflow = false;
    size_t lineStart = 0;
    char line[16];
    size_t lineLen = 0;
    bool lineLong = false;

    const uint32_t start = millis();
    uint32_t lastReport = start;
    uint32_t lastByteMs = start;
    uint32_t overflowStart = 0;

    Log.println("Reading... (paste the PEM, then type END on a new line and press Enter)");

    for (;;) {
        while (Serial.available()) {
            const char c = (char)Serial.read();
            if (c == '\r') continue; // normalize CRLF -> LF

            if (c == '\n') {
                const bool sentinel = !lineLong && pem_is_end_line(line, lineLen);
                if (sentinel) {
                    if (overflow) {
                        Log.printf("PEM too large: %u bytes is the most this buffer holds. "
                                      "Import aborted; nothing was changed.\n",
                                      (unsigned)(cap - 1));
                        return -1;
                    }
                    len = lineStart;
                    buf[len] = 0;
                    Log.printf("Received %u bytes.\n", (unsigned)len);
                    return (int)len;
                }
                if (!overflow) {
                    if (len + 1 >= cap) {
                        overflow = true;
                        overflowStart = millis();
                    } else {
                        buf[len++] = '\n';
                    }
                }
                lineLen = 0;
                lineLong = false;
                lineStart = len;
                lastByteMs = millis();
                continue;
            }

            // Track the current line separately so END detection survives overflow.
            if (lineLen < sizeof(line)) {
                line[lineLen++] = c;
            } else {
                lineLong = true;
            }

            if (!overflow) {
                if (len + 1 >= cap) {
                    overflow = true;
                    overflowStart = millis();
                } else {
                    buf[len++] = c;
                }
            }
            lastByteMs = millis();
        }
        buf[len] = 0;

        const uint32_t now = millis();
        if (!overflow && len > 0 && (now - lastReport) > 2000) {
            Log.printf("  (%u bytes received so far)\n", (unsigned)len);
            lastReport = now;
        }
        if (overflow && (now - lastByteMs > 3000 || now - overflowStart > 15000)) {
            Log.printf("PEM too large: %u bytes is the most this buffer holds. "
                          "Import aborted; nothing was changed.\n",
                          (unsigned)(cap - 1));
            return -1;
        }
        if (now - start > 60000) {
            Log.println("Timed out waiting for END. Import aborted; nothing was changed.");
            return -1;
        }
        delay(5);
    }
}

static bool pem_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool pem_is_space_or_tab(char c) {
    return c == ' ' || c == '\t' || c == '\r';
}

static bool pem_fail(char* why, size_t whyCap, const char* msg) {
    if (why && whyCap) snprintf(why, whyCap, "%s", msg);
    return false;
}

static bool pem_type_eq(const char* t, size_t n, const char* want) {
    const size_t wl = strlen(want);
    return n == wl && memcmp(t, want, wl) == 0;
}

// Strict full-input PEM parser: validates types, BEGIN/END pairing and body characters,
// and canonicalizes output at 64 columns. certificates=true allows a chain.
static bool normalize_pem(const char* in, size_t inLen, char* out, size_t outCap,
                          bool certificates, char* why, size_t whyCap) {
    if (why && whyCap) why[0] = 0;
    if (!in || !out || outCap == 0) return pem_fail(why, whyCap, "missing PEM buffer");

    const char* const end = in + inLen;
    const char* p = in;
    size_t o = 0;
    size_t blocks = 0;
    size_t keyBlocks = 0;

    while (p < end) {
        while (p < end && pem_ws(*p)) ++p;
        if (p == end) break;

        if ((size_t)(end - p) < 11 || memcmp(p, "-----BEGIN ", 11) != 0) {
            snprintf(why, whyCap, "unexpected data outside a PEM block (byte %u)",
                     (unsigned)(p - in));
            return false;
        }
        p += 11;
        const char* typeStart = p;
        while (p < end && (size_t)(end - p) >= 5 && memcmp(p, "-----", 5) != 0) {
            if (*p == '\n' || *p == '\r') break;
            ++p;
        }
        if (p >= end || (size_t)(end - p) < 5 || memcmp(p, "-----", 5) != 0) {
            return pem_fail(why, whyCap, "malformed BEGIN header line");
        }
        const size_t typeLen = (size_t)(p - typeStart);
        p += 5;
        while (p < end && pem_is_space_or_tab(*p)) ++p;
        if (p < end && *p == '\n') ++p; // optional newline; single-line body allowed

        const bool isCert = pem_type_eq(typeStart, typeLen, "CERTIFICATE");
        const bool isPriv = pem_type_eq(typeStart, typeLen, "PRIVATE KEY") ||
                            pem_type_eq(typeStart, typeLen, "EC PRIVATE KEY");
        if (certificates) {
            if (!isCert) {
                snprintf(why, whyCap, "block %u is not a CERTIFICATE block", (unsigned)(blocks + 1));
                return false;
            }
        } else {
            if (!isPriv) {
                snprintf(why, whyCap,
                         "block %u must be PRIVATE KEY or EC PRIVATE KEY", (unsigned)(blocks + 1));
                return false;
            }
            ++keyBlocks;
            if (keyBlocks > 1) {
                return pem_fail(why, whyCap, "more than one private key block");
            }
        }

        const char* footer = nullptr;
        for (const char* q = p; q < end; ++q) {
            if ((size_t)(end - q) >= 11 && memcmp(q, "-----BEGIN ", 11) == 0) {
                snprintf(why, whyCap,
                         "block %u has a nested BEGIN before END (missing END marker)",
                         (unsigned)(blocks + 1));
                return false;
            }
            if ((size_t)(end - q) >= 9 && memcmp(q, "-----END ", 9) == 0) {
                footer = q;
                break;
            }
        }
        if (!footer) {
            snprintf(why, whyCap,
                     "block %u has no matching END marker (truncated PEM)", (unsigned)(blocks + 1));
            return false;
        }

        if (o + 11 + typeLen + 6 > outCap) {
            return pem_fail(why, whyCap, "PEM output too large");
        }
        memcpy(out + o, "-----BEGIN ", 11); o += 11;
        memcpy(out + o, typeStart, typeLen); o += typeLen;
        memcpy(out + o, "-----\n", 6); o += 6;

        size_t col = 0;
        size_t bodyChars = 0;
        for (const char* q = p; q < footer; ++q) {
            const char c = *q;
            if (pem_ws(c)) continue;
            const bool isB64 = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                               (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
            if (!isB64) {
                snprintf(why, whyCap, "block %u: invalid character in PEM body (byte %u)",
                         (unsigned)(blocks + 1), (unsigned)(q - in));
                return false;
            }
            if (o + 3 > outCap) return pem_fail(why, whyCap, "PEM output too large");
            out[o++] = c;
            ++bodyChars;
            if (++col == 64) { out[o++] = '\n'; col = 0; }
        }
        if (bodyChars == 0) {
            snprintf(why, whyCap, "block %u has an empty PEM body", (unsigned)(blocks + 1));
            return false;
        }
        if (col != 0) out[o++] = '\n';

        const char* f = footer + 9;
        if ((size_t)(end - f) < typeLen + 5 ||
            memcmp(f, typeStart, typeLen) != 0 ||
            memcmp(f + typeLen, "-----", 5) != 0) {
            snprintf(why, whyCap, "block %u: END marker does not match BEGIN",
                     (unsigned)(blocks + 1));
            return false;
        }
        f += typeLen + 5;
        while (f < end && pem_is_space_or_tab(*f)) ++f;
        if (f < end && *f != '\n') {
            snprintf(why, whyCap, "block %u: unexpected text after END marker",
                     (unsigned)(blocks + 1));
            return false;
        }
        if (f < end && *f == '\n') ++f;

        if (o + 9 + typeLen + 6 > outCap) {
            return pem_fail(why, whyCap, "PEM output too large");
        }
        memcpy(out + o, "-----END ", 9); o += 9;
        memcpy(out + o, typeStart, typeLen); o += typeLen;
        memcpy(out + o, "-----\n", 6); o += 6;

        p = f;
        ++blocks;
    }

    if (blocks == 0) {
        return pem_fail(why, whyCap, certificates ? "no CERTIFICATE PEM blocks found"
                                                  : "no private key PEM block found");
    }
    if (!certificates && keyBlocks != 1) {
        return pem_fail(why, whyCap, "expected exactly one private key PEM block");
    }
    if (o + 1 > outCap) return pem_fail(why, whyCap, "PEM output too large");
    out[o] = 0;
    return true;
}

// Guided import: certificate (a chain is fine), then the private key. Nothing is
// written until both are validated.
static void do_import() {
    // 1. Certificate. One paste may carry the whole chain - leaf first, then any
    // intermediates - because that is what a client needs when the leaf is not signed by a
    // directly-trusted root.
    Log.println("Paste the certificate PEM (leaf first; intermediates after it, if any),");
    Log.println("then type END on a new line and press Enter:");
    int n = read_pem_until_end(s_pem_raw, MAX_CERT_PEM_LEN);
    if (n < 0) {
        Log.println("Import aborted; nothing was changed.");
        return;
    }
    char why[160];
    if (!normalize_pem(s_pem_raw, (size_t)n, s_cert_pem, MAX_CERT_PEM_LEN,
                       /*certificates=*/true, why, sizeof(why))) {
        Log.printf("Rejected certificate PEM: %s. Import aborted; nothing was changed.\n", why);
        return;
    }
    const size_t cl = strlen(s_cert_pem);

    // 2. Private key: exactly one private-key block.
    Log.println("Paste the private key PEM, then type END on a new line and press Enter:");
    n = read_pem_until_end(s_pem_raw, MAX_KEY_PEM_LEN);
    if (n < 0) {
        Log.println("Import aborted; nothing was changed.");
        return;
    }
    if (!normalize_pem(s_pem_raw, (size_t)n, s_key_pem, MAX_KEY_PEM_LEN,
                       /*certificates=*/false, why, sizeof(why))) {
        Log.printf("Rejected private key PEM: %s. Import aborted; nothing was changed.\n", why);
        return;
    }
    const size_t kl = strlen(s_key_pem);

    // 2b. TLS key policy: ECDSA P-384 leaf + matching P-384 private key; CA certificates in
    // the pasted chain may be RSA (>= 2048-bit) or ECDSA P-384/P-521, but P-256 CA keys are
    // rejected. Validate both halves (and that they match) BEFORE burning an eFuse or erasing
    // anything, so a rejected paste leaves the device exactly as it was.
    {
        char why[256];
        if (!certstore_validate_tls_policy(s_cert_pem, cl, s_key_pem, kl, why, sizeof(why))) {
            Log.printf("Rejected: %s.\n", why);
            Log.println("Leaf + key must be ECDSA P-384; CA certs may be RSA (>=2048-bit) or "
                        "ECDSA P-384/P-521 (no P-256 CA). Import aborted; nothing was changed.");
            return;
        }
        Log.println("Key policy check passed: ECDSA P-384 leaf + matching key, CA chain allowed.");
    }

    // 3. Policy: with kAtRestWrapRequired the key is burned here, once; renewal finds it present.
    if (kAtRestWrapRequired) {
        const AtRestKeyState st = atrest_key_state();
        if (st == ATREST_KEY_ERROR) {
            Log.println("kAtRestWrapRequired is set but eFuse " ATREST_BLOCK_NAME
                        " is owned by another purpose. Import aborted.");
            return;
        }
        if (st == ATREST_NO_KEY) {
            char msg[96];
            if (!atrest_provision(msg, sizeof(msg))) {
                Log.printf("Burning the wrapping key failed: %s\n", msg);
                Log.println("Import aborted; nothing was written.");
                return;
            }
            Log.println("Burned eFuse " ATREST_BLOCK_NAME " as an HMAC_UP key.");
            certstore_clear_burn_latch();
        }
    }

    // 4. Erase the full TLS partition before writing so no stale plaintext key remains.
    if (!certstore_wipe_partition()) {
        Log.println("Could not erase the TLS partition. Import aborted.");
        return;
    }

    // 5. Store both halves (sealed whenever a wrapping key is present).
    if (!certstore_save_cert(s_cert_pem, cl)) {
        Log.println("Failed to save certificate. Import aborted.");
        if (!certstore_clear_key()) {
            Log.println("WARNING: could not erase the TLS partition after the failed save.");
        }
        return;
    }
    // Say how much was stored, not just that it worked: a chain that arrived incomplete
    // looks exactly like a chain that arrived whole until a browser refuses the handshake.
    size_t blocks = 0;
    for (const char* q = s_cert_pem; (q = strstr(q, "-----BEGIN ")) != nullptr; q += 11) {
        ++blocks;
    }
    Log.printf("Certificate saved: %u PEM block(s), %u bytes (%s).\n",
                  (unsigned)blocks, (unsigned)cl,
                  certstore_cert_material() == CERT_MATERIAL_SEALED ? "sealed" : "plaintext");

    if (!certstore_save_key(s_key_pem, kl)) {
        Log.println("Failed to save private key. Erasing TLS partition to remove any partial key material...");
        if (!certstore_clear_key()) {
            Log.println("WARNING: could not erase the TLS partition after the failed save.");
        }
        Log.println("Import aborted; no TLS material is stored.");
        return;
    }
    Log.printf("Private key saved: %u bytes (%s).\n", (unsigned)kl,
                  certstore_key_material() == CERT_MATERIAL_SEALED ? "sealed" : "plaintext");

    // 5. Done -> reboot.
    Log.println("All TLS material imported. Rebooting in 3 seconds...");
    delay(3000);
    ESP.restart();
}

// One line per credential, streamed via cred_foreach. Shows "ever used" vs "used this boot"
// (a healthy key can be "never this boot" after a reboot; "NEVER used" after weeks is stale).
struct CredListing {
    size_t shown;
};

static bool print_credential(const StoredCredential* c, const CredRuntime* rt, void* raw) {
    CredListing* st = (CredListing*)raw;
    const char* ever = c->lastUsedAtMs ? "used" : "NEVER used";
    const char* boot = (rt->usedThisBoot < 0) ? "boot state unknown"
                                              : (rt->usedThisBoot ? "used this boot" : "not used this boot");
    // Sanitized: a corrupt/foreign blob need not obey the enrollment whitelist.
    const char* alg = (c->alg == PASSKEY_ALG_ES384) ? "ES384"
                    : (c->alg == PASSKEY_ALG_ES256) ? "ES256" : "alg?";
    Log.printf("  %u: ", (unsigned)++st->shown);
    safe_print(c->email, MAX_EMAIL_LEN);
    Log.printf(" (%s, %s, %s%s", ever, boot, alg, rt->stateMalformed ? ", STATE ERROR" : "");

    // Last-used date in UTC (the device has no timezone).
    if (rt->lastSeenUnix) {
        const time_t when = (time_t)rt->lastSeenUnix;
        struct tm tmv;
        char text[32];
        if (gmtime_r(&when, &tmv) && strftime(text, sizeof(text), "%Y-%m-%d %H:%MZ", &tmv)) {
            Log.printf(", last %s", text);
        }
    }
    Log.printf("%s)\n", rt->disabled ? ", DISABLED" : "");
    return true;
}

static void print_credentials() {
    CredListing st = { 0 };
    Log.printf("Credentials: %u of %u slots used\n", (unsigned)cred_count(),
                  (unsigned)kMaxCredentials);
    cred_foreach(print_credential, &st);
    if (st.shown == 0) {
        Log.println("  (none - open the admin page and register a passkey)");
    }
}

// ---------------------------------------------------------------------------
// selftest: exercise the P-256/P-384 point validation and the ES256/ES384 paths.
// ---------------------------------------------------------------------------

// mbedTLS RNG callback, backed by the ESP32 hardware RNG (via crypto_random).
static int selftest_rng(void* ctx, unsigned char* out, size_t len) {
    (void)ctx;
    crypto_random((uint8_t*)out, len);
    return 0;
}

// Minimal DER SEQUENCE { INTEGER r, INTEGER s } encoder (the inverse of
// der_sig_to_rs in Crypto.cpp). Returns the encoded length, or 0 on overflow.
static size_t der_encode_int(const uint8_t* v, size_t n, uint8_t* out) {
    size_t i = 0;
    while (i < n - 1 && v[i] == 0) ++i;          // strip leading zeros
    const size_t len = n - i;
    const uint8_t pad = (v[i] & 0x80) ? 1 : 0;   // sign byte for a high bit
    out[0] = 0x02;
    out[1] = (uint8_t)(len + pad);
    if (pad) out[2] = 0x00;
    memcpy(out + 2 + pad, v + i, len);
    return 2 + pad + len;
}

static size_t rs_to_der(const uint8_t* r, const uint8_t* s, size_t n,
                        uint8_t* out, size_t cap) {
    uint8_t ri[CRYPTO_P384_COORD_LEN + 3], si[CRYPTO_P384_COORD_LEN + 3];
    if (n == 0 || n > CRYPTO_P384_COORD_LEN) return 0;
    const size_t rl = der_encode_int(r, n, ri);
    const size_t sl = der_encode_int(s, n, si);
    const size_t body = rl + sl;
    if (2 + body > cap) return 0;
    out[0] = 0x30;
    out[1] = (uint8_t)body;
    memcpy(out + 2, ri, rl);
    memcpy(out + 2 + rl, si, sl);
    return 2 + body;
}

bool run_selftest() {
    int failures = 0;

    // Generator point G and p - 1 for P-256.
    static const uint8_t gx[32] = { 0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96 };
    static const uint8_t gy[32] = { 0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,0x7c,0x0f,0x9e,0x16,0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5 };
    static const uint8_t zero[32] = { 0 };
    // p - 1 (the P-256 prime minus one).
    static const uint8_t pm1[32] = { 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe };
    static const uint8_t one[32] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };

    // Generator point G and p - 1 for P-384 (NIST FIPS 186-4 / SEC 2).
    static const uint8_t gx384[48] = {
        0xaa,0x87,0xca,0x22,0xbe,0x8b,0x05,0x37,0x8e,0xb1,0xc7,0x1e,
        0xf3,0x20,0xad,0x74,0x6e,0x1d,0x3b,0x62,0x8b,0xa7,0x9b,0x98,
        0x59,0xf7,0x41,0xe0,0x82,0x54,0x2a,0x38,0x55,0x02,0xf2,0x5d,
        0xbf,0x55,0x29,0x6c,0x3a,0x54,0x5e,0x38,0x72,0x76,0x0a,0xb7 };
    static const uint8_t gy384[48] = {
        0x36,0x17,0xde,0x4a,0x96,0x26,0x2c,0x6f,0x5d,0x9e,0x98,0xbf,
        0x92,0x92,0xdc,0x29,0xf8,0xf4,0x1d,0xbd,0x28,0x9a,0x14,0x7c,
        0xe9,0xda,0x31,0x13,0xb5,0xf0,0xb8,0xc0,0x0a,0x60,0xb1,0xce,
        0x1d,0x7e,0x81,0x9d,0x7a,0x43,0x1d,0x7c,0x90,0xea,0x0e,0x5f };
    static const uint8_t zero384[48] = { 0 };
    // p - 1 (the P-384 prime minus one).
    static const uint8_t pm1_384[48] = {
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,0xff,0xff,0xff,0xff,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xfe };
    static const uint8_t one384[48] = {
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };

    if (!crypto_p256_pubkey_valid(gx, gy)) ++failures;
    if (crypto_p256_pubkey_valid(zero, zero)) ++failures;
    if (crypto_p256_pubkey_valid(pm1, zero)) ++failures;
    if (crypto_p256_pubkey_valid(one, one)) ++failures;

    if (!crypto_p384_pubkey_valid(gx384, gy384)) ++failures;
    if (crypto_p384_pubkey_valid(zero384, zero384)) ++failures;
    if (crypto_p384_pubkey_valid(pm1_384, zero384)) ++failures;
    if (crypto_p384_pubkey_valid(one384, one384)) ++failures;

    // Cross-curve confusion: the P-256 generator (right-aligned or left-aligned) must not
    // pass as a P-384 point, and vice versa.
    {
        uint8_t px[48] = { 0 }, py[48] = { 0 };
        memcpy(px, gx, 32);
        memcpy(py, gy, 32);
        if (crypto_p384_pubkey_valid(px, py)) ++failures;
        if (crypto_p384_pubkey_valid(px + 16, py + 16)) ++failures;
        if (crypto_p256_pubkey_valid(gx384 + 16, gy384 + 16)) ++failures;
    }

    // Regression: a degenerate key must fail verification regardless of the
    // signature (the guard runs before any signature parsing).
    {
        static const uint8_t msg[] = "PoE-Passkey selftest";
        uint8_t junk[8] = { 0 };
        if (crypto_verify_es256(zero, zero, msg, sizeof(msg) - 1, junk, sizeof(junk))) ++failures;
        if (crypto_verify_es384(zero384, zero384, msg, sizeof(msg) - 1, junk, sizeof(junk))) ++failures;
    }

    // End-to-end positive ES256: generate a P-256 key, sign SHA-256, verify via ES256.
    {
        static const uint8_t msg[] = "PoE-Passkey selftest";
        mbedtls_ecp_group grp;
        mbedtls_ecp_point Q;
        mbedtls_mpi d, r, s;
        mbedtls_ecp_group_init(&grp);
        mbedtls_ecp_point_init(&Q);
        mbedtls_mpi_init(&d);
        mbedtls_mpi_init(&r);
        mbedtls_mpi_init(&s);

        // All buffers are declared (and initialized) up front so no `goto` below
        // crosses an initialization.
        bool ok = false;
        uint8_t hash[32] = { 0 };
        uint8_t pub[65] = { 0 };
        size_t pubLen = 0;
        uint8_t rbuf[32] = { 0 }, sbuf[32] = { 0 };
        uint8_t der[72] = { 0 };
        size_t derLen = 0;

        if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) goto pos_done;
        if (mbedtls_ecp_gen_keypair(&grp, &d, &Q, selftest_rng, nullptr) != 0) goto pos_done;

        crypto_sha256(msg, sizeof(msg) - 1, hash);
        if (mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, sizeof(hash), selftest_rng, nullptr) != 0) goto pos_done;

        if (mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &pubLen, pub, sizeof(pub)) != 0) goto pos_done;
        if (pubLen != 65 || pub[0] != 0x04) goto pos_done;

        if (mbedtls_mpi_write_binary(&r, rbuf, sizeof(rbuf)) != 0) goto pos_done;
        if (mbedtls_mpi_write_binary(&s, sbuf, sizeof(sbuf)) != 0) goto pos_done;

        derLen = rs_to_der(rbuf, sbuf, 32, der, sizeof(der));
        if (derLen == 0) goto pos_done;

        if (!crypto_verify_es256(pub + 1, pub + 33, msg, sizeof(msg) - 1, der, derLen)) goto pos_done;
        // Tampered message must fail.
        {
            uint8_t bad[sizeof(msg)];
            memcpy(bad, msg, sizeof(msg));
            bad[0] ^= 0x01;
            if (crypto_verify_es256(pub + 1, pub + 33, bad, sizeof(msg) - 1, der, derLen)) goto pos_done;
        }
        ok = true;

    pos_done:
        mbedtls_ecp_point_free(&Q);
        mbedtls_ecp_group_free(&grp);
        mbedtls_mpi_free(&d);
        mbedtls_mpi_free(&r);
        mbedtls_mpi_free(&s);
        if (!ok) ++failures;
    }

    // End-to-end positive ES384: generate a P-384 key, sign SHA-384, verify via ES384.
    {
        static const uint8_t msg[] = "PoE-Passkey selftest";
        mbedtls_ecp_group grp;
        mbedtls_ecp_point Q;
        mbedtls_mpi d, r, s;
        mbedtls_ecp_group_init(&grp);
        mbedtls_ecp_point_init(&Q);
        mbedtls_mpi_init(&d);
        mbedtls_mpi_init(&r);
        mbedtls_mpi_init(&s);

        bool ok = false;
        uint8_t hash[48] = { 0 };
        uint8_t pub[97] = { 0 };
        size_t pubLen = 0;
        uint8_t rbuf[48] = { 0 }, sbuf[48] = { 0 };
        uint8_t der[104] = { 0 };
        size_t derLen = 0;

        if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP384R1) != 0) goto pos384_done;
        if (mbedtls_ecp_gen_keypair(&grp, &d, &Q, selftest_rng, nullptr) != 0) goto pos384_done;

        mbedtls_sha512(msg, sizeof(msg) - 1, hash, 1 /* SHA-384 */);
        if (mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, sizeof(hash), selftest_rng, nullptr) != 0) goto pos384_done;

        if (mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &pubLen, pub, sizeof(pub)) != 0) goto pos384_done;
        if (pubLen != 97 || pub[0] != 0x04) goto pos384_done;

        if (mbedtls_mpi_write_binary(&r, rbuf, sizeof(rbuf)) != 0) goto pos384_done;
        if (mbedtls_mpi_write_binary(&s, sbuf, sizeof(sbuf)) != 0) goto pos384_done;

        derLen = rs_to_der(rbuf, sbuf, 48, der, sizeof(der));
        if (derLen == 0) goto pos384_done;

        if (!crypto_verify_es384(pub + 1, pub + 49, msg, sizeof(msg) - 1, der, derLen)) goto pos384_done;
        // Tampered message must fail.
        {
            uint8_t bad[sizeof(msg)];
            memcpy(bad, msg, sizeof(msg));
            bad[0] ^= 0x01;
            if (crypto_verify_es384(pub + 1, pub + 49, bad, sizeof(msg) - 1, der, derLen)) goto pos384_done;
        }
        ok = true;

    pos384_done:
        mbedtls_ecp_point_free(&Q);
        mbedtls_ecp_group_free(&grp);
        mbedtls_mpi_free(&d);
        mbedtls_mpi_free(&r);
        mbedtls_mpi_free(&s);
        if (!ok) ++failures;
    }

    // The L2 frame classifier (EthGate.cpp).
    if (!eth_gate_selftest()) ++failures;

    if (failures == 0) {
        Log.println("[selftest] elliptic curve test: PASS");
        return true;
    }
    Log.println("[selftest] elliptic curve test: FAIL");
    return false;
}

// Read one line from Serial with a timeout (used by the burn confirmation).
static bool read_line(char* out, size_t cap, uint32_t timeoutMs) {
    size_t n = 0;
    const uint32_t start = millis();
    out[0] = 0;
    for (;;) {
        while (Serial.available()) {
            const char c = (char)Serial.read();
            if (c == '\r') continue;
            if (c == '\n') {
                out[n] = 0;
                return true;
            }
            if (n + 1 < cap) {
                out[n++] = c;
            }
        }
        if (millis() - start > timeoutMs) {
            out[n] = 0;
            return false;
        }
        delay(10);
    }
}

static const char* material_name(CertMaterial m) {
    switch (m) {
        case CERT_MATERIAL_PLAIN:      return "plaintext";
        case CERT_MATERIAL_SEALED:     return "sealed (eFuse-wrapped)";
        case CERT_MATERIAL_UNREADABLE: return "UNREADABLE (no/wrong eFuse key)";
        default:                       return "absent";
    }
}

static void print_wrap_status() {
    const AtRestKeyState st = atrest_key_state();
    const char* k = (st == ATREST_KEY_OK)     ? "present (HMAC_UP, read-protected)"
                    : (st == ATREST_NO_KEY)   ? "absent (block free)"
                                              : "UNUSABLE (purpose reserved)";
    Log.printf("eFuse key (%s):  %s\n", ATREST_BLOCK_NAME, k);
    Log.printf("Certificate:      %s\n", material_name(certstore_cert_material()));
    Log.printf("Private key:      %s\n", material_name(certstore_key_material()));
    Log.printf("Storage policy:   %s\n",
                  kAtRestWrapRequired ? "plaintext refused" : "plaintext allowed when unkeyed");
    if (certstore_burn_latched()) {
        Log.println("Burn latch:       SET (a previous eFuse burn failed; not retried)");
    }
}

static void do_wrap_key() {
    const AtRestKeyState st = atrest_key_state();
    if (st == ATREST_KEY_OK) {
        // Already provisioned: clear any stale latch and make sure material is sealed.
        char m[96];
        certstore_clear_burn_latch();
        const bool ok = certstore_reseal(m, sizeof(m));
        Log.printf("%s already holds an HMAC key; latch cleared, %s.\n",
                      ATREST_BLOCK_NAME, ok ? "material sealed" : m);
        return;
    }
    if (st == ATREST_KEY_ERROR) {
        Log.printf("%s cannot be used (purpose reserved by something else).\n", ATREST_BLOCK_NAME);
        return;
    }
    if (!certstore_has_cert() || !certstore_has_key()) {
        Log.println("Import the certificate and private key first (`import`).");
        return;
    }

    Log.println("\nAbout to burn eFuse " ATREST_BLOCK_NAME " as an HMAC_UP key.");
    Log.println("This is PERMANENT. The stored TLS material will be re-encrypted under it.");
    Log.println("KEY5 is the only block this project uses; KEY0..KEY4 stay free for");
    Log.println("flash encryption or secure boot.");
    Log.println("Type BURN and press Enter to continue, anything else to abort:");

    char line[16];
    if (!read_line(line, sizeof(line), 60000)) {
        Log.println("Timed out. Nothing was burned.");
        return;
    }
    if (strcmp(line, "BURN") != 0) {
        Log.println("Aborted. Nothing was burned.");
        return;
    }

    char msg[96];
    if (!atrest_provision(msg, sizeof(msg))) {
        Log.printf("Burn failed: %s\n", msg);
        Log.println("No TLS material was changed.");
        return;
    }
    Log.println("eFuse key burned and verified by a seal/open round trip.");
    certstore_clear_burn_latch();

    if (!certstore_reseal(msg, sizeof(msg))) {
        Log.printf("WARNING: %s\n", msg);
        Log.println("The key is usable, but the stored material may still be plaintext.");
        Log.println("Check `wrap-status`, then run `import` to re-seal.");
        return;
    }
    Log.println("TLS material re-sealed. Rebooting...");
    delay(1500);
    ESP.restart();
}

void serial_console_poll() {
    if (!Serial.available()) return;

    String cmd = Serial.readStringUntil('\n');
    cmd.trim();
    if (cmd.length() == 0) return;

    if (cmd == "help") {
        print_help();
    } else if (cmd == "import") {
        do_import();
    } else if (cmd == "status") {
        Log.printf("Certificate (NVS):     %s\n", certstore_has_cert() ? "present" : "absent");
        Log.printf("Private key (NVS):     %s\n", certstore_has_key() ? "present" : "absent");

        // The clock, because every "last used" date in the credential store is only as good as
        // this: say whether the device knows the time, what it believes it is, and where that
        // came from. An UNKNOWN clock is exactly why the admin page would be showing dots
        // instead of dates.
        uint32_t unixNow = 0;
        if (!clock_now(&unixNow)) {
            Log.println("Device time:           UNKNOWN (no NTP sync, nothing in the RTC) - "
                           "last-used dates are NOT being recorded");
        } else {
            const time_t when = (time_t)unixNow;
            struct tm tmv;
            char text[32] = "?";
            if (gmtime_r(&when, &tmv)) {
                strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%SZ", &tmv);
            }
            const uint32_t lastSyncMs = clock_last_sync_ms();
            if (lastSyncMs) {
                Log.printf("Device time (NTP):     %s (%u s since the last sync)\n", text,
                              (unsigned)((millis() - lastSyncMs) / 1000));
            } else {
                Log.printf("Device time (RTC):     %s (NTP has not answered yet this boot)\n",
                              text);
            }
        }

        // The certificate that is actually served (the NVS store is the only source), and its
        // fingerprint - the value to compare against the browser's trust store (README:
        // "Trusting the certificate in the browser").
        size_t cl = 0;
        const char* pem = certstore_cert(&cl);
        if (pem && cl) {
            char fp[64];
            Log.printf("Serving:               cert %u B, SHA-1 %s\n", (unsigned)cl,
                          certstore_cert_fingerprint(pem, cl, fp, sizeof(fp)) ? fp : "(unparseable)");
        } else {
            Log.println("Serving:               no certificate (httpd_ssl will not start)");
        }
        print_wrap_status();
    } else if (cmd == "creds") {
        print_credentials();
    } else if (cmd == "selftest") {
        run_selftest();
    } else if (cmd == "stats") {
        memory_report("stats");
        // Socket-table telemetry: free socket slots vs open sessions.
        server_socket_report();
        // L2 gate telemetry: proof that the Ethernet RX filter is doing work.
        // "charged" counts the connection requests it accounted and delivered;
        // "refused" counts the SYNs it dropped before lwIP (blocklisted or over
        // the per-window budget).
        if (eth_gate_active()) {
            uint32_t frames = 0, charged = 0, refused = 0;
            uint32_t v6 = 0, frags = 0, bad = 0;
            eth_gate_stats(&frames, &charged, &refused, &v6, &frags, &bad);
            Log.printf("L2 gate:        active, %u frames seen, %u SYNs charged, "
                       "%u SYNs refused (blocked/over-budget)\n",
                          (unsigned)frames, (unsigned)charged, (unsigned)refused);
            Log.printf("                refused at L2: %u IPv6, %u IP fragment(s), "
                       "%u unsupported/malformed\n",
                          (unsigned)v6, (unsigned)frags, (unsigned)bad);
        } else {
            Log.println("L2 gate:        inactive (request-level gate only)");
        }
        Log.printf("Blocklist:      %u of %u IP(s) blocked (see 'blocks')\n",
                      (unsigned)frontdoor_blocklist_count(),
                      (unsigned)kBlocklistMaxEntries);
    } else if (cmd == "blocks") {
        const uint16_t total = frontdoor_blocklist_count();
        if (total == 0) {
            Log.println("Blocklist is empty.");
        } else {
            // Static, not on the loopTask stack (see the note above the PEM buffers);
            // the list is capped for display - `total` still reports the real count.
            static uint32_t ips[32];
            const uint16_t shown = frontdoor_blocklist_snapshot(ips, 32);
            Log.printf("Blocked IPs (%u):\n", (unsigned)total);
            for (uint16_t i = 0; i < shown; ++i) {
                char ipBuf[16];
                ipv4_to_string(ips[i], ipBuf, sizeof(ipBuf));
                Log.printf("  %s\n", ipBuf);
            }
            if (total > shown) {
                Log.printf("  ... and %u more\n", (unsigned)(total - shown));
            }
            Log.println("Remove one with 'unblock <ip>', all with 'clear-blocks'.");
        }
    } else if (cmd.startsWith("unblock ")) {
        String arg = cmd.substring(8);
        arg.trim();
        IPAddress addr;
        if (!addr.fromString(arg)) {
            Log.println("Usage: unblock <ipv4 address>   (list them with 'blocks')");
        } else if (frontdoor_unblock_ip((uint32_t)addr)) {
            Log.println("Unblocked. That host can reconnect now.");
        } else {
            Log.println("That IP is not on the blocklist.");
        }
    } else if (cmd == "clear-blocks") {
        frontdoor_clear_blocklist();
        Log.println("Blocklist cleared. Every previously blocked host can reconnect.");
    } else if (cmd.startsWith("reset-admin ")) {
        String arg = cmd.substring(12);
        arg.trim();
        IPAddress addr;
        if (!addr.fromString(arg)) {
            Log.println("Usage: reset-admin <ipv4 address>   (must be non-public, e.g. 192.168.1.6)");
        } else if (acl_reset_admin((uint32_t)addr)) {
            char ipBuf[16];
            ipv4_to_string((uint32_t)addr, ipBuf, sizeof(ipBuf));
            Log.printf("Admin allowlist reset to %s (persisted; survives reboot).\n",
                           ipBuf);
        } else {
            Log.println("Refused: that address is not non-public (must be 10/8, 172.16/12, "
                           "192.168/16, 127/8, or 169.254/16).");
        }
    } else if (cmd == "clear-cert") {
        Log.println(certstore_clear_cert() ? "Certificate cleared." : "No certificate to clear.");
    } else if (cmd == "clear-key") {
        if (certstore_clear_key()) {
            Log.println("Private key cleared: TLS partition erased (certificate removed too).");
        } else {
            Log.println("Failed to clear private key: TLS partition erase failed.");
        }
    } else if (cmd == "wrap-status") {
        print_wrap_status();
    } else if (cmd == "wrap-key") {
        do_wrap_key();
    } else if (cmd == "reboot") {
        Log.println("Rebooting...");
        delay(100);
        ESP.restart();
    } else {
        Log.println("Unknown command. Type 'help'.");
    }
}

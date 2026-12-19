/*
 * CertStore.cpp
 */

#include "CertStore.h"
#include "AtRestCrypto.h"
#include "Config.h"
#include "Crypto.h"
#include "Log.h"

#include <Preferences.h>
#include <nvs_flash.h>
#include <stdio.h>
#include <string.h>
#include <mbedtls/sha1.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/pk.h>
#include <mbedtls/ecp.h>

static Preferences s_tls;
static const char* TLS_NS = "tls";

// TLS material has its own partition so it can be erased wholesale when sealing.
static const char* NVS_TLS_PART = "nvs_tls";

static char s_cert[MAX_CERT_PEM_LEN + 1];
static size_t s_certLen = 0;
static char s_key[MAX_KEY_PEM_LEN + 1];
static size_t s_keyLen = 0;

static CertMaterial s_certMat = CERT_MATERIAL_NONE;
static CertMaterial s_keyMat  = CERT_MATERIAL_NONE;
static bool s_burnLatched = false;

// Scratch record buffer; a sealed record must still fit one NVS blob. The nvs_tls partition
// is 0x8000 (32 KB); NVS multi-page blobs are capped at 97.6% of the partition minus 4000 B
// (~27.9 KB here), so the largest record (sealed certificate) must stay under that.
static uint8_t s_rec[MAX_CERT_PEM_LEN + ATREST_OVERHEAD + 1];
static_assert(MAX_CERT_PEM_LEN + ATREST_OVERHEAD <= 27900,
              "sealed certificate record would exceed the nvs_tls NVS blob limit");
static_assert(MAX_KEY_PEM_LEN + ATREST_OVERHEAD <= sizeof(s_rec),
              "s_rec must be able to hold a sealed private key record");
static_assert(2 * (MAX_CERT_PEM_LEN + ATREST_OVERHEAD) <= 32000,
              "cert + key records must both fit in the 32 KB nvs_tls partition");

// Mount the TLS partition, recovering the two "needs formatting" errors.
static bool tls_partition_mount() {
    esp_err_t err = nvs_flash_init_partition(NVS_TLS_PART);
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        Log.printf("[tls] partition %s must be formatted (%s): erasing\n",
                      NVS_TLS_PART, esp_err_to_name(err));
        nvs_flash_erase_partition(NVS_TLS_PART);
        err = nvs_flash_init_partition(NVS_TLS_PART);
    }
    if (err != ESP_OK) {
        Log.printf("[tls] FATAL: partition %s is unavailable (%s). The flashed "
                      "partitions.csv needs an entry named %s.\n",
                      NVS_TLS_PART, esp_err_to_name(err), NVS_TLS_PART);
        return false;
    }
    return true;
}

bool certstore_wipe_partition() {
    const bool keepLatch = s_burnLatched;
    s_tls.end();
    const esp_err_t err = nvs_flash_erase_partition(NVS_TLS_PART);
    if (err != ESP_OK) {
        Log.printf("[tls] erase of %s failed: %s\n", NVS_TLS_PART, esp_err_to_name(err));
        return false;
    }
    if (!tls_partition_mount()) {
        return false;
    }
    if (!s_tls.begin(TLS_NS, false, NVS_TLS_PART)) {
        Log.println("[tls] could not re-open the TLS namespace after erase");
        return false;
    }
    // Preserve a burn-failure latch across the erase.
    if (!keepLatch) {
        s_burnLatched = false;
    } else if (s_tls.putUChar("bfail", 1) != 1) {
        Log.println("[tls] WARNING: could not restore burn-failure latch after erase");
    }
    return true;
}

// Load one entry into `dst`; false only when it exists but cannot be interpreted.
static bool load_entry(const char* nvsKey, const char* label,
                       char* dst, size_t dstCap, size_t* outLen, CertMaterial* mat) {
    dst[0] = 0;
    *outLen = 0;
    *mat = CERT_MATERIAL_NONE;

    const size_t got = s_tls.getBytes(nvsKey, s_rec, sizeof(s_rec));
    if (got == 0) {
        return true; // nothing stored
    }

    if (atrest_is_sealed(s_rec, got)) {
        const size_t n = atrest_open(s_rec, got, label, (uint8_t*)dst, dstCap - 1);
        if (n == 0) {
            *mat = CERT_MATERIAL_UNREADABLE;
            return false;
        }
        dst[n] = 0;
        *outLen = n;
        *mat = CERT_MATERIAL_SEALED;
        return true;
    }

    if (got >= dstCap) {
        *mat = CERT_MATERIAL_UNREADABLE;
        return false;
    }
    memcpy(dst, s_rec, got);
    dst[got] = 0;
    *outLen = got;
    *mat = CERT_MATERIAL_PLAIN;
    return true;
}

// Write one entry, sealed when a wrapping key is available.
static bool store_entry(const char* nvsKey, const char* label,
                        const char* pem, size_t len) {
    const AtRestKeyState keyState = atrest_key_state();
    const bool haveKey = (keyState == ATREST_KEY_OK);

    if (!haveKey && kAtRestWrapRequired) {
        Log.printf("[tls] refusing to store plaintext: kAtRestWrapRequired is set and "
                      "eFuse " ATREST_BLOCK_NAME " has no wrapping key\n");
        return false;
    }

    size_t recLen = 0;
    if (haveKey) {
        recLen = atrest_seal(label, (const uint8_t*)pem, len, s_rec, sizeof(s_rec));
        if (recLen == 0) {
            Log.printf("[tls] sealing failed; nothing written\n");
            return false;
        }
    } else {
        if (len > sizeof(s_rec)) {
            return false;
        }
        memcpy(s_rec, pem, len);
        recLen = len;
    }

    if (s_tls.putBytes(nvsKey, s_rec, recLen) != recLen) {
        return false;
    }
    return true;
}

void certstore_begin() {
    if (!tls_partition_mount()) {
        return;   // no partition: report as "no material" so the console stays usable
    }
    if (!s_tls.begin(TLS_NS, false, NVS_TLS_PART)) {
        Log.printf("[tls] could not open the TLS namespace on %s\n", NVS_TLS_PART);
        return;
    }
    s_burnLatched = (s_tls.getUChar("bfail", 0) != 0);

    const bool certOk = load_entry("cert", ATREST_LABEL_CERT,
                                   s_cert, sizeof(s_cert), &s_certLen, &s_certMat);
    const bool keyOk  = load_entry("key", ATREST_LABEL_KEY,
                                   s_key, sizeof(s_key), &s_keyLen, &s_keyMat);

    if (!certOk || !keyOk) {
        Log.printf("[tls] TLS material present but unreadable (sealed record could not be "
                      "opened; check eFuse " ATREST_BLOCK_NAME "). Run `import` to replace it.\n");
        return;
    }

    const bool haveBoth = (s_certLen > 0 && s_keyLen > 0);
    // Never burn an eFuse or re-seal material that fails the TLS key policy: leave it
    // untouched (resolve_tls() refuses it and halts into the console so `import` can
    // replace it with acceptable material).
    if (haveBoth) {
        char why[256];
        if (!certstore_validate_tls_policy(s_cert, s_certLen, s_key, s_keyLen, why, sizeof(why))) {
            Log.printf("[tls] stored TLS material fails the key policy (%s); leaving it untouched\n", why);
            return;
        }
    }
    const bool anyPlain = (s_certMat == CERT_MATERIAL_PLAIN || s_keyMat == CERT_MATERIAL_PLAIN);
    if (!haveBoth || !anyPlain) {
        return;
    }

    const AtRestKeyState st = atrest_key_state();
    char msg[96];

    if (st == ATREST_KEY_OK) {
        if (s_burnLatched) {
            Log.println("[tls] WARNING: a previous eFuse burn failed; not sealing with a key "
                        "that may be incomplete. Material stays plaintext (see `wrap-status`).");
            return;
        }
        if (!certstore_reseal(msg, sizeof(msg))) {
            Log.printf("[tls] could not seal stored material: %s\n", msg);
        } else {
            Log.println("[tls] stored TLS material sealed with the eFuse key.");
        }
        return;
    }

    if (!kAtRestWrapRequired) {
        Log.println("[tls] TLS material is stored plaintext (kAtRestWrapRequired is false).");
        return;
    }

    if (st == ATREST_KEY_ERROR) {
        Log.println("[tls] WARNING: kAtRestWrapRequired is set but eFuse " ATREST_BLOCK_NAME
                    " is owned by another purpose. Material stays plaintext.");
        return;
    }

    // Policy requires wrapping, material is present, BLK_KEY5 is free: burn now.
    if (s_burnLatched) {
        Log.println("[tls] WARNING: kAtRestWrapRequired is set but a previous burn failed; "
                    "not retrying. Material stays plaintext (see `wrap-status`).");
        return;
    }

    if (!atrest_provision(msg, sizeof(msg))) {
        s_tls.putUChar("bfail", 1);
        s_burnLatched = true;
        Log.printf("[tls] ERROR: could not burn " ATREST_BLOCK_NAME ": %s\n", msg);
        Log.println("[tls] Material stays plaintext. Check `wrap-status` and use `wrap-key`.");
        return;
    }
    s_tls.remove("bfail");
    s_burnLatched = false;
    Log.println("[tls] burned eFuse " ATREST_BLOCK_NAME " and sealed the stored material.");

    if (!certstore_reseal(msg, sizeof(msg))) {
        Log.printf("[tls] WARNING: sealing after the burn failed: %s\n", msg);
    }
}

bool certstore_burn_latched() { return s_burnLatched; }

void certstore_clear_burn_latch() {
    s_burnLatched = false;
    s_tls.remove("bfail");
}

const char* certstore_cert(size_t* outLen) {
    if (outLen) *outLen = s_certLen;
    return s_certLen ? s_cert : nullptr;
}

const char* certstore_key(size_t* outLen) {
    if (outLen) *outLen = s_keyLen;
    return s_keyLen ? s_key : nullptr;
}

bool certstore_has_cert() { return s_certLen > 0; }
bool certstore_has_key()  { return s_keyLen > 0; }

CertMaterial certstore_cert_material() { return s_certMat; }
CertMaterial certstore_key_material()  { return s_keyMat; }

bool certstore_save_cert(const char* pem, size_t len) {
    if (len == 0 || len > MAX_CERT_PEM_LEN) return false;
    if (!store_entry("cert", ATREST_LABEL_CERT, pem, len)) return false;
    memcpy(s_cert, pem, len);
    s_cert[len] = 0;
    s_certLen = len;
    s_certMat = (atrest_key_state() == ATREST_KEY_OK) ? CERT_MATERIAL_SEALED
                                                      : CERT_MATERIAL_PLAIN;
    return true;
}

bool certstore_save_key(const char* pem, size_t len) {
    if (len == 0 || len > MAX_KEY_PEM_LEN) return false;
    if (!store_entry("key", ATREST_LABEL_KEY, pem, len)) return false;
    memcpy(s_key, pem, len);
    s_key[len] = 0;
    s_keyLen = len;
    s_keyMat = (atrest_key_state() == ATREST_KEY_OK) ? CERT_MATERIAL_SEALED
                                                     : CERT_MATERIAL_PLAIN;
    return true;
}

bool certstore_reseal(char* msg, size_t cap) {
    if (msg && cap) {
        msg[0] = 0;
    }
    if (atrest_key_state() != ATREST_KEY_OK) {
        snprintf(msg, cap, "no eFuse wrapping key in " ATREST_BLOCK_NAME);
        return false;
    }

    const bool anyPlain = (s_certMat == CERT_MATERIAL_PLAIN || s_keyMat == CERT_MATERIAL_PLAIN);
    if (!anyPlain) {
        snprintf(msg, cap, "already sealed");
        return true;
    }

    // Wipe first: an obsolete plaintext record would otherwise survive in flash.
    if (!certstore_wipe_partition()) {
        snprintf(msg, cap, "partition erase failed");
        return false;
    }
    s_certMat = CERT_MATERIAL_NONE;
    s_keyMat  = CERT_MATERIAL_NONE;

    bool ok = true;
    if (s_certLen > 0) {
        ok = certstore_save_cert(s_cert, s_certLen) && ok;
    }
    if (s_keyLen > 0) {
        ok = certstore_save_key(s_key, s_keyLen) && ok;
    }
    snprintf(msg, cap, "%s", ok ? "material re-sealed" : "re-seal FAILED");
    return ok;
}

bool certstore_clear_cert() {
    const bool ok = s_tls.remove("cert");
    s_certLen = 0;
    s_cert[0] = 0;
    s_certMat = CERT_MATERIAL_NONE;
    return ok;
}

bool certstore_clear_key() {
    // Erase the whole TLS partition so no stale plaintext key remains in NVS.
    if (!certstore_wipe_partition()) {
        Log.println("[tls] clear-key failed: could not erase the TLS partition");
        return false;
    }
    s_certLen = 0;
    s_cert[0] = 0;
    s_certMat = CERT_MATERIAL_NONE;
    s_keyLen = 0;
    s_key[0] = 0;
    s_keyMat = CERT_MATERIAL_NONE;
    return true;
}

bool certstore_cert_fingerprint(const char* pem, size_t len, char* out, size_t cap) {
    if (!pem || len == 0 || !out || cap == 0) {
        return false;
    }

    // len + 1: mbedTLS detects PEM-vs-DER by the trailing NUL.
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    const int rc = mbedtls_x509_crt_parse(&crt, (const unsigned char*)pem, len + 1);
    if (rc != 0) {
        mbedtls_x509_crt_free(&crt);
        return false;
    }

    // Hash the leaf DER (what a browser fingerprints) - field is `raw`, its `p`/`len`.
    unsigned char digest[20];
    const bool hashed = mbedtls_sha1(crt.raw.p, crt.raw.len, digest) == 0;
    mbedtls_x509_crt_free(&crt);
    if (!hashed) {
        return false;
    }

    static const char kHex[] = "0123456789ABCDEF";
    size_t off = 0;
    for (size_t i = 0; i < sizeof(digest); ++i) {
        const size_t need = (i ? 1 : 0) + 2 + 1; // ':' + two hex + NUL
        if (off + need > cap) {
            return false;                    // fail, leaving `out` untouched
        }
        if (i) {
            out[off++] = ':';
        }
        out[off++] = kHex[digest[i] >> 4];
        out[off++] = kHex[digest[i] & 0x0F];
    }
    out[off] = 0;
    return true;
}

// ---------------------------------------------------------------------------
// TLS key policy: P-384 leaf + private key; RSA (>=2048) / P-384 / P-521 CA chain.
// ---------------------------------------------------------------------------

static int cert_rng(void* ctx, unsigned char* out, size_t len) {
    (void)ctx;
    crypto_random((uint8_t*)out, len);
    return 0;
}

static bool pk_is_ec(const mbedtls_pk_context* pk) {
    const mbedtls_pk_type_t t = mbedtls_pk_get_type(pk);
    return t == MBEDTLS_PK_ECKEY || t == MBEDTLS_PK_ECDSA || t == MBEDTLS_PK_ECKEY_DH;
}

static bool pk_is_p384(const mbedtls_pk_context* pk) {
    if (!pk_is_ec(pk)) return false;
    const mbedtls_ecp_keypair* ec = mbedtls_pk_ec(*pk);
    return ec != nullptr && ec->MBEDTLS_PRIVATE(grp).id == MBEDTLS_ECP_DP_SECP384R1;
}

// Human-readable description of the key's algorithm/curve for rejection messages.
static void pk_alg_desc(const mbedtls_pk_context* pk, char* out, size_t cap) {
    if (pk_is_ec(pk)) {
        const mbedtls_ecp_keypair* ec = mbedtls_pk_ec(*pk);
        const mbedtls_ecp_group_id gid = ec ? ec->MBEDTLS_PRIVATE(grp).id : MBEDTLS_ECP_DP_NONE;
        const char* name = nullptr;
        switch (gid) {
            case MBEDTLS_ECP_DP_SECP192R1: name = "P-192 (secp192r1)"; break;
            case MBEDTLS_ECP_DP_SECP224R1: name = "P-224 (secp224r1)"; break;
            case MBEDTLS_ECP_DP_SECP256R1: name = "P-256 (secp256r1)"; break;
            case MBEDTLS_ECP_DP_SECP384R1: name = "P-384 (secp384r1)"; break;
            case MBEDTLS_ECP_DP_SECP521R1: name = "P-521 (secp521r1)"; break;
            case MBEDTLS_ECP_DP_SECP256K1: name = "secp256k1"; break;
            default: break;
        }
        if (name) {
            snprintf(out, cap, "ECDSA %s", name);
        } else {
            snprintf(out, cap, "ECDSA (curve id %d)", (int)gid);
        }
        return;
    }
    const mbedtls_pk_type_t t = mbedtls_pk_get_type(pk);
    if (t == MBEDTLS_PK_RSA || t == MBEDTLS_PK_RSASSA_PSS) {
        snprintf(out, cap, "RSA %u-bit", (unsigned)mbedtls_pk_get_bitlen(pk));
        return;
    }
    const char* n = mbedtls_pk_get_name(pk);
    snprintf(out, cap, "%s", n ? n : "an unsupported key type");
}

// CA certificate policy for intermediates/roots in the pasted chain: RSA (>= 2048-bit), or
// ECDSA P-384 / P-521. Rejects ECDSA P-256 (Chrome's March 2027 root-store deprecation),
// smaller/older EC curves, secp256k1, small RSA keys and non-RSA/EC key types.
static bool pk_is_ca_ok(const mbedtls_pk_context* pk) {
    const mbedtls_pk_type_t t = mbedtls_pk_get_type(pk);
    if (t == MBEDTLS_PK_RSA || t == MBEDTLS_PK_RSASSA_PSS) {
        return mbedtls_pk_get_bitlen(pk) >= 2048;
    }
    if (!pk_is_ec(pk)) return false;
    const mbedtls_ecp_keypair* ec = mbedtls_pk_ec(*pk);
    const mbedtls_ecp_group_id gid = ec ? ec->MBEDTLS_PRIVATE(grp).id : MBEDTLS_ECP_DP_NONE;
    return gid == MBEDTLS_ECP_DP_SECP384R1 || gid == MBEDTLS_ECP_DP_SECP521R1;
}

bool certstore_validate_tls_policy(const char* certPem, size_t certLen,
                                   const char* keyPem, size_t keyLen,
                                   char* why, size_t whyCap) {
    if (why && whyCap) why[0] = 0;
    if (!certPem || certLen == 0 || !keyPem || keyLen == 0) {
        if (why && whyCap) snprintf(why, whyCap, "certificate or private key is missing");
        return false;
    }

    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&key);
    bool ok = false;

    // len + 1: mbedTLS detects PEM-vs-DER by the trailing NUL. Every PEM block must parse
    // (rc == 0); a partly-parsed chain is rejected rather than silently truncated.
    const int crc = mbedtls_x509_crt_parse(&crt, (const unsigned char*)certPem, certLen + 1);
    if (crc != 0) {
        if (why && whyCap) {
            snprintf(why, whyCap, "certificate PEM could not be parsed (malformed chain or block)");
        }
        goto done;
    }
    if (crt.version == 0) {
        if (why && whyCap) snprintf(why, whyCap, "no certificate found in the PEM");
        goto done;
    }

    {
        unsigned idx = 0;
        for (const mbedtls_x509_crt* c = &crt; c != nullptr; c = c->next) {
            ++idx;
            if (idx == 1) {
                // Leaf: strictly ECDSA P-384.
                if (!pk_is_p384(&c->pk)) {
                    char got[64];
                    pk_alg_desc(&c->pk, got, sizeof(got));
                    if (why && whyCap) {
                        snprintf(why, whyCap,
                                 "leaf certificate uses %s; leaf must be ECDSA P-384 (secp384r1)",
                                 got);
                    }
                    goto done;
                }
            } else {
                // CA certificates in the chain: RSA >= 2048, ECDSA P-384 or P-521.
                if (!pk_is_ca_ok(&c->pk)) {
                    char got[64];
                    pk_alg_desc(&c->pk, got, sizeof(got));
                    if (why && whyCap) {
                        snprintf(why, whyCap,
                                 "CA certificate #%u uses %s; CA must be RSA>=2048, P-384 or "
                                 "P-521 (no P-256 CA)",
                                 idx, got);
                    }
                    goto done;
                }
            }
        }
    }

    {
        const int krc = mbedtls_pk_parse_key(&key, (const unsigned char*)keyPem, keyLen + 1,
                                             nullptr, 0, cert_rng, nullptr);
        if (krc != 0) {
            if (why && whyCap) snprintf(why, whyCap, "private key PEM could not be parsed");
            goto done;
        }
    }
    if (!pk_is_p384(&key)) {
        char got[64];
        pk_alg_desc(&key, got, sizeof(got));
        if (why && whyCap) {
            snprintf(why, whyCap, "private key uses %s; key must be ECDSA P-384 (secp384r1)",
                     got);
        }
        goto done;
    }
    if (mbedtls_pk_check_pair(&crt.pk, &key, cert_rng, nullptr) != 0) {
        if (why && whyCap) snprintf(why, whyCap, "private key does not match the leaf certificate");
        goto done;
    }
    ok = true;

done:
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&crt);
    return ok;
}

/*
 * CertStore.h
 *
 * NVS storage for the TLS certificate and private key, imported at runtime over
 * the serial console. This is the only source of TLS material (no compile-time
 * fallback); a device with nothing imported halts into the console at boot.
 *
 * Records are stored as a raw PEM or as a sealed AtRestCrypto record; both load.
 */

#ifndef CERTSTORE_H
#define CERTSTORE_H

#include <stddef.h>

// Per-blob size cap (NVS blobs may span pages; the limits below fit the 32 KB nvs_tls
// partition with room for two sealed records). Sized for an ECDSA P-384 leaf plus a public
// CA chain: a P-384 leaf is ~0.8-1 KB of PEM, but an RSA 4096 CA certificate is ~2-2.5 KB
// and public CAs often send 3-5 certificates (leaf + intermediates + cross-signed roots),
// so 12288 bytes holds a full DigiCert/Thawte-style chain (~10-11 KB with an RSA leaf, less
// with a P-384 leaf). Key policy: the leaf certificate and private key must be ECDSA P-384
// (secp384r1); CA certificates may be RSA (>= 2048-bit) or ECDSA P-384/P-521, but ECDSA
// P-256 CA keys are rejected (aligned with Chrome's March 2027 root-store change).
#define MAX_CERT_PEM_LEN 12288
#define MAX_KEY_PEM_LEN  2048

typedef enum {
    CERT_MATERIAL_NONE = 0,    // nothing stored
    CERT_MATERIAL_PLAIN,       // raw PEM
    CERT_MATERIAL_SEALED,      // unwrapped successfully from a sealed record
    CERT_MATERIAL_UNREADABLE,  // sealed but could not be unwrapped (no/wrong key)
} CertMaterial;

// Load cert/key from NVS into RAM buffers. Call once at boot.
void certstore_begin();

// Accessors (valid after certstore_begin). Return nullptr if not present.
const char* certstore_cert(size_t* outLen);
const char* certstore_key(size_t* outLen);

bool certstore_has_cert();
bool certstore_has_key();

// How each entry was stored, for the console's status output.
CertMaterial certstore_cert_material();
CertMaterial certstore_key_material();

// Persist (from serial import). `pem` need not be NUL-terminated. Sealed when an
// eFuse wrapping key is present; plaintext otherwise unless kAtRestWrapRequired.
bool certstore_save_cert(const char* pem, size_t len);
bool certstore_save_key(const char* pem, size_t len);

// Seal any stored plaintext entry; true when every present entry ends up sealed.
bool certstore_reseal(char* msg, size_t cap);

// Set when an eFuse burn fails: no boot-time retry, and no sealing with a key that
// may be incomplete.
bool certstore_burn_latched();
void certstore_clear_burn_latch();

// Erase and re-open the TLS partition; the caller must already hold the material in RAM.
bool certstore_wipe_partition();

// Remove imported material. The device then has no TLS identity and halts at boot
// until `import` runs again. certstore_clear_key() erases the whole nvs_tls partition.
bool certstore_clear_cert();
bool certstore_clear_key();

// SHA-1 fingerprint of `pem` into `out` as uppercase colon-separated hex
// ("3F:...:9A"). `pem` must be NUL-terminated at `len`. False on parse error or
// a too-small `out` (untouched).
bool certstore_cert_fingerprint(const char* pem, size_t len, char* out, size_t cap);

// Enforce the TLS key policy:
//   - leaf certificate (first in `certPem`): ECDSA P-384 (secp384r1)
//   - `keyPem`: the matching ECDSA P-384 private key for the leaf
//   - CA certificates in `certPem` (intermediates/roots): RSA (>= 2048-bit) or ECDSA
//     P-384/P-521; ECDSA P-256 (and other weak curves / small RSA keys) are rejected.
// Leaf and key P-384 keeps the device's own identity off P-256; allowing RSA / P-384 /
// P-521 CA certificates lets chains from public CAs (DigiCert, Thawte, Sectigo, ...) work
// while still rejecting P-256 CA keys. `pem` buffers must be NUL-terminated at
// `certLen`/`keyLen`. On failure returns false and writes a human-readable reason to `why`.
bool certstore_validate_tls_policy(const char* certPem, size_t certLen,
                                   const char* keyPem, size_t keyLen,
                                   char* why, size_t whyCap);

#endif // CERTSTORE_H

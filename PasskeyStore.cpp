/*
 * PasskeyStore.cpp
 */

#include "Config.h"
#include "PasskeyStore.h"
#include "Crypto.h"
#include "Clock.h"
#include "Log.h"

#include <Arduino.h>
#include <Preferences.h>
#include <nvs.h>
#include <nvs_flash.h>
#include <esp_partition.h>
#include <string.h>
#include <stdio.h>
#include <freertos/FreeRTOS.h>
#include <freertos/portmacro.h>
#include <freertos/semphr.h>

// ---------------------------------------------------------------------------
// Credentials (NVS via Preferences)
// ---------------------------------------------------------------------------

static Preferences s_nvs;
static const char* NVS_NS = "creds";

// Credentials live in their own `nvs_creds` partition (see partitions.csv): the default
// 20 KB `nvs` partition holds ~30 records - fewer than kMaxCredentials - and also holds the
// TLS material, so a full credential store must not crowd it out. store_begin() mounts it.
static const char* NVS_PART = "nvs_creds";

// Serializes credential store operations across tasks.
static SemaphoreHandle_t s_credLock = nullptr;

struct CredGuard {
    bool locked;
    CredGuard()
        : locked(s_credLock != nullptr &&
                 xSemaphoreTake(s_credLock, portMAX_DELAY) == pdTRUE) {}
    ~CredGuard() {
        if (locked) xSemaphoreGive(s_credLock);
    }
    CredGuard(const CredGuard&) = delete;
    CredGuard& operator=(const CredGuard&) = delete;
};

static void cred_key(char* out, size_t cap, uint16_t idx) {
    snprintf(out, cap, "c%u", idx);
}

// Legacy record layout written before ES384 support: ES256-only, 32-byte coordinates.
// Must stay byte-identical to the old StoredCredential, because NVS blobs are raw structs.
struct StoredCredentialV1 {
    uint32_t magic;
    uint8_t  credId[MAX_CRED_ID_LEN];
    uint8_t  credIdLen;
    uint8_t  pubX[CRYPTO_P256_COORD_LEN];
    uint8_t  pubY[CRYPTO_P256_COORD_LEN];
    uint32_t signCount;
    uint8_t  userHandle[USER_HANDLE_LEN];
    uint8_t  userHandleLen;
    char     email[MAX_EMAIL_LEN];
    uint32_t createdAtMs;
    uint32_t lastUsedAtMs;
};
static_assert(sizeof(StoredCredentialV1) == 504, "legacy credential record layout changed");

// Is an NVS blob safe to use? Nothing is assumed: check the magic, algorithm, ID length,
// user-handle length, and that `email` is NUL-terminated (handlers print it with %s).
static bool cred_blob_valid(const StoredCredential* c) {
    if (c->magic != PASSKEY_CRED_MAGIC) return false;
    if (c->credIdLen == 0) return false;
    if (c->alg != PASSKEY_ALG_ES256 && c->alg != PASSKEY_ALG_ES384) return false;
    if (c->userHandleLen > USER_HANDLE_LEN) return false;
    if (memchr(c->email, 0, sizeof(c->email)) == nullptr) return false;
    return true;
}

static bool cred_blob_v1_valid(const StoredCredentialV1* c) {
    if (c->magic != PASSKEY_CRED_MAGIC_V1) return false;
    if (c->credIdLen == 0) return false;
    if (c->userHandleLen > USER_HANDLE_LEN) return false;
    if (memchr(c->email, 0, sizeof(c->email)) == nullptr) return false;
    return true;
}

// Read and decode one slot: the current record format, or a legacy ES256 record upgraded
// in memory to PASSKEY_ALG_ES256. Returns 0 when the slot is absent/unusable; otherwise
// the number of bytes the stored blob occupies in NVS.
static size_t cred_read_blob(const char* key, StoredCredential* out) {
    union {
        StoredCredential v2;
        StoredCredentialV1 v1;
    } blob;
    memset(&blob, 0, sizeof(blob));
    const size_t got = s_nvs.getBytes(key, &blob, sizeof(blob));
    if (got == sizeof(StoredCredential) && cred_blob_valid(&blob.v2)) {
        if (out) *out = blob.v2;
        return got;
    }
    if (got == sizeof(StoredCredentialV1) && cred_blob_v1_valid(&blob.v1)) {
        if (out) {
            memset(out, 0, sizeof(*out));
            out->magic = PASSKEY_CRED_MAGIC;
            memcpy(out->credId, blob.v1.credId, MAX_CRED_ID_LEN);
            out->credIdLen = blob.v1.credIdLen;
            out->alg = PASSKEY_ALG_ES256;
            memcpy(out->pubX, blob.v1.pubX, CRYPTO_P256_COORD_LEN);
            memcpy(out->pubY, blob.v1.pubY, CRYPTO_P256_COORD_LEN);
            out->signCount = blob.v1.signCount;
            memcpy(out->userHandle, blob.v1.userHandle, USER_HANDLE_LEN);
            out->userHandleLen = blob.v1.userHandleLen;
            memcpy(out->email, blob.v1.email, MAX_EMAIL_LEN);
            out->createdAtMs = blob.v1.createdAtMs;
            out->lastUsedAtMs = blob.v1.lastUsedAtMs;
        }
        return got;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Credential index (PSRAM). NVS is the source of truth; this is only an accelerator
// that turns a lookup into ONE blob read instead of scanning every slot. A hit is always
// confirmed against the blob, and a mismatch/missing index falls back to a full scan, so
// a wrong index can only make a lookup slower, never wrong. Stores an FNV-1a digest
// (16 B/slot; digest 0 = no entry) rather than the full id.
// ---------------------------------------------------------------------------

struct CredIndexEntry {
    uint64_t digest; // FNV-1a over the credential id; 0 = no entry for this slot
    uint8_t  idLen;
    uint8_t  usedThisBoot; // authenticated since this boot (RAM-only; reset at boot)
};

// The used-flag lives in padding, so the entry stays 16 B.
static_assert(sizeof(CredIndexEntry) == 16, "CredIndexEntry must stay 16 B (the used-flag lives in its padding)");

static CredIndexEntry* s_index = nullptr; // kMaxCredentials entries, or nullptr

// Guards the index (httpd vs loop()); NVS reads/writes stay outside the critical section.
static portMUX_TYPE s_indexLock = portMUX_INITIALIZER_UNLOCKED;

static uint64_t cred_digest(const uint8_t* id, size_t len) {
    uint64_t h = 1469598103934665603ull; // FNV-1a 64 offset basis
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)id[i];
        h *= 1099511628211ull;           // FNV-1a 64 prime
    }
    return h;
}

// Credential-ID Bloom filter to reject unknown IDs before the full NVS scan.
// No false negatives: hits fall through to the normal index/scan lookup.
static const size_t kIdBloomBits = 4096;
static const size_t kIdBloomWords = kIdBloomBits / 32;
static uint32_t s_idBloom[kIdBloomWords];
static bool s_idBloomReady = false;

static void id_bloom_add(const uint8_t* id, size_t len) {
    if (!id || len == 0) return;
    const uint64_t h = cred_digest(id, len);
    const uint32_t h1 = (uint32_t)h;
    const uint32_t h2 = (uint32_t)(h >> 32) | 1u;
    for (uint32_t i = 0; i < 3; ++i) {
        const uint32_t bit = (h1 + i * h2) & (uint32_t)(kIdBloomBits - 1);
        s_idBloom[bit >> 5] |= (1u << (bit & 31));
    }
}

static bool id_bloom_maybe(const uint8_t* id, size_t len) {
    if (!s_idBloomReady) return true;
    const uint64_t h = cred_digest(id, len);
    const uint32_t h1 = (uint32_t)h;
    const uint32_t h2 = (uint32_t)(h >> 32) | 1u;
    for (uint32_t i = 0; i < 3; ++i) {
        const uint32_t bit = (h1 + i * h2) & (uint32_t)(kIdBloomBits - 1);
        if ((s_idBloom[bit >> 5] & (1u << (bit & 31))) == 0) return false;
    }
    return true;
}

// LOCKED: caller holds s_credLock.
static void cred_bloom_rebuild_locked() {
    memset(s_idBloom, 0, sizeof(s_idBloom));
    s_idBloomReady = false;
    for (uint16_t i = 0; i < kMaxCredentials; ++i) {
        char key[16];
        cred_key(key, sizeof(key), i);
        StoredCredential tmp;
        if (cred_read_blob(key, &tmp) != 0) {
            id_bloom_add(tmp.credId, tmp.credIdLen);
        }
    }
    s_idBloomReady = true;
}

// LOCKED internally (short, no I/O).
static void index_set(uint16_t slot, const uint8_t* id, size_t idLen) {
    if (idLen == 0 || idLen > MAX_STORED_CRED_ID_LEN) return;
    const uint64_t d = cred_digest(id, idLen);
    portENTER_CRITICAL(&s_indexLock);
    if (s_index && slot < kMaxCredentials) {
        s_index[slot].digest = d;
        s_index[slot].idLen = (uint8_t)idLen;
    }
    portEXIT_CRITICAL(&s_indexLock);
}

// LOCKED internally.
static void index_clear(uint16_t slot) {
    portENTER_CRITICAL(&s_indexLock);
    if (s_index && slot < kMaxCredentials) {
        s_index[slot].digest = 0;
        s_index[slot].idLen = 0;
        s_index[slot].usedThisBoot = 0; // a free slot has no boot history
    }
    portEXIT_CRITICAL(&s_indexLock);
}

// Has `slot` authenticated since boot? 1/0, or -1 when the index is missing (unknown).
static int8_t index_used(uint16_t slot) {
    int8_t used = -1;
    portENTER_CRITICAL(&s_indexLock);
    if (s_index && slot < kMaxCredentials) {
        used = s_index[slot].usedThisBoot ? 1 : 0;
    }
    portEXIT_CRITICAL(&s_indexLock);
    return used;
}

// Set the boot-used flag (auth path = true, new credential = false).
static void index_set_used(uint16_t slot, bool used) {
    portENTER_CRITICAL(&s_indexLock);
    if (s_index && slot < kMaxCredentials) {
        s_index[slot].usedThisBoot = used ? 1 : 0;
    }
    portEXIT_CRITICAL(&s_indexLock);
}

// Slot the index believes holds `credId`, or -1. The caller MUST confirm with the blob.
static int index_find(const uint8_t* credId, size_t credIdLen) {
    if (!s_index || credIdLen == 0 || credIdLen > MAX_STORED_CRED_ID_LEN) return -1;
    const uint64_t d = cred_digest(credId, credIdLen);
    if (d == 0) return -1;
    int found = -1;
    portENTER_CRITICAL(&s_indexLock);
    for (uint16_t i = 0; i < kMaxCredentials; ++i) {
        if (s_index[i].digest == d && s_index[i].idLen == credIdLen) {
            found = (int)i;
            break;
        }
    }
    portEXIT_CRITICAL(&s_indexLock);
    return found;
}

// Rebuild the whole index from NVS. Boot-time only.
static void index_rebuild() {
    if (!s_index) return;
    StoredCredential tmp;
    for (uint16_t i = 0; i < kMaxCredentials; ++i) {
        index_clear(i);
        char key[16];
        cred_key(key, sizeof(key), i);
        if (cred_read_blob(key, &tmp) != 0) {
            index_set(i, tmp.credId, tmp.credIdLen);
        }
    }
}
// Locate the slot holding `credId`. On success fills `out` (if non-null),
// `idxOut` (if non-null), and `keyOut` (if non-null).
static bool cred_find_slot(const uint8_t* credId, size_t credIdLen,
                           StoredCredential* out, uint16_t* idxOut,
                           char* keyOut, size_t keyCap) {
    // Fast path: the index names one slot, so one blob is read instead of every blob. That
    // read is also the confirmation - if the ids do not match, the entry was stale (or a
    // digest collision) and we drop it and fall through to the scan.
    const int guess = index_find(credId, credIdLen);
    if (guess >= 0) {
        char key[16];
        cred_key(key, sizeof(key), (uint16_t)guess);
        StoredCredential tmp;
        if (cred_read_blob(key, &tmp) != 0 &&
            tmp.credIdLen == credIdLen && crypto_const_eq(tmp.credId, credId, credIdLen)) {
            if (out) memcpy(out, &tmp, sizeof(tmp));
            if (idxOut) *idxOut = (uint16_t)guess;
            if (keyOut) { strncpy(keyOut, key, keyCap - 1); keyOut[keyCap - 1] = 0; }
            return true;
        }
        index_clear((uint16_t)guess);
    }
    if (!id_bloom_maybe(credId, credIdLen)) return false;

    StoredCredential tmp;
    for (uint16_t i = 0; i < kMaxCredentials; ++i) {
        char key[16];
        cred_key(key, sizeof(key), i);
        if (cred_read_blob(key, &tmp) == 0) {
            index_clear(i); // nothing usable here: make sure the index agrees
            continue;
        }
        index_set(i, tmp.credId, tmp.credIdLen); // keep the index in step while scanning
        if (tmp.credIdLen == credIdLen && crypto_const_eq(tmp.credId, credId, credIdLen)) {
            if (out) memcpy(out, &tmp, sizeof(tmp));
            if (idxOut) *idxOut = i;
            if (keyOut) { strncpy(keyOut, key, keyCap - 1); keyOut[keyCap - 1] = 0; }
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Per-credential state (NVS `s<N>`). Kept separate from the record so it can grow without
// invalidating every stored credential; disabling rewrites 12 bytes, not the whole record.
// An absent entry means "enabled, never seen".
// ---------------------------------------------------------------------------

#define PASSKEY_STATE_MAGIC    0x53544154U // "STAT"
#define PASSKEY_STATE_DISABLED 0x01

struct CredState {
    uint32_t magic;
    uint8_t  flags;
    uint8_t  reserved[3];
    uint32_t lastSeenUnix; // 0 = unknown: the device had no clock when the key was used
};

static void state_key(char* out, size_t cap, uint16_t idx) {
    snprintf(out, cap, "s%u", idx);
}

// Absence is the valid legacy enabled state; malformed records fail closed.
typedef enum {
    CRED_STATE_ABSENT = 0,
    CRED_STATE_OK,
    CRED_STATE_MALFORMED,
} CredStateStatus;

// LOCKED: caller holds s_credLock.
static CredStateStatus state_read(uint16_t slot, CredState* out) {
    memset(out, 0, sizeof(*out));
    out->magic = PASSKEY_STATE_MAGIC;
    char key[16];
    state_key(key, sizeof(key), slot);
    if (!s_nvs.isKey(key)) {
        return CRED_STATE_ABSENT;
    }
    const size_t len = s_nvs.getBytesLength(key);
    CredState tmp;
    const size_t got = (len == sizeof(tmp)) ? s_nvs.getBytes(key, &tmp, sizeof(tmp)) : 0;
    bool malformed = false;
    const char* reason = nullptr;
    if (len != sizeof(tmp)) {
        malformed = true;
        reason = "wrong size";
    } else if (got != sizeof(tmp)) {
        malformed = true;
        reason = "read failed";
    } else if (tmp.magic != PASSKEY_STATE_MAGIC) {
        malformed = true;
        reason = "wrong magic";
    } else if ((tmp.flags & (uint8_t)~PASSKEY_STATE_DISABLED) != 0) {
        malformed = true;
        reason = "invalid flags";
    } else if (tmp.reserved[0] || tmp.reserved[1] || tmp.reserved[2]) {
        malformed = true;
        reason = "invalid reserved bytes";
    }
    if (malformed) {
        // Log once per slot per boot.
        static uint32_t loggedBits[kMaxCredentials / 32] = { 0 };
        const uint32_t word = (uint32_t)slot >> 5;
        const uint32_t mask = 1u << ((uint32_t)slot & 31);
        if ((loggedBits[word] & mask) == 0) {
            loggedBits[word] |= mask;
            Log.printf("[store] slot %u credential state malformed (%s); authentication "
                          "fails closed until an administrator re-enables or revokes it\n",
                          (unsigned)slot, reason ? reason : "invalid record");
        }
        return CRED_STATE_MALFORMED;
    }
    *out = tmp;
    return CRED_STATE_OK;
}

static bool state_write(uint16_t slot, const CredState* st) {
    char key[16];
    state_key(key, sizeof(key), slot);
    return s_nvs.putBytes(key, st, sizeof(*st)) == sizeof(*st);
}

// Defined with the authorized-IP store at the bottom of this file. Declared here because a slot
// whose occupant changes (or whose key is revoked/disabled) must not keep an attribution that
// belonged to the previous key - see the invariant in PasskeyStore.h.
static void authz_forget_slot(uint16_t slot);
static void authz_drop_ip_if_unvouched(uint16_t slot);

static bool cred_id_matches(const StoredCredential& c, const uint8_t* id, size_t len) {
    return c.credIdLen == len && len > 0 && crypto_const_eq(c.credId, id, len);
}

// dropAuthorizedIp: true on admin revoke; false for duplicate cleanup/replacement.
// LOCKED: caller holds s_credLock.
static bool cred_remove_slot_locked(uint16_t slot, bool dropAuthorizedIp) {
    char key[16];
    cred_key(key, sizeof(key), slot);
    if (!s_nvs.remove(key)) {
        char probe[16];
        cred_key(probe, sizeof(probe), slot);
        StoredCredential tmp;
        if (cred_read_blob(probe, &tmp) != 0) return false;
    }
    char skey[16];
    state_key(skey, sizeof(skey), slot);
    s_nvs.remove(skey);
    index_clear(slot);
    if (dropAuthorizedIp) {
        authz_drop_ip_if_unvouched(slot);
    } else {
        authz_forget_slot(slot);
    }
    return true;
}

// Disabled wins (OR); keep the newest last-seen date.
static void cred_merge_state_from_slot(uint16_t slot, bool* anyDisabled, uint32_t* maxSeenUnix) {
    CredState st;
    if (state_read(slot, &st) == CRED_STATE_MALFORMED) {
        *anyDisabled = true;  // fail closed
        return;
    }
    if (st.flags & PASSKEY_STATE_DISABLED) *anyDisabled = true;
    if (st.lastSeenUnix > *maxSeenUnix) *maxSeenUnix = st.lastSeenUnix;
}

// Collapse duplicates into the lowest slot, preserving disabled state, max counter and
// newest timestamps. The canonical record is written before copies are removed.
static size_t cred_heal_duplicates() {
    CredGuard guard;
    if (!guard.locked) return 0;

    size_t removed = 0;
    for (uint16_t i = 0; i < kMaxCredentials; ++i) {
        char key[16];
        cred_key(key, sizeof(key), i);
        StoredCredential base;
        if (cred_read_blob(key, &base) == 0) continue;

        uint16_t extras[kMaxCredentials];
        uint16_t extraCount = 0;
        bool anyDisabled = false;
        uint32_t maxSeen = 0;
        cred_merge_state_from_slot(i, &anyDisabled, &maxSeen);
        uint32_t maxSign = base.signCount;
        uint32_t maxLastUsed = base.lastUsedAtMs;

        for (uint16_t j = (uint16_t)(i + 1); j < kMaxCredentials; ++j) {
            char jkey[16];
            cred_key(jkey, sizeof(jkey), j);
            StoredCredential other;
            if (cred_read_blob(jkey, &other) == 0) continue;
            if (!cred_id_matches(other, base.credId, base.credIdLen)) continue;
            if (extraCount < kMaxCredentials) extras[extraCount++] = j;
            cred_merge_state_from_slot(j, &anyDisabled, &maxSeen);
            if (other.signCount > maxSign) maxSign = other.signCount;
            if (other.lastUsedAtMs > maxLastUsed) maxLastUsed = other.lastUsedAtMs;
        }
        if (extraCount == 0) continue;

        base.signCount = maxSign;
        base.lastUsedAtMs = maxLastUsed;
        if (s_nvs.putBytes(key, &base, sizeof(base)) != sizeof(base)) {
            Log.printf("[store] duplicate credential repair failed at slot %u (NVS write)\n",
                       (unsigned)i);
            continue;
        }
        CredState st;
        state_read(i, &st);
        st.magic = PASSKEY_STATE_MAGIC;
        if (anyDisabled) {
            st.flags |= PASSKEY_STATE_DISABLED;
        } else {
            st.flags &= (uint8_t)~PASSKEY_STATE_DISABLED;
        }
        if (maxSeen > st.lastSeenUnix) st.lastSeenUnix = maxSeen;
        state_write(i, &st);
        index_set(i, base.credId, base.credIdLen);

        for (uint16_t k = 0; k < extraCount; ++k) {
            if (cred_remove_slot_locked(extras[k], false)) ++removed;
        }
    }
    return removed;
}

bool cred_store(const StoredCredential* c) {
    if (!c) return false;
    // credIdLen is a uint8_t, so it cannot exceed the 256-byte array it indexes;
    // only 0 is invalid (see MAX_STORED_CRED_ID_LEN for the caller-side rule).
    if (c->credIdLen == 0) return false;
    if (c->alg != PASSKEY_ALG_ES256 && c->alg != PASSKEY_ALG_ES384) return false;
    if (memchr(c->email, 0, sizeof(c->email)) == nullptr) return false;

    CredGuard guard;
    if (!guard.locked) return false;

    // Scan all slots before writing; remember every matching ID and the first free slot.
    uint16_t matches[kMaxCredentials];
    uint16_t matchCount = 0;
    int32_t freeSlot = -1;

    for (uint16_t i = 0; i < kMaxCredentials; ++i) {
        char key[16];
        cred_key(key, sizeof(key), i);
        StoredCredential probe;
        // Absent and present-but-unusable (wrong size, bad magic, out-of-range lengths,
        // non-terminated email) both read as 0: treat such a slot as free so the store
        // heals instead of keeping garbage forever. Legacy records are decoded here too.
        if (cred_read_blob(key, &probe) == 0) {
            if (freeSlot < 0) freeSlot = (int32_t)i;
            continue;
        }
        index_set(i, probe.credId, probe.credIdLen); // a real credential: record it
        if (cred_id_matches(probe, c->credId, c->credIdLen)) {
            if (matchCount < kMaxCredentials) matches[matchCount++] = i;
        }
    }

    if (matchCount > 0) {
        const uint16_t canonical = matches[0];
        bool anyDisabled = false;
        uint32_t maxSeen = 0;
        for (uint16_t k = 0; k < matchCount; ++k) {
            cred_merge_state_from_slot(matches[k], &anyDisabled, &maxSeen);
        }
        char key[16];
        cred_key(key, sizeof(key), canonical);
        if (s_nvs.putBytes(key, c, sizeof(*c)) != sizeof(*c)) return false;
        index_set(canonical, c->credId, c->credIdLen);

        CredState st;
        state_read(canonical, &st);
        st.magic = PASSKEY_STATE_MAGIC;
        if (anyDisabled) {
            st.flags |= PASSKEY_STATE_DISABLED;
        } else {
            st.flags &= (uint8_t)~PASSKEY_STATE_DISABLED;
        }
        if (maxSeen > st.lastSeenUnix) st.lastSeenUnix = maxSeen;
        state_write(canonical, &st);

        bool extrasOk = true;
        for (uint16_t k = 1; k < matchCount; ++k) {
            if (!cred_remove_slot_locked(matches[k], false)) extrasOk = false;
        }
        id_bloom_add(c->credId, c->credIdLen);
        return extrasOk;
    }

    if (freeSlot < 0) return false;
    const uint16_t slot = (uint16_t)freeSlot;
    char key[16];
    cred_key(key, sizeof(key), slot);
    if (s_nvs.putBytes(key, c, sizeof(*c)) != sizeof(*c)) return false;
    index_set(slot, c->credId, c->credIdLen);
    id_bloom_add(c->credId, c->credIdLen);
    // Clear the slot's old state and attribution for its new occupant.
    char skey[16];
    state_key(skey, sizeof(skey), slot);
    s_nvs.remove(skey);
    index_set_used(slot, false);
    authz_forget_slot(slot);
    return true;
}

bool cred_lookup(const uint8_t* credId, size_t credIdLen, StoredCredential* out) {
    return cred_lookup_ex(credId, credIdLen, out, nullptr, nullptr);
}

// Auth-path lookup: record + state (disabled/last-used), and `slotOut` = the slot (what IP
// attribution is keyed on).
bool cred_lookup_ex(const uint8_t* credId, size_t credIdLen, StoredCredential* out,
                    CredRuntime* rt, uint16_t* slotOut) {
    if (credIdLen == 0 || credIdLen > MAX_STORED_CRED_ID_LEN) return false;
    CredGuard guard;
    if (!guard.locked) return false;
    uint16_t idx;
    if (!cred_find_slot(credId, credIdLen, out, &idx, nullptr, 0)) return false;
    CredState st;
    const CredStateStatus stateStatus = state_read(idx, &st);
    if (stateStatus == CRED_STATE_MALFORMED) return false;
    if (slotOut) *slotOut = idx;
    if (rt) {
        rt->usedThisBoot = index_used(idx);
        rt->disabled = (stateStatus == CRED_STATE_OK) &&
                       ((st.flags & PASSKEY_STATE_DISABLED) != 0);
        rt->stateMalformed = false;
        rt->lastSeenUnix = st.lastSeenUnix;
    }
    return true;
}

bool cred_set_disabled(const uint8_t* credId, size_t credIdLen, bool disabled) {
    if (credIdLen == 0 || credIdLen > MAX_STORED_CRED_ID_LEN) return false;
    CredGuard guard;
    if (!guard.locked) return false;

    // Apply to every matching slot; duplicate copies must not stay enabled.
    bool found = false;
    bool allOk = true;
    for (uint16_t slot = 0; slot < kMaxCredentials; ++slot) {
        char key[16];
        cred_key(key, sizeof(key), slot);
        StoredCredential tmp;
        if (cred_read_blob(key, &tmp) == 0 ||
            !cred_id_matches(tmp, credId, credIdLen)) {
            continue;
        }
        found = true;
        CredState st;
        const CredStateStatus stateStatus = state_read(slot, &st);
        if (stateStatus == CRED_STATE_MALFORMED) {
            // Explicit admin action repairs malformed state.
            memset(&st, 0, sizeof(st));
            Log.printf("[store] slot %u: repairing malformed credential state via admin %s\n",
                          (unsigned)slot, disabled ? "disable" : "enable");
        }
        if (disabled) {
            st.flags |= PASSKEY_STATE_DISABLED;
        } else {
            st.flags &= (uint8_t)~PASSKEY_STATE_DISABLED;
        }
        st.magic = PASSKEY_STATE_MAGIC;
        st.reserved[0] = st.reserved[1] = st.reserved[2] = 0;
        const bool ok = state_write(slot, &st);
        if (!ok) {
            allOk = false;
        } else if (disabled) {
            // Drop this key's attribution (and IP if unvouched).
            authz_drop_ip_if_unvouched(slot);
        }
    }
    return found && allOk;
}

bool cred_accept_counter(const uint8_t* credId, size_t credIdLen,
                         uint32_t receivedSignCount, uint32_t lastUsedAtMs,
                         bool* cloneDetected) {
    if (cloneDetected) *cloneDetected = false;
    if (credIdLen == 0 || credIdLen > MAX_STORED_CRED_ID_LEN) return false;
    CredGuard guard;
    if (!guard.locked) return false;

    // Decide under the mutex against the highest persisted counter.
    uint16_t matches[kMaxCredentials];
    uint16_t matchCount = 0;
    uint32_t maxStored = 0;
    bool stateMalformed = false;
    for (uint16_t slot = 0; slot < kMaxCredentials; ++slot) {
        char key[16];
        cred_key(key, sizeof(key), slot);
        StoredCredential tmp;
        if (cred_read_blob(key, &tmp) == 0 ||
            !cred_id_matches(tmp, credId, credIdLen)) {
            continue;
        }
        if (matchCount < kMaxCredentials) matches[matchCount++] = slot;
        if (tmp.signCount > maxStored) maxStored = tmp.signCount;
        CredState st;
        if (state_read(slot, &st) == CRED_STATE_MALFORMED) stateMalformed = true;
    }
    if (matchCount == 0) return false;
    // Never write over malformed state.
    if (stateMalformed) return false;

    // Reject rollback/equality whenever either counter is nonzero; 0->0 stays valid.
    const bool counterInUse = (maxStored != 0 || receivedSignCount != 0);
    if (counterInUse && receivedSignCount <= maxStored) {
        if (cloneDetected) *cloneDetected = true;
        return false;
    }
    const uint32_t newCounter = (receivedSignCount > maxStored) ? receivedSignCount : maxStored;

    // Persist to every matching copy only after acceptance.
    uint32_t unixNow = 0;
    const bool haveTime = clock_now(&unixNow);
    bool allOk = true;
    for (uint16_t k = 0; k < matchCount; ++k) {
        const uint16_t slot = matches[k];
        char key[16];
        cred_key(key, sizeof(key), slot);
        StoredCredential tmp;
        if (cred_read_blob(key, &tmp) == 0 ||
            !cred_id_matches(tmp, credId, credIdLen)) {
            allOk = false;
            continue;
        }
        tmp.signCount = newCounter;
        tmp.lastUsedAtMs = lastUsedAtMs;
        const bool ok = s_nvs.putBytes(key, &tmp, sizeof(tmp)) == sizeof(tmp);
        if (!ok) {
            allOk = false;
            continue;
        }
        // Mark boot-use only after the NVS write succeeds.
        index_set_used(slot, true);
        // Date the use (when the clock is known); leave an existing date alone otherwise.
        if (haveTime) {
            CredState st;
            if (state_read(slot, &st) == CRED_STATE_MALFORMED) {
                allOk = false;
                continue;
            }
            st.magic = PASSKEY_STATE_MAGIC;
            st.lastSeenUnix = unixNow;
            if (state_write(slot, &st) != true) allOk = false;
        }
    }
    return allOk;
}

size_t cred_foreach(cred_sink_t sink, void* ctx) {
    CredGuard guard;
    if (!guard.locked) return 0;
    size_t n = 0;
    StoredCredential tmp;
    // Read every slot (not the index), so the listing is complete even if the index is empty.
    // NOTE: sinks must not call other cred_* functions (mutex is held).
    for (uint16_t i = 0; i < kMaxCredentials; ++i) {
        char key[16];
        cred_key(key, sizeof(key), i);
        if (cred_read_blob(key, &tmp) == 0) {
            index_clear(i);
            continue;
        }
        index_set(i, tmp.credId, tmp.credIdLen);
        ++n;
        if (sink) {
            CredState st;
            const CredStateStatus stateStatus = state_read(i, &st);
            CredRuntime rt;
            rt.usedThisBoot = index_used(i);
            rt.stateMalformed = (stateStatus == CRED_STATE_MALFORMED);
            rt.disabled = rt.stateMalformed ||
                          ((stateStatus == CRED_STATE_OK) &&
                           ((st.flags & PASSKEY_STATE_DISABLED) != 0));
            rt.lastSeenUnix = (stateStatus == CRED_STATE_MALFORMED) ? 0 : st.lastSeenUnix;
            if (!sink(&tmp, &rt, ctx)) break; // early stop (e.g. the client hung up)
        }
    }
    return n;
}

size_t cred_count() {
    return cred_foreach(nullptr, nullptr);
}

// Resolve a slot to the person behind it (one NVS read, no enumeration).
bool cred_email_at(uint16_t slot, char* out, size_t cap) {
    if (!out || cap == 0 || slot >= kMaxCredentials) return false;
    CredGuard guard;
    if (!guard.locked) return false;
    char key[16];
    cred_key(key, sizeof(key), slot);
    StoredCredential tmp;
    if (cred_read_blob(key, &tmp) == 0) return false;
    strncpy(out, tmp.email, cap - 1);
    out[cap - 1] = 0;
    return true;
}

bool cred_delete(const uint8_t* credId, size_t credIdLen) {
    if (credIdLen == 0 || credIdLen > MAX_STORED_CRED_ID_LEN) return false;
    CredGuard guard;
    if (!guard.locked) return false;

    // Sweep every slot holding this ID so duplicate copies cannot survive revocation.
    bool found = false;
    bool allOk = true;
    for (uint16_t slot = 0; slot < kMaxCredentials; ++slot) {
        char key[16];
        cred_key(key, sizeof(key), slot);
        StoredCredential tmp;
        if (cred_read_blob(key, &tmp) == 0 ||
            !cred_id_matches(tmp, credId, credIdLen)) {
            continue;
        }
        found = true;
        if (!cred_remove_slot_locked(slot, true)) allOk = false;
    }
    // Bloom bits cannot be cleared individually.
    if (found) cred_bloom_rebuild_locked();
    return found && allOk;
}

// ---------------------------------------------------------------------------
// Sessions (RAM)
// ---------------------------------------------------------------------------

static AuthSession s_sessions[kMaxSessions];
static RegistrationSession s_registrations[kMaxRegistrations];

// The per-IP cap protects the (public) auth store: 0 would refuse every auth, and a cap above
// the store size could never bind.
static_assert(kMaxSessionsPerIP > 0, "kMaxSessionsPerIP of 0 would refuse every ceremony");
static_assert(kMaxSessionsPerIP <= kMaxSessions,
              "kMaxSessionsPerIP above kMaxSessions can never bind (the store is smaller)");

// Past kSessionTtlMs? Signed compare (millis() wraps every ~49 days).
static bool session_expired(uint32_t createdAtMs, uint32_t now) {
    return (int32_t)(now - createdAtMs) > (int32_t)kSessionTtlMs;
}

bool session_create(const uint8_t challenge[32], uint32_t peerIp) {
    const uint32_t now = millis();

    // Find a free slot, and (for this peer) how many / which is oldest. Dead entries are
    // released here so they don't count toward the peer's cap.
    int freeSlot = -1;
    int peerOldest = -1;
    uint16_t peerCount = 0;
    for (uint16_t i = 0; i < kMaxSessions; ++i) {
        if (s_sessions[i].active && session_expired(s_sessions[i].createdAtMs, now)) {
            s_sessions[i].active = false;
        }
        if (!s_sessions[i].active) {
            if (freeSlot < 0) freeSlot = (int)i;
            continue;
        }
        if (peerIp != 0 && s_sessions[i].peerIp == peerIp) {
            ++peerCount;
            if (peerOldest < 0 ||
                s_sessions[i].createdAtMs < s_sessions[peerOldest].createdAtMs) {
                peerOldest = (int)i;
            }
        }
    }

    // Over the cap, a peer takes back its own oldest slot (never another client's).
    int slot = freeSlot;
    if (peerIp != 0 && peerCount >= kMaxSessionsPerIP && peerOldest >= 0) {
        slot = peerOldest;
    }
    if (slot < 0) {
        return false;
    }

    AuthSession& rec = s_sessions[slot];
    memset(&rec, 0, sizeof(rec));
    memcpy(rec.challenge, challenge, 32);
    rec.peerIp = peerIp;
    rec.active = true;
    rec.createdAtMs = now;
    return true;
}

bool registration_create(const uint8_t challenge[32], uint32_t peerIp,
                         const char* email, const uint8_t* userHandle, uint8_t uhl) {
    const uint32_t now = millis();

    // Small and admin-gated: one pass to reclaim expired entries and find a free slot.
    int freeSlot = -1;
    for (uint16_t i = 0; i < kMaxRegistrations; ++i) {
        if (s_registrations[i].active &&
            session_expired(s_registrations[i].createdAtMs, now)) {
            s_registrations[i].active = false;
        }
        if (!s_registrations[i].active && freeSlot < 0) {
            freeSlot = (int)i;
        }
    }
    if (freeSlot < 0) {
        return false;
    }

    RegistrationSession& rec = s_registrations[freeSlot];
    memset(&rec, 0, sizeof(rec));
    memcpy(rec.challenge, challenge, 32);
    rec.peerIp = peerIp;
    rec.active = true;
    rec.createdAtMs = now;
    if (email) strncpy(rec.email, email, MAX_EMAIL_LEN - 1);
    if (userHandle && uhl <= USER_HANDLE_LEN) {
        memcpy(rec.userHandle, userHandle, uhl);
        rec.userHandleLen = uhl;
    }
    return true;
}

bool session_consume(const uint8_t challenge[32], uint32_t peerIp) {
    const uint32_t now = millis();
    for (uint16_t i = 0; i < kMaxSessions; ++i) {
        if (!s_sessions[i].active) continue;
        if (!crypto_const_eq(s_sessions[i].challenge, challenge, 32)) continue;
        // The ceremony belongs to the peer that started it, mismatch leaves the slot untouched
        // 0 -> fail closed.
        if (peerIp == 0 || s_sessions[i].peerIp != peerIp) return false;
        if (session_expired(s_sessions[i].createdAtMs, now)) {
            s_sessions[i].active = false;
            return false;
        }
        s_sessions[i].active = false; // one-time consumption
        return true;
    }
    return false;
}

bool registration_consume(const uint8_t challenge[32], uint32_t peerIp, RegistrationSession* out) {
    const uint32_t now = millis();
    for (uint16_t i = 0; i < kMaxRegistrations; ++i) {
        if (!s_registrations[i].active) continue;
        if (!crypto_const_eq(s_registrations[i].challenge, challenge, 32)) continue;
        // The ceremony belongs to the peer that started it, mismatch leaves the slot untouched
        // 0 -> fail closed.
        if (peerIp == 0 || s_registrations[i].peerIp != peerIp) return false;
        if (session_expired(s_registrations[i].createdAtMs, now)) {
            s_registrations[i].active = false;
            return false;
        }
        if (out) memcpy(out, &s_registrations[i], sizeof(*out));
        s_registrations[i].active = false; // one-time consumption
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Authorized IPs (RAM, TTL)
// ---------------------------------------------------------------------------

struct AuthzIP {
    uint32_t ip;
    uint32_t expiresMs;
    bool     used;
};

static AuthzIP s_authz[kMaxAuthorizedIPs];

// The authorized IP each slot last authenticated from (0 = none), by value (not an index,
// since s_authz recycles slots). One row per key makes NAT free.
static uint32_t s_credAuthzIp[kMaxCredentials];

// Guards s_authz + s_credAuthzIp (touched by httpd handlers and loop()); sections are tiny,
// no formatting/logging inside.
static portMUX_TYPE s_authzLock = portMUX_INITIALIZER_UNLOCKED;

bool authzips_add(uint32_t ip, uint32_t ttlMs) {
    // Release expired entries before deciding the store is full: loop() prunes every
    // 100 ms, so this only matters when a burst of authentications lands between passes.
    authzips_prune(millis());
    uint32_t now = millis();
    bool ok = false;

    portENTER_CRITICAL(&s_authzLock);
    // Refresh an existing entry (the same peer authenticating again extends its TTL)...
    for (uint16_t i = 0; i < kMaxAuthorizedIPs; ++i) {
        if (s_authz[i].used && s_authz[i].ip == ip) {
            s_authz[i].expiresMs = now + ttlMs;
            ok = true;
            break;
        }
    }
    // ...otherwise claim a free slot.
    if (!ok) {
        for (uint16_t i = 0; i < kMaxAuthorizedIPs; ++i) {
            if (!s_authz[i].used) {
                s_authz[i].used = true;
                s_authz[i].ip = ip;
                s_authz[i].expiresMs = now + ttlMs;
                ok = true;
                break;
            }
        }
    }
    portEXIT_CRITICAL(&s_authzLock);
    return ok;
}

// ---------------------------------------------------------------------------
// Attribution: which key was last seen behind an authorized IP
// ---------------------------------------------------------------------------

// Clear every attribution row naming `ip` (keeps the "row <=> authorized address" invariant).
// LOCKED: caller holds s_authzLock.
static void authz_clear_rows_locked(uint32_t ip) {
    for (uint16_t s = 0; s < kMaxCredentials; ++s) {
        if (s_credAuthzIp[s] == ip) s_credAuthzIp[s] = 0;
    }
}

// Forget one credential's attribution (defined early; used by cred_store).
static void authz_forget_slot(uint16_t slot) {
    if (slot >= kMaxCredentials) return;
    portENTER_CRITICAL(&s_authzLock);
    s_credAuthzIp[slot] = 0;
    portEXIT_CRITICAL(&s_authzLock);
}

void authzips_note_user(uint32_t ip, uint16_t slot) {
    if (ip == 0 || slot >= kMaxCredentials) return;
    portENTER_CRITICAL(&s_authzLock);
    // Record only if the address is authorized right now (preserves the invariant).
    bool authorized = false;
    for (uint16_t i = 0; i < kMaxAuthorizedIPs; ++i) {
        if (s_authz[i].used && s_authz[i].ip == ip) { authorized = true; break; }
    }
    if (authorized) s_credAuthzIp[slot] = ip;
    portEXIT_CRITICAL(&s_authzLock);
}

bool authzips_user_next(uint32_t ip, uint16_t* cursor, uint16_t* slotOut) {
    if (!cursor || !slotOut || ip == 0) return false;
    bool found = false;
    portENTER_CRITICAL(&s_authzLock);
    for (uint16_t s = *cursor; s < kMaxCredentials; ++s) {
        if (s_credAuthzIp[s] == ip) {
            *slotOut = s;
            *cursor = (uint16_t)(s + 1);
            found = true;
            break;
        }
    }
    // Leave the cursor past the end once the walk is over, so asking again is O(1) rather than
    // another scan (a caller restarts by passing cursor = 0).
    if (!found) *cursor = kMaxCredentials;
    portEXIT_CRITICAL(&s_authzLock);
    return found;
}

// Is some other *enabled* credential attributed to `ip`? The lock is re-taken per row so NVS
// reads stay outside the critical section (a concurrent prune is benign here).
static bool authz_other_enabled_user_behind(uint32_t ip, uint16_t exceptSlot) {
    for (uint16_t s = 0; s < kMaxCredentials; ++s) {
        if (s == exceptSlot) continue;
        bool attributed;
        portENTER_CRITICAL(&s_authzLock);
        attributed = (s_credAuthzIp[s] == ip);
        portEXIT_CRITICAL(&s_authzLock);
        if (!attributed) continue;
        CredState st;
        const CredStateStatus stateStatus = state_read(s, &st);
        if (stateStatus != CRED_STATE_MALFORMED &&
            (st.flags & PASSKEY_STATE_DISABLED) == 0) {
            return true;
        }
    }
    return false;
}

// Key revoked/disabled: drop its attribution, and revoke the address when no other ENABLED
// key is behind it (the NAT case - don't cut off other users behind the same address). Called
// after the credential's state change is written.
static void authz_drop_ip_if_unvouched(uint16_t slot) {
    if (slot >= kMaxCredentials) return;
    uint32_t ip;
    portENTER_CRITICAL(&s_authzLock);
    ip = s_credAuthzIp[slot];
    s_credAuthzIp[slot] = 0;   // this key no longer vouches for anything
    portEXIT_CRITICAL(&s_authzLock);
    if (ip == 0) return;                                   // it was not behind an address
    if (authz_other_enabled_user_behind(ip, slot)) return;  // somebody else still is
    authzips_remove(ip);   // the last voucher is gone: the authorization dies, and with it
                           // every remaining row naming that address
}

size_t authzips_prune(uint32_t nowMs) {
    size_t removed = 0;
    portENTER_CRITICAL(&s_authzLock);
    for (uint16_t i = 0; i < kMaxAuthorizedIPs; ++i) {
        if (s_authz[i].used && (int32_t)(nowMs - s_authz[i].expiresMs) >= 0) {
            // The address leaves the authorized set, so nothing may stay attributed to it.
            authz_clear_rows_locked(s_authz[i].ip);
            s_authz[i].used = false;
            ++removed;
        }
    }
    portEXIT_CRITICAL(&s_authzLock);
    return removed;
}

size_t authzips_collect(uint32_t* out, size_t cap) {
    uint32_t now = millis();
    size_t n = 0;

    portENTER_CRITICAL(&s_authzLock);
    for (uint16_t i = 0; i < kMaxAuthorizedIPs; ++i) {
        if (!s_authz[i].used) continue;
        if ((int32_t)(now - s_authz[i].expiresMs) >= 0) {
            authz_clear_rows_locked(s_authz[i].ip); // attribution goes with the authorization
            s_authz[i].used = false; // lazily prune
            continue;
        }
        if (n < cap) out[n] = s_authz[i].ip;
        ++n;
    }
    portEXIT_CRITICAL(&s_authzLock);
    return n;
}

bool authzips_remove(uint32_t ip) {
    bool removed = false;
    portENTER_CRITICAL(&s_authzLock);
    for (uint16_t i = 0; i < kMaxAuthorizedIPs; ++i) {
        if (s_authz[i].used && s_authz[i].ip == ip) {
            authz_clear_rows_locked(ip); // a revoked address keeps no attribution
            s_authz[i].used = false;
            removed = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_authzLock);
    return removed;
}

// ---------------------------------------------------------------------------

void store_begin() {
    memset(s_sessions, 0, sizeof(s_sessions));
    memset(s_registrations, 0, sizeof(s_registrations));
    memset(s_authz, 0, sizeof(s_authz));
    // The attribution rows name the addresses in s_authz, so they are cleared with it: after a
    // reboot no address is authorized, therefore no key is behind one.
    memset(s_credAuthzIp, 0, sizeof(s_credAuthzIp));

    if (!s_credLock) {
        s_credLock = xSemaphoreCreateMutex();
    }
    if (!s_credLock) {
        Log.println("[store] FATAL: could not create the credential mutex; credential changes/lookup are disabled");
    }

    // Mount the credential partition; recover the two "needs formatting" errors, and name the
    // failure (otherwise it's invisible until an enrollment fails).
    esp_err_t err = nvs_flash_init_partition(NVS_PART);
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        Log.printf("[store] credential partition %s must be formatted (%s): erasing\n",
                      NVS_PART, esp_err_to_name(err));
        nvs_flash_erase_partition(NVS_PART);
        err = nvs_flash_init_partition(NVS_PART);
    }
    if (err != ESP_OK) {
        Log.printf("[store] FATAL: credential partition %s is not available (%s). Enrollment "
                      "and authentication will fail until this build's partitions.csv is flashed "
                      "(the table needs an entry named %s).\n",
                      NVS_PART, esp_err_to_name(err), NVS_PART);
    } else if (!s_nvs.begin(NVS_NS, false, NVS_PART)) {
        Log.printf("[store] FATAL: could not open namespace %s on partition %s.\n",
                      NVS_NS, NVS_PART);
    } else {
        const esp_partition_t* part = esp_partition_find_first(
            ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, NVS_PART);
        Log.printf("[store] credentials live on NVS partition %s (%u KB)\n",
                      NVS_PART, part ? (unsigned)(part->size / 1024) : 0);
    }

    // Collapse legacy duplicates before building the index.
    {
        const size_t collapsed = cred_heal_duplicates();
        if (collapsed > 0) {
            Log.printf("[store] collapsed %u duplicate credential record(s)\n",
                          (unsigned)collapsed);
        }
    }
    cred_bloom_rebuild_locked();

    // The index is an accelerator: if it can't be allocated, lookups fall back to scanning.
    const size_t indexBytes = (size_t)kMaxCredentials * sizeof(CredIndexEntry);
    bool indexInPsram = true;
    s_index = (CredIndexEntry*)heap_caps_malloc(indexBytes, MALLOC_CAP_SPIRAM);
    if (s_index == nullptr) {
        indexInPsram = false;
        Log.printf("[store] PSRAM unavailable for the credential index (%u B); falling back "
                      "to internal RAM\n", (unsigned)indexBytes);
        s_index = (CredIndexEntry*)malloc(indexBytes);
    }

    if (s_index == nullptr) {
        Log.printf("[store] no memory for the credential index (%u B): every credential "
                      "lookup will scan all %u slots\n",
                      (unsigned)indexBytes, (unsigned)kMaxCredentials);
    } else {
        index_rebuild();
        size_t used = 0;
        portENTER_CRITICAL(&s_indexLock);
        for (uint16_t i = 0; i < kMaxCredentials; ++i) {
            if (s_index[i].digest != 0) ++used;
        }
        portEXIT_CRITICAL(&s_indexLock);
        Log.printf("[store] credential index ready: %u of %u slots used (%u B in %s)\n",
                      (unsigned)used, (unsigned)kMaxCredentials, (unsigned)indexBytes,
                      indexInPsram ? "PSRAM" : "internal RAM");
    }
}


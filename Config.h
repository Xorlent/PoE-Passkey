/*
 * Config.h
 *
 * Everything provisioned at flash time. Edit the values below for your site.
 * Network identity, the WebAuthn Relying Party identity (RP ID / origin), the
 * admin and consumer allowlists and shared secret, and the security gate.
 * 
 * TLS cert + key are imported at runtime over the serial console (`import`).
 */

#ifndef CONFIG_H
#define CONFIG_H

#include <IPAddress.h>

////////------------------------------------------- CONFIGURATION SETTINGS AREA -------------------------------------------////////

// Log one line per admitted request (refusals are always logged).
static constexpr bool kLogHttpRequests = true;

////////// Network configuration //////////

// Ethernet hardware pins for the M5Stack Unit-PoE-P4 (TLK110 PHY):
#define ETH_TYPE        ETH_PHY_TLK110
#define ETH_ADDR        1
#define ETH_PHY_MDC     31
#define ETH_PHY_MDIO    52
#define ETH_POWER_PIN   51
#define ETH_CLK_MODE    EMAC_CLK_EXT_IN

static const IPAddress ip(192, 168, 1, 25);       // Device IP address
static const IPAddress gateway(192, 168, 1, 1);   // Default gateway
static const IPAddress subnet(255, 255, 255, 0);  // Subnet mask
static const IPAddress dns1(9, 9, 9, 9);          // Primary DNS
static const IPAddress dns2(149, 112, 112, 112);  // Secondary DNS

////////// WebAuthn Relying Party identity //////////

// RP ID: the domain credentials are bound to. Must be a real domain that
// resolves to this device (browsers reject IPs and mDNS names).
static constexpr const char* const kRpId = "passkey.vuln.plc.local";

// Origin: "https://" + a host equal to kRpId (or a subdomain of it).
static constexpr const char* const kOrigin = "https://passkey.vuln.plc.local";

// Require PIN or biometric unlock to protect a stolen authenticator
static constexpr bool kRequireUserVerification = true;

////////// Clock (NTP) //////////
const IPAddress ntpSvr(192, 168, 1, 5);       // Set internal NTP server IP address.
//const char* const ntpSvr = "pool.ntp.org";  // Or set a NTP DNS server hostname.

// The oldest epoch accepted as "the time is set"
static constexpr uint32_t kClockMinValidEpoch = 1789000000u;

////////// Admin internal IP allowlist //////////

// IPs allowed to enroll and revoke (the /register/* and /admin routes). These are the
// SEED for the runtime-editable allowlist (see Acl.h): on first boot they are copied to
// NVS, after which the NVS copy is authoritative.
static const IPAddress kAdminIPs[] = {
    IPAddress(192, 168, 1, 5),
};

// Maximum addresses per editable allowlist (8 admin + 8 consumer).
static constexpr uint16_t kAllowlistMaxEntries = 8;

// Allow the admin console to add/remove allowlist entries at runtime. Set to false to
// freeze both lists at their persisted (or seed) values - a compile-time-only lock.
static constexpr bool kRuntimeAllowlistEdits = true;

// When adding to the ADMIN allowlist at runtime, accept only non-public IPv4
// (RFC 1918 10/8, 172.16/12, 192.168/16, plus 127/8 loopback and 169.254/16 link-local).
// Set to false to allow any address.
static constexpr bool kAdminIPsNonPublicOnly = true;

////////// Security gate: HTTP request/connection abuse limits //////////

// Max time to receive an HTTP request body after the first read (ms).
static constexpr uint32_t kHttpBodyReadTimeoutMs = 2000;

// Max lifetime of one accepted HTTPS connection, enforced by the RTOS watchdog.
static constexpr uint32_t kHttpConnectionMaxLifetimeMs = 5000;

// TLS handshake timeout for esp_https_server (ms).
static constexpr uint32_t kTlsHandshakeTimeoutMs = 3000;

// Per-IP HTTP request limits; auth ceremony routes also consume the ceremony budget.
static constexpr uint32_t kRequestWindowMs = 1000;
static constexpr uint16_t kMaxRequestsPerWindowPerIP = 20;
static constexpr uint32_t kCeremonyWindowMs = 10000;
static constexpr uint16_t kMaxCeremonyRequestsPerWindowPerIP = 50;

////////// Security gate: rate limiting (per-IP throttle, circular RAM ring) //////////

// Time window (milliseconds) over which connection attempts are counted.
static constexpr uint32_t kThrottleWindowMs = 1000;

// Connection charges per IP per window (one per TCP connection). Due to browser
// behavior, do not reduce below 5; excess SYNs are dropped until the window
// rolls over (or 429s, if the L2 gate is off).
static constexpr uint16_t kMaxConnPerWindowPerIP = 5;

// Number of slots in the circular throttle ring (RAM).
static constexpr uint16_t kThrottleRingSize = 64;

////////// Security gate: blocklist (PSRAM) //////////

// Max blocked IPs (16384 is the practical limit).
static constexpr uint16_t kBlocklistMaxEntries = 16384;

// Number of failed authentication attempts before an IP is blocked. Failures more
// than kFailureWindowMs apart do not accumulate (a success resets the streak).
// If kAuthorizedReferrerURIHost is also configured, invalid referer hosts will count
// towards this accumulator.
static constexpr uint16_t kFailuresBeforeBlock = 5;

// Failure streak expiry (ms).
static constexpr uint32_t kFailureWindowMs = 300000;

// Block any non-admin IP that touches an admin route (GET /admin, /register/*, /admin/*)
static constexpr bool kBlockNonAdminIPOnAdminRoute = true;

// Block any non-admin, non-consumer IP that requests a route that does not exist -
// a scanner probe (/wp-login.php, /admin.cgi, ...). Mirrors the allowlist guard in
// handler_not_found().
static constexpr bool kBlockScanners = true;

////////// Security gate: Referer enforcement (root / route only) //////////

// FQDN of the server that redirects clients to the authentication URL. The root "/" route
// compares each request's Referer host against this value. "NotEnforced" disables the check.
static constexpr const char* const kAuthorizedReferrerURIHost = "NotEnforced";

////////// Security gate: Ethernet-driver (L2) drop //////////

// Drop over-budget / blocked SYNs in the Ethernet RX path before TLS (EthGate.h).
static constexpr bool kEthL2GateEnable = true;

////////// Session + TTL //////////

// One-time challenge validity (ms). Matches the browser's 60 s ceremony timeout.
static constexpr uint32_t kSessionTtlMs = 60000;

// How long a successful authentication keeps its egress IP "authorized" (ms).
static constexpr uint32_t kAuthorizedIPTtlMs = 36000000;

////////// Consumer endpoint (/authorized-ips) //////////

// Shared secret for ?key=... on the consumer endpoint. Change before deploying (120 character maximum).
static constexpr const char* const kConsumerSecret = "ODtjxhDgOIBuGgtuAPNYMzX7H6G3DOvLBTgi2gaxA90";

// Source IPs permitted to read the authorized-IP list. Seed for the runtime-editable
// consumer allowlist (see Acl.h), mirroring the admin seed above.
static const IPAddress kConsumerAllowlist[] = {
    IPAddress(192, 168, 1, 5),
};

////////// TLS material encryption //////////

// true  = burn BLK_KEY5 during `import` if needed, and refuse to store plaintext (default).
// false = seal when a key is present, otherwise store plaintext.
static constexpr bool kAtRestWrapRequired = true;

// The wrapping key lives in eFuse BLK_KEY5 (purpose HMAC_UP)

////////--------------------------------------- END OF CONFIGURATION SETTINGS ---------------------------------------////////

// Max POST body bytes accepted (fail closed).
static constexpr uint16_t kMaxBodySize = 4096;

////////// Store capacity //////////

// Max registered hardware keys (one NVS blob each). Do not increase beyond 256.
static constexpr uint16_t kMaxCredentials = 256;

// Max in-flight client authentication ceremonies.
static constexpr uint16_t kMaxSessions = 32;

// Max in-flight registration ceremonies (admin key registrations).
static constexpr uint16_t kMaxRegistrations = 4;

// Max in-flight auth ceremonies per source IP. /auth/start is public, so this caps one
// client from holding every slot; over the cap, a peer takes back its own oldest slot.
static constexpr uint16_t kMaxSessionsPerIP = 1;

// Max concurrent "authorized IP" entries. Ideally, match the value of kMaxCredentials.
static constexpr uint16_t kMaxAuthorizedIPs = 256;

// Concurrent authentication failure streaks tracked (IP addresses).
static constexpr uint16_t kFailureSlots = 256;

////////// Calculated counts (do not edit) //////////

static constexpr uint32_t kAdminIPCount = sizeof(kAdminIPs) / sizeof(kAdminIPs[0]);
static constexpr uint32_t kConsumerAllowlistCount = sizeof(kConsumerAllowlist) / sizeof(kConsumerAllowlist[0]);

#endif // CONFIG_H
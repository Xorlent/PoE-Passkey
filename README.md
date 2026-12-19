# PoE-Passkey
![Cheesy PoE-Passkey AI Image](https://github.com/Xorlent/PoE-Passkey/blob/main/images/PoE-Passkey.gif)  
PoE-Passkey is designed for an M5Stack **Unit-PoE-P4**, a power-over-Ethernet device 
that acts as a **hardware-key gate**. It turns users tapping a security key (a YubiKey, Thetis Nano, or 
compatible FIDO2/WebAuthn key) into a short-lived list of authorized IP addresses your firewall 
can use to dynamically allow connections to protected services/resources.  

---

## Benefits
- Ultra-low cost and complexity ($21.50 and 15 minutes)
- True zero trust; no reliance on cloud providers or SaaS products
- Deploy units anywhere you want a strict network access gateway
- Can be used within a network and/or at the perimeter
- Protects against zero-day RCE or authentication bypass vulnerabilities
- Can be used to add multi-factor authentication to legacy systems

---

## What PoE-Passkey does

- **Sign in** - a user inserts, unlocks, and taps their key.
- **Enroll / revoke** - an administrator (from an approved IP address) registers/revokes keys, 
and manages the authorized-address list.
- **Consume** - a downstream appliance fetches the current list of authorized IP addresses.

Everything runs over **HTTPS on port 443**. The server certificate (leaf) and its private key must be
**ECDSA P-384 (secp384r1)**. CA certificates in the chain may be RSA (2048-bit or stronger) or ECDSA
P-384/P-521; ECDSA P-256 CA keys are rejected (matching the upcoming March 2027 root-store change).

---

## Why Passkeys

A passkey is a key pair, not a shared secret. The security key generates the private half internally 
and will not export it; PoE-Passkey only ever receives the public key, the credential ID, the user 
handle and a signature counter. At sign-in the device sends a random 32-byte challenge; the key signs
it, and the device checks that signature against the stored public key and the site it belongs to
(the relying party, or RP), so nothing sensitive is discoverable over the wire.

PoE-Passkey prefers **ES384 (ECDSA P-384 with SHA-384)**: registration advertises `alg: -35` first
and `alg: -7` (ES256 / P-256) second, and the authenticator picks the first one it supports. Keys
that only do ES256 are still accepted, and credentials enrolled by older firmware (ES256-only
records) keep working. Each stored credential records which algorithm it uses and is verified only
on that curve.

### Versus passwords
- **Nothing to steal or reuse.** No password means no credential stuffing, no password spraying, no
  replay of a breach dump, and no password store on the device to exfiltrate. To match the challenge,
  a password would need to be about 40 random characters (or 20 random words) and it could still be
  phished.
- **Phishing-resistant by construction.** A passkey is bound to the exact site it was created for. On
  a lookalike domain the browser won't even offer it, so there is nothing to phish.
- **No resets.** There is no reset flow for an attacker to socially engineer.
- **No reuse.** Passkeys guarantee a credential cannot be reused with other sites.

### Versus MFA tokens (OTP, push, SMS)
- **No relayable code.** A one-time password can be typed into a phishing page in real time. A
  passkey signs a per-request challenge that is bound to the origin, and the signature counter must
  strictly increase; replayed or cloned assertions are rejected.
- **No phone, app, or carrier in the loop.** The hardware key is both factors: possession plus a
  touch. There is no separate password for an attacker to phish.
- **No prompt fatigue.** Nothing is pushed to a device that a user can approve by reflex. The key
  signs only when it is unlocked and physically touched for a live challenge.

### Even if this device is compromised, your keys stay secret

The relying party - this device - is not a secret store. Each persisted credential record holds only 
the public key, credential ID, user handle, identity and sign counter.

- **Private keys never leave the authenticator.** Full compromise of the device (firmware, NVS, TLS
  key and all) yields public keys and identities, not signing keys. An attacker who owns the box can
  change what the box does, but cannot derive a user's private key, sign as that user, or impersonate
  them against any other service.
- **Credentials are scoped.** A registered key is bound to a single RP ID, so it is useless against
  any other site, so the impact stays local.
- **Confidentiality does not rest on trusting the RP.** Unlike a password database or a TOTP seed,
  there is no stored secret whose disclosure lets an attacker authenticate as a user.

---

## What you need

- The device [M5Stack **Unit-PoE-P4**](https://shop.m5stack.com/products/unit-poe-with-esp32-p4).
- [Arduino IDE](https://www.arduino.cc/en/software) with the `esp32 by Espressif Systems` board manager package.
- A **TLS certificate and private key** for the device (see below).
- At least one FIDO2 security key to register.
- A computer whose IP address is in the admin list (see `kAdminIPs` in Config.h).

---

## Setup

### 1. Change the settings (`Config.h`)

Everything you customize is at the top of `Config.h`. The important ones:

| Setting | What it is | Default |
|---|---|---|
| `ip` / `gateway` / `subnet` | The device's network address | `192.168.1.25` |
| `dns1` / `dns2` | DNS servers | `9.9.9.9` / `149.112.112.112` |
| `ntpSvr` | Time server (used for "last used" dates) | `192.168.1.5` - change it |
| `kRpId` | Domain name keys are bound to | `passkey.vuln.plc.local` - change it |
| `kOrigin` | Same, with `https://` | `https://passkey.vuln.plc.local` - change it |
| `kAtRestWrapRequired` | Encrypt the TLS material in NVS with a key burned into eFuse `BLK_KEY5` on first import (see Notes and Limitations) | `true` |
| `kAdminIPs` | Computers allowed to enroll / revoke | `192.168.1.5` |
| `kConsumerAllowlist` | Systems allowed to read the address list | `192.168.1.5` |
| `kConsumerSecret` | Secret the consuming system must send | `CHANGE_ME` - change it |
| `kAuthorizedIPTtlMs` | How long an address stays authorized | 10 hours |
| `kSessionTtlMs` | How long a sign-in prompt stays valid | 1 minute |
| `kFailuresBeforeBlock` / `kFailureWindowMs` | Failed sign-ins before an IP is blocked (they must fall within the window) | 5 / 5 min |
| `kAuthorizedReferrerURIHost` | FQDN whose Referer header the root `/` route requires; a mismatch counts a failure toward `kFailuresBeforeBlock`. `"NotEnforced"` disables the check | `NotEnforced` |

**Set a real `kConsumerSecret`.** Choose something long and random and treat it like a password.

### 2. Set up the Arduino IDE and flash the device

Set up your programming environment once (skip steps 1 to 3 for later units):

1. Download and install the latest [Arduino IDE](https://www.arduino.cc/en/software) for your system.
2. Open the **Boards Manager**, search for `esp32`, select **"esp32 by Espressif Systems"** (not
   "Arduino ESP32 Boards"), and install version **3.3.11**.
3. No extra libraries are needed - everything the firmware uses ships with the esp32 core.

Then, for each device:

4. In the Arduino IDE, open the `PoE-Passkey` sketch folder.
5. Select **Tools > Board > esp32** and choose **"ESP32P4 Dev Module"**. 
   - Configure board settings according to the [Unit-PoE-P4 Board Configuration](https://github.com/Xorlent/PoE-Passkey/blob/main/images/ESP32P4-Config.jpg)
6. Connect the Unit-PoE-P4 to your computer with its USB cable, then select its **Tools > Port**.
   If unsure which port, unplug the device, note the list, then plug it back in and pick the new entry.

> [!WARNING]
> Do not plug the device into a PoE-powered Ethernet port until after you have finished
> flashing - applying PoE while USB is connected risks damaging your USB port.

7. Edit `Config.h` with the settings you collected in step 1.
8. Select **Sketch > Upload** to flash the device. Wait for the progress to reach 100% and the IDE
   to report `Hard resetting via RTS pin...`.
9. Open **Tools > Serial Monitor** and confirm the device boots without configuration errors. If you
   did not open it right away, reconnect the device to see the startup output.
10. When finished, disconnect the USB cable and connect the device to its PoE network port.

> Note: the sketch folder contains a `partitions.csv` that defines the flash layout this firmware
> needs. It overrides the Arduino IDE's Partition Scheme setting, so leave that setting unchanged.

### 3. Create and import the TLS certificate

The device serves **HTTPS**, so it needs a trusted certificate and a private key. You must generate, 
sign, then import them over the Arduino USB serial console on first boot and when renewing certificates.

The leaf certificate and its private key must be **ECDSA P-384 (secp384r1)**, and the key must match
the leaf. The rest of the chain may come from a public CA: every CA certificate you paste
(intermediates and optional root) may be **RSA (2048-bit or stronger)**, **ECDSA P-384** or
**ECDSA P-521** - so DigiCert, Thawte, Sectigo, GlobalSign, Let's Encrypt and similar chains work.
ECDSA P-256 CA keys are rejected (Chrome stops trusting P-256 CA keys in chains to its Root Store in
March 2027), along with P-256/RSA leaf certificates, P-192/P-224/secp256k1 CA keys, RSA keys under
2048 bits, and private keys that do not match the leaf. Material is checked during `import` before
anything is stored (or refused at boot, if material from an older firmware is already in NVS); the
console reports which certificate or key failed the policy.

The certificate paste may carry the whole chain (leaf first, then intermediates, optionally the
root). Storage holds up to **12288 bytes** of certificate PEM and **2048 bytes** of private-key PEM -
enough for full public-CA chains including cross-signed roots (public sites commonly send 8-11 KB
of chain) around a P-384 leaf.

With the default `kAtRestWrapRequired = true`, that first `import` also burns eFuse `BLK_KEY5` and
stores both files encrypted. The burn is permanent and happens once per device; see
[Notes and Limitations](#notes-and-limitations).

The leaf certificate must be ECDSA P-384 and list the device's domain name in its **Subject Alternative Name (SAN)**.  
Example, for
`passkey.vuln.plc.local`:

```bash
# One command: ECDSA P-384 key + self-signed certificate with the SAN
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
  -keyout key.pem -out cert.pem -days 365 \
  -subj "/CN=passkey.vuln.plc.local" \
  -addext "subjectAltName=DNS:passkey.vuln.plc.local"
```

### Production: get the device certificate signed by a CA

A self-signed certificate works for testing, but WebAuthn will not run until the certificate
is trusted. In production it must be signed by a CA your clients already trust (your own PKI,
or a public CA). Make the key and the signing request together, with the SAN already inside:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
  -keyout key.pem -out passkey.csr \
  -subj "/CN=passkey.vuln.plc.local" \
  -addext "subjectAltName=DNS:passkey.vuln.plc.local"
```

Check the request carries the domain name (look for `X509v3 Subject Alternative Name`):

```bash
openssl req -in passkey.csr -noout -text
```

Send `passkey.csr` to your CA; they return the signed certificate to import with the key. If
**you** are the CA, sign it and keep the SAN. OpenSSL 3.x copies it with `-copy_extensions`:

```bash
openssl x509 -req -in passkey.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out cert.pem -days 365 -copy_extensions copy
```

`-addext` and `-copy_extensions` need OpenSSL 1.1.1 or newer. On an older build, put the SAN in
a config file and pass it with `-config` when creating the request and `-extfile`/`-extensions`
when signing:

```
[req]
distinguished_name = dn
req_extensions = ext
prompt = no
[dn]
CN = passkey.vuln.plc.local
[ext]
subjectAltName = DNS:passkey.vuln.plc.local
```

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
  -keyout key.pem -out passkey.csr -config csr.cnf

openssl x509 -req -in passkey.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out cert.pem -days 365 -extfile csr.cnf -extensions ext
```

If you use a public CA (DigiCert, Thawte, Sectigo, GlobalSign, ...), the issuing intermediates and
roots are usually RSA. Paste the leaf first, then the intermediates (and the root if your CA provides it).
Due to recently discovered P256 weakness, PoE-Passkey will rejectsany ECDSA P-256 CA certificate in 
the pasted chain. Make sure the CA hierarchy signing your P-384 leaf does not use a P-256 CA key;
if a chain does contain a P-256 CA, request a certificate on a non-P-256 hierarchy or from another CA.

**To import:**

1. Open the Arduino IDE Serial Monitor (115200 baud).
2. Boot the device using USB only; ensure no delivered Power-over-Ethernet.
3. Type `import` and press Enter.
4. Paste the certificate PEM (leaf/device cert first, then CA intermediates). After the final PEM
   line, type `END` on a new line and press Enter. The whole paste is parsed strictly: every block
   must have matching BEGIN/END markers, no trailing junk or mixed block types are allowed, and a
   pause between blocks no longer ends the paste early. The console reports the specific reason
   if rejected (nothing is changed).
5. Paste the private key PEM when asked, then type `END` on a new line and press Enter.
6. The device will report success and reboot automatically.

With no certificate/key, the device stops at boot and keeps the console open so you can run
`import`. Check the served chain later with:

```bash
openssl s_client -connect <your-domain>:443 -servername <your-domain> -showcerts
```

### 4. Trust the certificate in the browser

WebAuthn requires a fully-valid origin, so you can't ignore a certificate warning, as sign-in 
will be refused. Install the certificate into the trusted root CA store of every computer that 
will be used to test the device. For production, use an enterprise PKI or have a public
certificate authority sign the certificate request (see the CSR steps above). For a public CA,
inexpensive RapidSSL certificates can be purchased from
[Cheap SSL Security](https://www.cheapsslsecurity.com) for as little as $9/yr.

### 5. First boot, then register keys

1. Boot the device and watch the serial console until it prints `PoE-Passkey ready: https://...`.
2. From a computer in `kAdminIPs`, open `https://<your-domain>/admin`.
3. Use the page to **register** each hardware key (type the identity - usually an e-mail
   address - and tap the key when prompted).

---

## Using PoE-Passkey

### Signing in (authorizing an address)

A user opens `https://<your-domain>/` in a browser and taps their security key. On success,
the IP address they came from is added to the authorized list for the configured TTL. Your 
firewall then periodically retrieves the latest authorized IP list to grant user access.

### The admin console

Open `https://<your-domain>/admin` from an allowed admin IP. From there you can:

- **Register** a new key.
- **Revoke** a key.
- **Disable / re-enable** a key (disabled keys can't sign in until re-enabled).
- **See authorized addresses** and who is behind each one.
- **Revoke an address** immediately.
- **Update / edit** Authorized admin and consumer IP lists (if `kRuntimeAllowlistEdits` = true)

Only the IPs in `kAdminIPs` can reach these pages. Anyone else is refused, and by default
their address is blocked on the spot (recoverable from the console - see `unblock`).

### The downstream appliance (consumer endpoint)

The system that uses the list fetches it from:

```
https://<your-domain>/authorized-ips?key=<kConsumerSecret>
```

The answer is plain text, one authorized IPv4 address per line:

```
192.168.1.50
192.168.1.51
```

Both conditions must hold: the request must come from an IP in `kConsumerAllowlist`, **and**
the `key` must match `kConsumerSecret`. Poll it on as short an interval as possible so 
authorized addresses are picked up (and expiries are noticed) promptly.

---

## Serial console commands

The device has a simple text console over USB (115200 baud):

| Command | What it does |
|---|---|
| `import` | Import the TLS certificate and private key |
| `status` | Show TLS material and the device clock |
| `stats` | Memory, socket, and gate telemetry (for diagnosing problems) |
| `creds` | List stored keys (identity, last used, disabled?) |
| `blocks` | List blocked IP addresses |
| `unblock <ip>` | Allow one blocked IP again |
| `clear-blocks` | Allow all blocked IPs again |
| `reset-admin <ip>` | Replace the admin allowlist with a single non-public IPv4 |
| `clear-cert` / `clear-key` | Remove imported TLS material (`clear-key` erases the whole `nvs_tls` partition: private key and certificate) |
| `reboot` | Restart the device |
| `help` | List commands |

---

## Troubleshooting

**The page shows a certificate error.**
The certificate isn't trusted by your device - see "Trust the certificate in the browser". You must 
access the authentication site using its fully qualified domain name (matching the certificate), not 
an IP address.

**Key registration or sign-in fails in the browser.**
Usually due to an untrusted certificate or a name mismatch. WebAuthn checks the browser's origin, and
a certificate/domain mismatch makes the browser refuse the call.

**`import` saved "N PEM block(s)" but the browser still rejects the chain.**
Count how many blocks you expected (a leaf plus one intermediate = 2). Then check what the
device actually serves with `openssl s_client -showcerts`.

**`import` reports "Rejected: ...".**
The leaf certificate and private key must be ECDSA P-384 and match each other; CA certificates in
the pasted chain must be RSA (>= 2048-bit), ECDSA P-384 or ECDSA P-521. Common causes: a P-256 or
RSA leaf certificate/key, a P-256 CA certificate in the chain, an RSA CA key under 2048 bits, or a
key that does not match the leaf. Generate the leaf key with
`-pkeyopt ec_paramgen_curve:secp384r1` (see step 3).

**The device stops at boot on the serial console.**
It's waiting for the TLS certificate and key, or the material already in NVS was refused by the TLS
key policy. Run `import` and paste a P-384 leaf/key with an allowed CA chain.

**A legitimate machine was blocked and can't reach the device.**
From the serial console: `unblock <ip>` (or `clear-blocks`). Consider whether `kAdminIPs` or
`kConsumerAllowlist` needs updating.

**You reflashed with new `kAdminIPs` values but `/admin` still refuses you.**
The `kAdminIPs` / `kConsumerAllowlist` arrays in Config.h are only *seeds* copied on first boot;
afterward the persisted NVS copy is authoritative and survives reflashes. Editing `Config.h` and
reflashing does **not** change who is an admin, and the refused request answers
`404 {"error":"not_found"}` and blocks that address (later connections time out, and the log shows
TLS handshake aborts). Recover from the serial console, in this order:

    unblock <your IP address>
    reset-admin <your IP address>

`reset-admin` replaces the admin list with that one address; it does not clear the blocklist, hence
the `unblock` first. It refuses public addresses (only 10/8, 172.16/12, 192.168/16, 127/8,
169.254/16), so it cannot open the admin console to the internet.

---

## Notes and Limitations

- Supports 256 registered keys and 256 active authenticated IP addresses
- TLS key policy: the leaf certificate and private key must be **ECDSA P-384 (secp384r1)**. CA
  certificates in the pasted chain may be **RSA (2048-bit or stronger)**, **ECDSA P-384** or
  **ECDSA P-521**; ECDSA P-256 CA keys are rejected (Chrome's March 2027 root-store change), along
  with P-256/RSA leaf certificates/keys.
- Passkey credentials: ES384 (P-384) is advertised first and preferred; ES256 (P-256) is accepted
  as a fallback. Existing ES256 credentials from older firmware remain valid (legacy records are
  read as ES256 and rewritten in the current format on the next use); `creds` and
  `/admin/credentials` show each key's algorithm.
- HTTP request/connection abuse limits (Config.h): JSON bodies are capped at 4096 bytes and must
  finish within `kHttpBodyReadTimeoutMs` (default 2000 ms from the first body read; a 1 s stall
  also fails); routes that take no body reject any nonzero Content-Length. Successful keep-alive 
  requests continue to reuse connections normally.
- IPv4 only
- 16,384 entry real-time blocklist capacity
- TLS material is encrypted at rest by default. On the first `import` the device burns eFuse
  `BLK_KEY5` (permanent, once per device) and stores the certificate and private key AES-256-GCM
  encrypted in the `nvs_tls` partition. Renewed or regenerated certificates are re-sealed
  under the same key. Set `kAtRestWrapRequired = false` only if you must store the key in plaintext.
- There is no coredump partition, so you can expect the boot log to show `No core dump partition found!`
- Enrollment is gated only by the admin's **source IP** (`kAdminIPs` in Config.h)
- Authorized addresses expire on their own based on the `kAuthorizedIPTtlMs` TTL value configured in Config.h
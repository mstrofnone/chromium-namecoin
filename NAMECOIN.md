# NAMECOIN.md — Technical Specification

How Chromium resolves `.bit` domains via the Namecoin blockchain and validates
TLS certificates against DANE-TLSA records, without Certificate Authorities.

Ported from [gecko-namecoin](https://github.com/nicetash/nicetash.github.io)
(Firefox implementation). The core algorithms are functionally identical;
only the Chromium integration layer differs.

---

## Table of Contents

1. [How .bit DNS Resolution Works](#1-how-bit-dns-resolution-works)
2. [TLS Certificate Validation (DANE-TLSA)](#2-tls-certificate-validation-dane-tlsa)
3. [secp256k1 From Scratch](#3-secp256k1-from-scratch)
4. [Architecture Diagram](#4-architecture-diagram)
5. [Files and Their Roles](#5-files-and-their-roles)
6. [Configuration](#6-configuration)
7. [Security Model](#7-security-model)
8. [Known Limitations](#8-known-limitations)

---

## 1. How .bit DNS Resolution Works

When the user navigates to `https://foo.bit`:

### Step 1: DNS Hook Intercepts

Chromium's `HostResolverManager` calls our `NamecoinHostResolverProc`. The
proc checks if the hostname ends with `.bit` (case-insensitive). If not, it
delegates to the previous resolver (system DNS). If yes, it calls
`NamecoinResolver::ResolveSync()`.

### Step 2: Compute Scripthash

The resolver converts the hostname to a Namecoin name lookup:

1. Strip the `.bit` suffix: `foo.bit` → `foo`
2. Prepend the `d/` namespace prefix: → `d/foo`
3. Build the OP_NAME_UPDATE index script:
   - Encode name length as varint
   - Construct: `OP_NAME_UPDATE(0x53)` + `length(name)` + `name_bytes`
4. SHA-256 hash the script
5. Byte-reverse the hash (ElectrumX convention)
6. Hex-encode → this is the **scripthash**

```
name = "d/foo"
script = [0x53, 0x05, 0x64, 0x2f, 0x66, 0x6f, 0x6f]
         OP_NAME  len   d     /     f     o     o
hash = SHA256(script)
scripthash = reverse(hash).hex()
```

> **Critical**: The opcode MUST be `OP_NAME_UPDATE` (`0x53`), NOT
> `OP_NAME_SHOW`. Using the wrong opcode produces a valid but incorrect
> scripthash with empty history — a silent failure that's very hard to debug.

### Step 3: Query ElectrumX

Using raw POSIX sockets with manual WebSocket framing (RFC 6455), the
resolver sends JSON-RPC 2.0 requests to configured ElectrumX servers:

```json
{"jsonrpc":"2.0","method":"blockchain.scripthash.get_history",
 "params":["<scripthash>"],"id":1}
```

The response is an array of `{tx_hash, height}` objects — one per
transaction that updated this name. We want the **most recent** (highest
block height).

### Step 4: Get Transaction Details

```json
{"jsonrpc":"2.0","method":"blockchain.transaction.get",
 "params":["<tx_hash>", true],"id":2}
```

The `verbose=true` flag returns decoded transaction data including the
raw scriptPubKey hex for each output.

### Step 5: Decode NAME_UPDATE Script

The resolver scans transaction outputs for a `NAME_UPDATE` script:

```
OP_NAME_UPDATE(0x53) <name_len> <name> <value_len> <value> OP_2DROP OP_DROP <scriptPubKey>
```

This yields:
- **name**: the Namecoin name (e.g. `d/foo`)
- **value**: JSON string with DNS-like records
- **owner address**: derived from the trailing scriptPubKey (P2PKH or P2SH)

Owner address derivation:
- P2PKH (`OP_DUP OP_HASH160 <20> <hash> OP_EQUALVERIFY OP_CHECKSIG`):
  Base58Check encode with version byte `0x34` (Namecoin mainnet)
- P2SH (`OP_HASH160 <20> <hash> OP_EQUAL`):
  Base58Check encode with version byte `0x0d` (Namecoin P2SH)

### Step 6: Check Name Expiry

```
if (current_block_height - update_block_height) > 36000:
    → NAME EXPIRED, do not resolve
```

36,000 blocks ≈ 250 days. Expired names can be re-registered by anyone, so
resolving them would be a security risk.

### Step 7: Parse JSON Value

The name value is a JSON object with DNS-like fields:

| Field | Type | Description |
|-------|------|-------------|
| `ip` | string | IPv4 address (A record) |
| `ip6` | string or array | IPv6 address(es) (AAAA records) |
| `ns` | array | Nameserver delegation targets |
| `tls` | array | DANE-TLSA records (see §2) |
| `alias` | string | CNAME-like redirect to another `.bit` name |
| `translate` | string | Map to a standard domain name |
| `tor` | string | `.onion` address |
| `map` | object | Subdomain map (e.g. `{"www": {"ip": "1.2.3.4"}}`) |
| `d8` | array | Dehydrated certificate entries (see §2 Method 3) |

**Subdomain maps**: For `www.foo.bit`, the resolver looks up `d/foo`, then
checks `map["www"]` for subdomain-specific records. Wildcard entries
(`map["*"]`) apply when no specific match exists.

**Alias chains**: If the value contains an `alias` field, the resolver
follows it (up to `max_alias_hops`, default 5) to prevent infinite loops.

### Step 8: Cache and Return

The resolver:
1. Populates an `AddressList` with resolved IP addresses
2. Stores the full `NamecoinNameValue` (including TLSA records) in a
   thread-safe static cache for the TLS hook to retrieve later
3. Returns the address list to Chromium's `HostResolverManager`

---

## 2. TLS Certificate Validation (DANE-TLSA)

After DNS resolution, the browser initiates a TLS handshake. The server
presents a certificate that won't chain to any traditional CA (since `.bit`
sites use self-signed or Namecoin-specific certs). Chromium's standard
verifier returns `ERR_CERT_AUTHORITY_INVALID`.

`NamecoinCertVerifyProc` intercepts this error for `.bit` domains and
delegates to `NmcValidateDane()`, which tries three methods in priority order.

### Method 1: DANE-TA/DANE-EE Hash Matching

**Condition**: TLSA records exist in the name value's `tls` array.

TLSA records follow RFC 6698 with Namecoin extensions:

```json
"tls": [
  [2, 1, 1, "sha256hex..."],
  [3, 0, 1, "sha256hex..."]
]
```

Format: `[usage, selector, matchType, data]`

**Usage values**:
- `2` = DANE-TA (Trust Anchor — match anywhere in chain)
- `3` = DANE-EE (End Entity — match the server certificate only)

**Selector values**:
- `0` = Full certificate DER encoding
- `1` = SubjectPublicKeyInfo (SPKI) DER encoding

**MatchType values**:
- `0` = Exact match (data is the raw bytes)
- `1` = SHA-256 hash
- `2` = SHA-512 hash

The validator iterates through all certificates in the chain:
1. Extract data per the selector (full cert DER or SPKI DER)
2. Compute the hash per the matchType
3. Compare against the TLSA record data

**DANE-TA additional checks** (usage=2):

When no chain certificate matches directly, two additional sources are
checked:

**a) AIA URL interception**: Scan the end-entity certificate's raw DER bytes
for the string `"aia.x--nmc.bit/aia?"`. If found, extract the `pub=`
parameter which contains a URL-safe base64-encoded SPKI. Hash this SPKI and
compare against DANE-TA records.

**b) Stapled SPKI in issuer serialNumber**: Parse the certificate's issuer
Distinguished Name for a `serialNumber` attribute containing JSON:
```json
{"pubb64":"<url-safe-base64-SPKI>","sigs":{"<address>":"<sig>",...}}
```
Decode the `pubb64` SPKI, hash it, and compare against DANE-TA records.

**Hard fail**: If TLSA records exist for the domain/port but NO certificate
in the chain matches, the result is `NMC_DANE_FAIL`. The connection is
blocked with no user bypass.

### Method 2: Owner Address Signature Verification

**Condition**: No TLSA records, but the domain's owner address is known.

The certificate's issuer `serialNumber` is parsed for the JSON structure:
```json
{"pubb64":"<base64-SPKI>","sigs":{"<namecoin-address>":"<base64-sig>"}}
```

If a signature exists for the domain's owner address:

1. Extract the server certificate's SPKI (base64-encoded)
2. Construct the signed message:
   ```
   Namecoin X.509 Stapled Certification:{"address":"<owner>","domain":"<host>","x509pub":"<spki-b64>"}
   ```
3. Verify the signature using `NmcVerifyMessageSignature()` — this performs
   secp256k1 ECDSA public key recovery and Namecoin address derivation
4. If the recovered address matches the owner address → `NMC_DANE_OK`
5. If verification fails → `NMC_DANE_FAIL`

This method uses certificates generated by
[ncgencert](https://github.com/namecoin/ncgencert), which embeds the owner's
signature directly in the certificate.

### Method 3: Dehydrated Certificates (d8 Entries)

**Condition**: No TLSA records, no valid signature.

The name value may contain dehydrated certificate entries in `d8` format
(IFA-0003):

```json
"d8": [{"pubkeyB64": "<base64-SPKI>", ...}]
```

The validator extracts the server certificate's SPKI and compares it against
each `d8` entry's `pubkeyB64`. If any match → `NMC_DANE_OK`.

### Fallthrough

If none of the three methods apply (no TLSA records, no owner signature, no
d8 entries), the result is `NMC_DANE_NO_RECORD` and the standard certificate
error is shown to the user.

---

## 3. secp256k1 From Scratch

Neither BoringSSL nor NSS includes the secp256k1 elliptic curve (Bitcoin/
Namecoin's curve). Rather than add a dependency on libsecp256k1, the
implementation includes a standalone ~780-line implementation in
`namecoin_sig_verify.cc`.

### What's Implemented

- **U256**: 256-bit unsigned integer using 4 × `uint64_t` little-endian
  limbs. Uses `__uint128_t` for multiplication (available in clang/gcc on
  arm64 and x86_64).
- **Field arithmetic**: Addition, subtraction, multiplication mod p, modular
  inverse via Fermat's little theorem (a^(p-2) mod p).
- **EC point operations**: Jacobian projective coordinates for efficient
  computation — point doubling, point addition, affine conversion, scalar
  multiplication (double-and-add).
- **lift_x**: Compute Y from X on secp256k1. Exploits p ≡ 3 (mod 4) for
  efficient square root.
- **ECDSA recovery**: Recover the public key from a signature (r, s, hash,
  recovery_id). This is the core of Bitcoin/Namecoin message verification.
- **RIPEMD-160**: Full standalone implementation (~200 lines). Required for
  Bitcoin address derivation (SHA-256 → RIPEMD-160).
- **Base58Check**: Encode with Namecoin version bytes (`0x34` for P2PKH,
  `0x0d` for P2SH).
- **Bitcoin message hash**: `"\x18Bitcoin Signed Message:\n"` + varint
  length + message → double SHA-256.

### Why Not Constant-Time?

The secp256k1 implementation is **not** constant-time. This is acceptable
because it's used only for **signature verification** (public operation), not
signing (private operation). No secret keys are involved.

### Curve Parameters

```
p  = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFC2F
n  = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141
Gx = 79BE667E F9DCBBAC 55A06295 CE870B07 029BFCDB 2DCE28D9 59F2815B 16F81798
Gy = 483ADA77 26A3C465 5DA4FBFC 0E1108A8 FD17B448 A6855419 9C47D08F FB10D4B8
```

---

## 4. Architecture Diagram

```
┌─────────────────────────────────────────────────────────┐
│                       Chromium                          │
│                                                         │
│  URL: https://foo.bit                                   │
│       │                                                 │
│       ▼                                                 │
│  HostResolverManager                                    │
│       │                                                 │
│       ▼                                                 │
│  NamecoinHostResolverProc  ←──────── Feature Flag       │
│       │  (.bit only)                                    │
│       ▼                                                 │
│  NamecoinResolver::ResolveSync()                        │
│       │                                                 │
│       ▼  (raw POSIX sockets)                            │
│  ElectrumX Server (WebSocket JSON-RPC)                  │
│       │                                                 │
│       ▼                                                 │
│  Namecoin Blockchain                                    │
│  (scripthash → tx → NAME_UPDATE → JSON)                 │
│       │                                                 │
│       ├──→ IP addresses → AddressList                   │
│       └──→ TLSA/d8/owner → Name-Value Cache             │
│                                     │                   │
│  TLS Handshake                      │                   │
│       │                             │                   │
│       ▼                             │                   │
│  NamecoinCertVerifyProc             │                   │
│       │  (wraps system verifier)    │                   │
│       ▼                             │                   │
│  Standard CA check fails            │                   │
│  (ERR_CERT_AUTHORITY_INVALID)       │                   │
│       │                             │                   │
│       ▼                             ▼                   │
│  NmcValidateDane(nameValue, cert, chain)                │
│       │                                                 │
│       ├─ Method 1: TLSA hash match                      │
│       ├─ Method 2: Owner sig verify (secp256k1)         │
│       └─ Method 3: Dehydrated cert match                │
│       │                                                 │
│       ▼                                                 │
│  DANE_OK → Allow       DANE_FAIL → Hard Block           │
└─────────────────────────────────────────────────────────┘
```

### Data Flow Summary

```
DNS Phase:   URL bar → HostResolverProc → NamecoinResolver
                        → ElectrumX → blockchain → IP + NameValue cache

TLS Phase:   TLS handshake → CertVerifyProc → system verifier (fails)
                        → NmcValidateDane → cached NameValue
                        → DANE check → allow or block
```

---

## 5. Files and Their Roles

| File | Lines | Description |
|------|-------|-------------|
| `BUILD.gn` | 21 | Top-level GN build target, ties all sub-components together |
| `chrome/browser/namecoin_pref_names.h` | 34 | Constants for all `namecoin.*` preference keys |
| `chrome/browser/namecoin_prefs_register.cc` | 18 | Registers preferences with default values |
| `chrome/browser/namecoin_prefs_register.h` | 14 | Header for preference registration function |
| `net/base/namecoin_etld_note.txt` | 38 | Instructions for patching Chromium's eTLD names list |
| `net/base/namecoin_features.cc` | 10 | `BASE_FEATURE(kNamecoin)` definition |
| `net/base/namecoin_features.h` | 15 | Feature flag declaration |
| `net/base/net_error_list_namecoin.h` | 23 | Custom `NET_ERROR` codes (-2001 to -2004) |
| `net/cert/BUILD.gn` | 15 | Build target for the cert verification module |
| `net/cert/namecoin_cert_verify_proc.cc` | 219 | TLS hook: wraps system verifier, applies DANE for `.bit` |
| `net/cert/namecoin_cert_verify_proc.h` | 52 | TLS hook class declaration |
| `net/dns/BUILD.gn` | 27 | Build target for DNS resolution + DANE + crypto modules |
| `net/dns/namecoin_dane_validator.cc` | 943 | DANE-TLSA validation: 3 methods, cache, AIA interception |
| `net/dns/namecoin_dane_validator.h` | 135 | DANE validator API, result enum, helpers |
| `net/dns/namecoin_errors.h` | 48 | Internal error codes (`NMC_OK` through `NMC_ERR_NOT_BIT`) |
| `net/dns/namecoin_host_resolver_proc.cc` | 184 | DNS hook: intercepts `.bit`, delegates to NamecoinResolver |
| `net/dns/namecoin_host_resolver_proc.h` | 36 | DNS hook class declaration |
| `net/dns/namecoin_resolver.cc` | 1693 | Core: ElectrumX transport, scripthash, NAME_UPDATE decode, JSON parse |
| `net/dns/namecoin_resolver.h` | 196 | Resolver API, data types, name-value cache interface |
| `net/dns/namecoin_sig_verify.cc` | 779 | secp256k1, ECDSA recovery, RIPEMD-160, Base58Check |
| `net/dns/namecoin_sig_verify.h` | 86 | Signature verification API, U256/AffPoint types |

**Total**: ~4,500 lines of C++ across 20 source files.

---

## 6. Configuration

### Feature Flag

```
--enable-features=Namecoin
```

Or via `chrome://flags` → search "Namecoin" → Enable.

The feature flag (`net::features::kNamecoin`) is `FEATURE_DISABLED_BY_DEFAULT`.
It must be enabled for any Namecoin functionality to activate.

### Preferences

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `namecoin.enabled` | bool | `false` | Secondary enable switch. Must be `true` in addition to the feature flag. |
| `namecoin.electrumx_servers` | string | `""` | Comma-separated ElectrumX WebSocket URLs. Example: `"wss://electrum1.example.org:50004,wss://electrum2.example.org:50004"` |
| `namecoin.cache_ttl_seconds` | int | `3600` | Time-to-live for the name→value cache (seconds). Set lower for development. |
| `namecoin.max_alias_hops` | int | `5` | Maximum depth of alias chains. Prevents infinite loops from circular aliases. |
| `namecoin.connection_timeout_ms` | int | `10000` | Timeout for ElectrumX WebSocket connections and individual RPC queries (milliseconds). |
| `namecoin.require_tls` | bool | `true` | When true, only `wss://` ElectrumX URLs are accepted. Set to false for local/dev servers. |

### Error Codes

| Code | Name | Meaning |
|------|------|---------|
| `-2001` | `NAMECOIN_DANE_FAIL` | TLSA records exist but no certificate matched. Hard fail. |
| `-2002` | `NAMECOIN_NAME_EXPIRED` | Name found but expired (>36,000 blocks since update). |
| `-2003` | `NAMECOIN_RESOLVE_FAILED` | ElectrumX query failed (network error, parse error). |
| `-2004` | `NAMECOIN_NO_SERVERS` | No ElectrumX servers configured or all unreachable. |

---

## 7. Security Model

### Trust Anchored in Proof-of-Work

Unlike traditional DNS + CA infrastructure, `.bit` domain ownership is proven
by control of a Namecoin private key. The blockchain provides a tamper-evident
ledger of name registrations and updates.

### DANE Hard Fail

When TLSA records exist in the blockchain for a domain, they represent the
domain owner's explicit declaration of which certificates are valid. If no
presented certificate matches:
- Result: `NMC_DANE_FAIL`
- User cannot click through or add an exception
- This is the correct behavior — mismatched TLSA records indicate either a
  MITM attack or a misconfigured server

### Name Expiry Enforcement

Names older than 36,000 blocks are treated as non-existent. This prevents:
- Resolution of abandoned domains that might be re-registered by attackers
- Reliance on stale DANE records that the original owner can no longer update

### No Fallback to Public DNS

`.bit` hostnames are NEVER resolved via the system DNS resolver or public DNS
servers. If ElectrumX is unreachable, resolution fails. This prevents:
- DNS hijacking of `.bit` domains by ISPs or network attackers
- Accidental resolution through DNS servers that don't understand Namecoin

### Raw Sockets Prevent DNS Deadlock

ElectrumX queries use raw POSIX `socket()`/`connect()`/`send()`/`recv()`
rather than Chromium's networking stack. If we used Chromium's `URLLoader` or
`WebSocket` classes, they would attempt to resolve the ElectrumX server's
hostname through the DNS resolver — the same resolver that called us,
creating a deadlock on the DNS thread.

### No Sensitive Key Material

The secp256k1 implementation handles only **public** operations (signature
verification and public key recovery). No private keys are ever processed,
stored, or transmitted by this code.

---

## 8. Known Limitations

- **Untested against real Chromium tree**: The code follows Chromium API
  conventions but has not been compiled or linked against an actual Chromium
  checkout.

- **No unit tests**: The Firefox implementation was validated through live
  `.bit` resolution across 15 development sessions. Equivalent Chromium
  tests (gtest-based) are not yet written.

- **No `chrome://namecoin` settings page**: A dedicated WebUI page for
  managing ElectrumX servers, viewing resolution cache, and toggling the
  feature would improve usability. Not yet implemented.

- **No DoH/ECH integration**: DNS-over-HTTPS and Encrypted Client Hello
  are not considered for `.bit` domains (they use blockchain-based
  resolution, not DNS).

- **Placeholder patches**: The `patches/` directory contains documentation
  of integration points, not real `git format-patch` diffs tested against a
  specific Chromium commit.

- **Single-threaded ElectrumX calls**: `ResolveSync()` blocks the calling
  thread during ElectrumX queries. This was acceptable in Firefox's DNS
  thread model but may need async adaptation for Chromium's
  `HostResolverManager`.

- **POSIX-only sockets**: The raw socket transport uses POSIX APIs and will
  not compile on Windows without Winsock adaptation (`WSAStartup`,
  `closesocket`, etc.).

- **No connection pooling**: Each resolution creates a new WebSocket
  connection to ElectrumX. Connection reuse would improve performance for
  sites with multiple `.bit` subdomains.

- **No DNSSEC/DNS-over-blockchain for NS delegation**: When a `.bit` name
  delegates to traditional nameservers via the `ns` field, those NS lookups
  go through standard DNS without additional verification.

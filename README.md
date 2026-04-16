# chromium-namecoin

Native Namecoin `.bit` domain resolution and DANE-TLSA certificate validation
for Chromium, ported from
[gecko-namecoin](https://github.com/nicetash/nicetash.github.io) (the Firefox
implementation).

## What This Is

This project adds first-class support for Namecoin's `.bit` top-level domain
to the Chromium browser. When you type `https://example.bit` in the URL bar,
Chromium will:

1. **Resolve the domain** by querying the Namecoin blockchain via ElectrumX
   servers, bypassing traditional DNS entirely.
2. **Validate the TLS certificate** against DANE-TLSA records stored in the
   blockchain, enabling secure HTTPS connections without traditional
   Certificate Authorities.

No external helper applications, proxy servers, or system-level DNS
modifications are required. The resolution and validation happen natively
inside the browser process.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────┐
│                       Chromium                          │
│                                                         │
│  URL bar: https://foo.bit                               │
│       │                                                 │
│       ▼                                                 │
│  HostResolverManager                                    │
│       │                                                 │
│       ▼                                                 │
│  NamecoinHostResolverProc  ←────── Feature Flag         │
│       │  (.bit only; non-.bit → system DNS)             │
│       ▼                                                 │
│  NamecoinResolver::ResolveSync()                        │
│       │                                                 │
│       ▼  (raw POSIX sockets — NOT Chromium net stack)   │
│  ElectrumX Server (WebSocket JSON-RPC)                  │
│       │                                                 │
│       ▼                                                 │
│  Namecoin Blockchain                                    │
│  (scripthash → tx → NAME_UPDATE → JSON value)           │
│       │                                                 │
│       ├──→ IP addresses → AddressList (DNS response)    │
│       └──→ TLSA / d8 / owner → Name-Value Cache        │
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
│       ├─ Method 1: DANE-TA/EE hash match (TLSA)        │
│       ├─ Method 2: Owner signature verify (secp256k1)   │
│       └─ Method 3: Dehydrated cert match (d8)           │
│       │                                                 │
│       ▼                                                 │
│  DANE_OK → Secure page     DANE_FAIL → Hard block       │
└─────────────────────────────────────────────────────────┘
```

The six core components:

| # | Component | Role |
|---|-----------|------|
| 1 | **NamecoinResolver** | Queries ElectrumX for blockchain data, parses NAME_UPDATE transactions |
| 2 | **NamecoinHostResolverProc** | DNS hook — intercepts `.bit` lookups, delegates to NamecoinResolver |
| 3 | **NmcDaneValidator** | DANE-TLSA validation (3 methods) against blockchain records |
| 4 | **NmcSigVerify** | secp256k1 ECDSA signature verification for owner-signed certs |
| 5 | **NamecoinCertVerifyProc** | TLS hook — wraps system cert verifier, applies DANE for `.bit` |
| 6 | **Feature flags & prefs** | Runtime configuration, on/off switch, ElectrumX server list |

---

## File Listing

```
src/chromium-namecoin/
├── BUILD.gn                                    Top-level build target
├── README.md                                   This file
├── NAMECOIN.md                                 Technical specification
│
├── chrome/browser/
│   ├── namecoin_pref_names.h                   Preference key constants
│   ├── namecoin_prefs_register.cc              Preference registration
│   └── namecoin_prefs_register.h               Registration header
│
├── net/base/
│   ├── namecoin_etld_note.txt                  Instructions for eTLD patch
│   ├── namecoin_features.cc                    Feature flag definition
│   ├── namecoin_features.h                     Feature flag declaration
│   └── net_error_list_namecoin.h               Namecoin-specific net errors
│
├── net/cert/
│   ├── BUILD.gn                                Build target for cert module
│   ├── namecoin_cert_verify_proc.cc            TLS hook implementation (~220 lines)
│   └── namecoin_cert_verify_proc.h             TLS hook header
│
├── net/dns/
│   ├── BUILD.gn                                Build target for DNS module
│   ├── namecoin_dane_validator.cc              DANE validation (~940 lines)
│   ├── namecoin_dane_validator.h               DANE validation header
│   ├── namecoin_errors.h                       Error code constants
│   ├── namecoin_host_resolver_proc.cc          DNS hook implementation (~180 lines)
│   ├── namecoin_host_resolver_proc.h           DNS hook header
│   ├── namecoin_resolver.cc                    Core resolver (~1700 lines)
│   ├── namecoin_resolver.h                     Resolver header + data types
│   ├── namecoin_sig_verify.cc                  secp256k1 + RIPEMD-160 (~780 lines)
│   └── namecoin_sig_verify.h                   Signature verification header
│
├── patches/
│   ├── README.md                               Patch overview and instructions
│   ├── 0001-add-bit-etld.patch                 Add "bit" to eTLD names list
│   ├── 0002-wire-dns-hook.patch                Install HostResolverProc
│   ├── 0003-wire-tls-hook.patch                Wrap CertVerifyProc
│   ├── 0004-add-feature-flag.patch             Register kNamecoin feature
│   └── 0005-register-prefs.patch               Wire preference registration
│
└── tools/
    └── build-patch-series.sh                   Install script for Chromium tree
```

Total: ~4,500 lines of C++ across 20 source files, plus documentation and
patch stubs.

---

## Prerequisites

- **Chromium source checkout** (see below)
- **depot_tools** in your `PATH`
- macOS, Linux, or Windows build environment per Chromium docs
- A running **ElectrumX server** with Namecoin blockchain indexed
- Disk space: Chromium checkout requires ~30 GB; build output ~50+ GB

---

## Getting Chromium Source

Follow the official instructions for your platform:

- **macOS**: https://chromium.googlesource.com/chromium/src/+/main/docs/mac_build_instructions.md
- **Linux**: https://chromium.googlesource.com/chromium/src/+/main/docs/linux/build_instructions.md
- **Windows**: https://chromium.googlesource.com/chromium/src/+/main/docs/windows_build_instructions.md

Quick start (macOS/Linux):

```bash
# Install depot_tools
git clone https://chromium.googlesource.com/chromium/tools/depot_tools.git
export PATH="$PATH:$(pwd)/depot_tools"

# Fetch Chromium
mkdir chromium && cd chromium
fetch --nohooks chromium
cd src
gclient runhooks

# Set up build
gn gen out/Default --args='is_debug=false'
```

---

## How to Apply

### Option 1: Using the install script

```bash
# From the chromium-namecoin directory:
chmod +x tools/build-patch-series.sh
./tools/build-patch-series.sh /path/to/chromium/src
```

### Option 2: Manual installation

1. **Copy overlay files** into the Chromium source tree:

```bash
CHROMIUM_SRC=/path/to/chromium/src

# Copy the chromium-namecoin directory into the tree
cp -r src/chromium-namecoin/ "$CHROMIUM_SRC/chromium-namecoin/"
```

2. **Apply integration patches** (see `patches/README.md` for details):

The patch stubs in `patches/` document the exact locations in Chromium's
source where modifications are needed. Since these are documentation stubs
(not real git patches), you'll need to make the changes manually:

- Add `"bit"` to the eTLD names list
- Wire `NamecoinHostResolverProc` into `HostResolverManager`
- Wrap the system `CertVerifyProc` with `NamecoinCertVerifyProc`
- Register the `kNamecoin` feature flag
- Call `RegisterNamecoinPrefs()` during browser startup

Each patch stub file contains the exact file path, function, and pseudo-diff
showing what to change.

---

## How to Build

After applying files and patches:

```bash
cd /path/to/chromium/src

# Regenerate build files (if needed)
gn gen out/Default --args='is_debug=false'

# Build
autoninja -C out/Default chrome
```

To run with Namecoin enabled:

```bash
out/Default/chrome --enable-features=Namecoin
```

Or enable via `chrome://flags` → search "Namecoin" → Enable → Relaunch.

---

## How to Test

### 1. Configure ElectrumX servers

Set the ElectrumX server(s) to use for blockchain queries. This can be done
via command-line flags or by modifying the preference:

```
namecoin.electrumx_servers = "wss://electrum.namecoin.org:50004"
```

Multiple servers can be specified as a comma-separated list. The resolver
tries them in order and falls back to the next on failure.

### 2. Visit a .bit domain

Navigate to a registered `.bit` domain:

```
https://example.bit
```

If the domain has valid DANE-TLSA records in the blockchain, the page should
load with a secure connection indicator.

### 3. Check resolution

Open DevTools (F12) → Console. Namecoin resolution events are logged at
`DVLOG(1)` level. Run Chromium with `--v=1` to see them:

```bash
out/Default/chrome --enable-features=Namecoin --v=1
```

---

## Configuration

All preferences live under the `namecoin.*` namespace and can be set via
Chromium's preference system.

| Preference | Type | Default | Description |
|---|---|---|---|
| `namecoin.enabled` | bool | `false` | Master on/off switch (also gated by feature flag) |
| `namecoin.electrumx_servers` | string | `""` (empty) | Comma-separated list of ElectrumX WebSocket URLs (`ws://` or `wss://`) |
| `namecoin.cache_ttl_seconds` | int | `3600` | How long to cache resolved name→address mappings (seconds) |
| `namecoin.max_alias_hops` | int | `5` | Maximum alias (CNAME-like) chain depth before giving up |
| `namecoin.connection_timeout_ms` | int | `10000` | Timeout for ElectrumX connections and queries (ms) |
| `namecoin.require_tls` | bool | `true` | Require `wss://` (TLS) for ElectrumX connections |

The feature flag `kNamecoin` (disabled by default) is the master gate. Both
the feature flag AND `namecoin.enabled` must be true for resolution to occur.

---

## Differences from Firefox (gecko-namecoin)

This is a clean-room port from the Firefox implementation. The core logic
(scripthash computation, NAME_UPDATE parsing, DANE validation, secp256k1
math) is functionally identical. The integration points differ significantly:

| Aspect | Firefox (Gecko) | Chromium |
|---|---|---|
| **Crypto library** | NSS (`HASH_HashBuf`, `PK11_*`) | BoringSSL (`SHA256`, `EVP_*`) |
| **X.509 certificates** | `CERTCertificate*`, `CERTCertList*` | `X509*`, `STACK_OF(X509)*` |
| **SPKI extraction** | `CERT_ExtractPublicKey` + `SECKEY_Encode` | `i2d_X509_PUBKEY()` |
| **DNS hook** | `nsHostResolver.cpp` `.bit` check | `net::HostResolverProc` subclass |
| **TLS hook** | `SSLServerCertVerification.cpp` callback | `net::CertVerifyProc` wrapper |
| **Preferences** | `StaticPrefList.yaml` + `StaticPrefs` | `base::Feature` + Chrome prefs |
| **Build system** | `moz.build` | `BUILD.gn` (GN) |
| **Logging** | `MOZ_LOG(gLog, Debug, (...))` | `LOG(INFO)` / `DVLOG(1)` |
| **Strings** | `nsCString` / `nsACString` | `std::string` |
| **Smart pointers** | `RefPtr<T>` / `UniquePtr<T>` | `scoped_refptr<T>` / `std::unique_ptr<T>` |
| **Sockets** | NSPR `PR_OpenTCPSocket` / `PR_Send` | POSIX `socket()` / `send()` / `recv()` |

Key architectural differences:

- **HostResolverProc vs nsHostResolver**: Chromium's `HostResolverProc` is a
  cleaner hook point — a subclass that intercepts resolve calls before they
  reach the system DNS. Firefox required patching `nsHostResolver` directly.

- **CertVerifyProc vs SSLServerCertVerification**: Chromium's cert verifier
  is a composable wrapper pattern. `NamecoinCertVerifyProc` wraps the system
  verifier and intercepts failures for `.bit` domains. Firefox's hook was a
  modification to the `AuthCertificate` callback.

- **BoringSSL vs NSS**: BoringSSL has a different (generally simpler) API
  surface. SPKI extraction, DER encoding, and certificate parsing all use
  different functions but achieve the same result.

---

## Security Model

### Trust Model

Trust for `.bit` domains is anchored in the **Namecoin blockchain**
(proof-of-work), not in traditional Certificate Authorities. The domain
owner's identity is the Namecoin address that controls the `d/<name>` entry.

### DANE Hard Fail

When DANE-TLSA records exist in the blockchain for a `.bit` domain but **no
certificate matches**, the connection is **hard-blocked**. There is no
click-through bypass. This is intentional — if the domain owner published
TLSA records, only those certificates should be trusted.

### Name Expiry

Namecoin names expire after **36,000 blocks** (~250 days) without renewal.
Expired names are treated as non-existent and will not resolve. This prevents
stale or abandoned domains from being exploitable.

### No DNS Fallback

`.bit` domains are **never** resolved via public DNS. If ElectrumX servers
are unreachable, resolution fails — it does not fall back to traditional DNS.
This prevents DNS hijacking attacks on `.bit` domains.

### Raw Socket Transport

ElectrumX queries use raw POSIX sockets rather than Chromium's networking
stack. This is a deliberate design choice: using Chromium's `URLLoader` or
`WebSocket` classes would cause a deadlock, since those classes would attempt
to resolve the ElectrumX server's hostname through the same DNS resolver that
called us.

---

## Known Limitations

> **This is an untested port.** No Chromium source checkout has been used to
> compile or test this code. The implementation is structurally sound (ported
> 1:1 from working Firefox code), but integration issues should be expected.

- **No compilation against real Chromium tree** — the code follows Chromium
  conventions and APIs but has not been compiled.
- **No unit tests** — the Firefox implementation was tested via live `.bit`
  domain resolution; equivalent tests are not yet written for Chromium.
- **No `chrome://namecoin` settings page** — configuration is via prefs only;
  a WebUI page for managing ElectrumX servers is not implemented.
- **Placeholder patches** — the `patches/` directory contains documentation
  stubs showing integration points, not real `git format-patch` output.
- **Single-threaded ElectrumX calls** — `ResolveSync()` blocks the calling
  thread. In Firefox this was acceptable on the DNS resolution thread; in
  Chromium it may need async adaptation.
- **No DoH/ECH integration** — DNS-over-HTTPS and Encrypted Client Hello are
  not considered for `.bit` domains.
- **POSIX sockets only** — the raw socket transport won't compile on Windows
  without `#ifdef` adaptation for Winsock.

---

## Credits

This project is a port of **gecko-namecoin**, the Firefox implementation of
native Namecoin `.bit` DNS resolution and DANE-TLSA certificate validation.

- Original Firefox implementation: [gecko-namecoin](https://github.com/nicetash/nicetash.github.io)
- Namecoin project: https://www.namecoin.org/
- ElectrumX protocol: https://electrumx.readthedocs.io/
- DANE-TLSA: [RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698)
- Namecoin certificate tools: [ncgencert](https://github.com/namecoin/ncgencert),
  [safetlsa](https://github.com/nicetash), [ncp11](https://github.com/nicetash)

---

## License

This code follows the Chromium project's BSD-style license. See individual
file headers for copyright notices.

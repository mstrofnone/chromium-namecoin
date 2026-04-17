# Patches — Chromium Integration Points

These are **documentation stubs** describing WHERE in the Chromium source tree
modifications are needed to wire up chromium-namecoin. The Namecoin code itself
lives entirely in its own directories and is self-contained; these patches are
the minimal touch points needed to connect it to Chromium's infrastructure.

## Patch List

| Patch | Purpose |
|-------|---------|
| `0001-add-bit-etld.patch` | Add "bit" to the effective TLD names list |
| `0002-wire-dns-hook.patch` | Install `NamecoinHostResolverProc` in network service |
| `0003-wire-tls-hook.patch` | Add DANE-TLSA override in `CertVerifyProc::Verify()` |
| `0004-add-feature-flag.patch` | (No patch needed — flag is self-contained) |
| `0005-register-prefs.patch` | Call `RegisterNamecoinPrefs()` in browser_prefs.cc |
| `0006-friend-host-resolver-proc.patch` | Friend declaration for private `SetDefault`/`GetDefault` access |
| `0007-unsafe-buffers-exemptions.patch` | Exempt Namecoin dirs from `-Wunsafe-buffer-usage` |
| `0008-build-gn-deps.patch` | Wire source_sets into `net/BUILD.gn` and `chrome/browser/BUILD.gn` |

## How to Apply

1. Copy the Namecoin source directories into the Chromium tree:
   - `net/dns/*` → `src/net/dns/namecoin/`
   - `net/cert/*` → `src/net/cert/namecoin/`
   - `net/base/*` → `src/net/base/namecoin/`
   - `chrome/browser/*` → `src/chrome/browser/namecoin/`

2. Apply each patch by editing the indicated files (see patch files for details).

3. Run `gn gen out/Default` to regenerate build files.

## Recommended args.gn

```
is_debug = false
symbol_level = 1
blink_symbol_level = 0
is_component_build = true
target_cpu = "arm64"
cc_wrapper = "sccache"
use_lld = true
v8_symbol_level = 0
```

## Notes

- Tested against Chromium trunk (149.0.7797.0) on macOS arm64, April 2026.
- Patch 0006 triggers a large cascade rebuild (~57k files) because
  `host_resolver_proc.h` is widely included. Use sccache.
- In component builds, Namecoin headers that are used across dylib boundaries
  must have `NET_EXPORT` on their declarations (already applied in the source).

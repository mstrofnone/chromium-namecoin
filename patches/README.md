# Patches — Integration Points

These are **documentation stubs**, not real `git format-patch` output. Each
file describes WHERE in the Chromium source tree a modification is needed to
wire up the chromium-namecoin overlay.

The chromium-namecoin code lives entirely in its own directory
(`chromium-namecoin/`) and is self-contained. These patches are the minimal
touch points needed to connect it to Chromium's existing infrastructure.

## Patch List

| Patch | Purpose |
|-------|---------|
| `0001-add-bit-etld.patch` | Add "bit" to the effective TLD names list |
| `0002-wire-dns-hook.patch` | Install `NamecoinHostResolverProc` as the system resolver |
| `0003-wire-tls-hook.patch` | Wrap the system `CertVerifyProc` with `NamecoinCertVerifyProc` |
| `0004-add-feature-flag.patch` | Register the `kNamecoin` feature flag |
| `0005-register-prefs.patch` | Call `RegisterNamecoinPrefs()` during browser startup |

## How to Apply

These stubs show the file, function, and change needed. Apply them manually
by editing the indicated files, or use them as a guide to generate real
patches against a specific Chromium commit.

For automated file copying, see `tools/build-patch-series.sh`.

## Notes

- These patches are based on Chromium's general architecture as of early 2026.
  Exact file paths and function signatures may vary by Chromium version.
- The BUILD.gn references assume the `chromium-namecoin/` directory is placed
  at the root of the Chromium `src/` tree.
- After applying patches, run `gn gen out/Default` to regenerate build files.

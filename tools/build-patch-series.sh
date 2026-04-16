#!/bin/bash
# build-patch-series.sh — Install chromium-namecoin into a Chromium source tree
#
# Usage:
#   ./tools/build-patch-series.sh /path/to/chromium/src
#
# This script:
#   1. Copies all chromium-namecoin source files into the Chromium tree
#   2. Prints instructions for the manual integration patches needed
#
# It does NOT modify any existing Chromium files — that requires the manual
# patches documented in patches/*.patch.

set -euo pipefail

# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------

if [ $# -lt 1 ]; then
    echo "Usage: $0 <chromium-src-dir>"
    echo ""
    echo "  <chromium-src-dir>  Path to Chromium's src/ directory"
    echo "                      (the one containing chrome/, net/, base/, etc.)"
    echo ""
    echo "Example:"
    echo "  $0 ~/chromium/src"
    exit 1
fi

CHROMIUM_SRC="$1"

# Validate the target directory looks like a Chromium checkout
if [ ! -d "$CHROMIUM_SRC/net" ] || [ ! -d "$CHROMIUM_SRC/chrome" ]; then
    echo "ERROR: $CHROMIUM_SRC does not look like a Chromium src/ directory."
    echo "Expected to find net/ and chrome/ subdirectories."
    exit 1
fi

# Find our own directory (where this script lives)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "============================================================"
echo "chromium-namecoin installer"
echo "============================================================"
echo ""
echo "Source:  $PROJECT_DIR"
echo "Target:  $CHROMIUM_SRC/chromium-namecoin/"
echo ""

# ---------------------------------------------------------------------------
# Step 1: Copy overlay files
# ---------------------------------------------------------------------------

echo "Step 1: Copying chromium-namecoin files..."
echo ""

TARGET_DIR="$CHROMIUM_SRC/chromium-namecoin"
mkdir -p "$TARGET_DIR"

# List of all directories to create
DIRS=(
    "chrome/browser"
    "net/base"
    "net/cert"
    "net/dns"
)

for dir in "${DIRS[@]}"; do
    mkdir -p "$TARGET_DIR/$dir"
done

# List of all files to copy
FILES=(
    "BUILD.gn"
    "README.md"
    "NAMECOIN.md"
    "chrome/browser/namecoin_pref_names.h"
    "chrome/browser/namecoin_prefs_register.cc"
    "chrome/browser/namecoin_prefs_register.h"
    "net/base/namecoin_etld_note.txt"
    "net/base/namecoin_features.cc"
    "net/base/namecoin_features.h"
    "net/base/net_error_list_namecoin.h"
    "net/cert/BUILD.gn"
    "net/cert/namecoin_cert_verify_proc.cc"
    "net/cert/namecoin_cert_verify_proc.h"
    "net/dns/BUILD.gn"
    "net/dns/namecoin_dane_validator.cc"
    "net/dns/namecoin_dane_validator.h"
    "net/dns/namecoin_errors.h"
    "net/dns/namecoin_host_resolver_proc.cc"
    "net/dns/namecoin_host_resolver_proc.h"
    "net/dns/namecoin_resolver.cc"
    "net/dns/namecoin_resolver.h"
    "net/dns/namecoin_sig_verify.cc"
    "net/dns/namecoin_sig_verify.h"
)

COPIED=0
for file in "${FILES[@]}"; do
    src="$PROJECT_DIR/$file"
    dst="$TARGET_DIR/$file"
    if [ -f "$src" ]; then
        cp "$src" "$dst"
        echo "  ✓ $file"
        COPIED=$((COPIED + 1))
    else
        echo "  ✗ $file (NOT FOUND — skipping)"
    fi
done

echo ""
echo "Copied $COPIED files to $TARGET_DIR/"
echo ""

# ---------------------------------------------------------------------------
# Step 2: Print manual patch instructions
# ---------------------------------------------------------------------------

echo "============================================================"
echo "Step 2: Manual integration patches required"
echo "============================================================"
echo ""
echo "The following changes must be made to Chromium source files."
echo "See patches/ directory for detailed pseudo-diffs."
echo ""
echo "  1. ADD 'bit' TO eTLD NAMES LIST"
echo "     File: net/base/registry_controlled_domains/effective_tld_names.gperf"
echo "     Action: Add 'bit' in alphabetical position"
echo "     Details: patches/0001-add-bit-etld.patch"
echo ""
echo "  2. INSTALL DNS HOOK"
echo "     File: net/dns/host_resolver_manager.cc (or equivalent)"
echo "     Action: Call namecoin::InstallNamecoinHostResolverProc()"
echo "     Gate: base::FeatureList::IsEnabled(net::features::kNamecoin)"
echo "     Details: patches/0002-wire-dns-hook.patch"
echo ""
echo "  3. INSTALL TLS HOOK"
echo "     File: services/cert_verifier/cert_verifier_creation.cc (or equivalent)"
echo "     Action: Wrap CertVerifyProc with NamecoinCertVerifyProc"
echo "     Gate: base::FeatureList::IsEnabled(net::features::kNamecoin)"
echo "     Details: patches/0003-wire-tls-hook.patch"
echo ""
echo "  4. REGISTER FEATURE FLAG (optional, for chrome://flags)"
echo "     File: chrome/browser/about_flags.cc"
echo "     Action: Add kNamecoin entry to kFeatureEntries[]"
echo "     Details: patches/0004-add-feature-flag.patch"
echo ""
echo "  5. REGISTER PREFERENCES"
echo "     File: chrome/browser/prefs/browser_prefs.cc"
echo "     Action: Call namecoin::RegisterNamecoinPrefs(registry)"
echo "     Details: patches/0005-register-prefs.patch"
echo ""
echo "============================================================"
echo "Step 3: Build"
echo "============================================================"
echo ""
echo "  cd $CHROMIUM_SRC"
echo "  gn gen out/Default"
echo "  autoninja -C out/Default chrome"
echo ""
echo "  # Run with Namecoin enabled:"
echo "  out/Default/chrome --enable-features=Namecoin"
echo ""
echo "Done."

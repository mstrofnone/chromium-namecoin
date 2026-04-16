// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// Chromium port of gecko-namecoin NmcDaneValidator
// Reference: /Users/m/mozilla-central/netwerk/dns/NmcDaneValidator.{h,cc}

#ifndef CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_DANE_VALIDATOR_H_
#define CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_DANE_VALIDATOR_H_

/**
 * NmcDaneValidator — DANE-TLSA validation for Namecoin .bit domains
 *
 * Validates TLS certificates against DANE/TLSA records stored in the
 * Namecoin blockchain, per RFC 6698 and the Namecoin d/ namespace spec.
 *
 * Phase 2 component — consumes NamecoinTLSARecord data populated by
 * NamecoinResolver (Phase 1) and validates server certificates during
 * the TLS handshake.
 *
 * Three validation methods in priority order:
 *   Method 1 (DANE hash): TLSA records exist → match cert hash/SPKI
 *     - Also checks AIA URL-embedded SPKI for DANE-TA
 *     - Also checks stapled SPKI in issuer serialNumber for DANE-TA
 *     - HARD FAIL if TLSA records exist but none match
 *   Method 2 (ncgencert sig): No TLSA, ownerAddress known → verify
 *     stapled Namecoin signature in cert issuer serialNumber
 *   Method 3 (dehydrated cert): No TLSA, no sig → match dehydrated
 *     cert SPKI from blockchain d8 entries
 *
 * Reference:
 *   RFC 6698 — The DNS-Based Authentication of Named Entities (DANE)
 *   Namecoin safetlsa / ncp11 (Go reference implementations)
 */

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "third_party/boringssl/src/include/openssl/x509.h"

// Forward declarations
namespace namecoin {
struct NamecoinNameValue;
struct NamecoinTLSARecord;
}  // namespace namecoin

namespace namecoin {

// ---------------------------------------------------------------------------
// Validation result enum
// ---------------------------------------------------------------------------

enum NmcDaneResult : uint8_t {
  // At least one TLSA record matched. Connection allowed.
  NMC_DANE_OK = 0,

  // No TLSA records found for this domain/port, no sig, no d8 match.
  // Caller should proceed with normal certificate error path.
  NMC_DANE_NO_RECORD = 1,

  // TLSA records exist but none matched, or signature verification failed.
  // HARD FAIL — the certificate MUST be rejected. No click-through.
  NMC_DANE_FAIL = 2,
};

// ---------------------------------------------------------------------------
// Main validation entry point
// ---------------------------------------------------------------------------

/**
 * Validate a server certificate against DANE-TLSA records from the
 * Namecoin blockchain.
 *
 * @param nameValue     Parsed Namecoin name value (contains tls array and map)
 * @param cert          Server (end-entity) certificate
 * @param certChain     Full certificate chain (may be null for EE-only checks)
 * @param host          Hostname being connected to (e.g. "example.bit")
 * @param port          TCP port (usually 443)
 * @param ownerAddress  Namecoin address that owns the domain (for Method 2)
 * @returns NmcDaneResult
 */
NmcDaneResult NmcValidateDane(const NamecoinNameValue& nameValue,
                               X509* cert,
                               STACK_OF(X509)* certChain,
                               const std::string& host,
                               int port,
                               const std::string& ownerAddress = "");

// ---------------------------------------------------------------------------
// TLSA record lookup
// ---------------------------------------------------------------------------

/**
 * Get the TLSA records applicable for a given port.
 * Checks for port-specific records before falling back to the top-level
 * tls array.
 */
std::vector<NamecoinTLSARecord> GetTlsaForPort(
    const NamecoinNameValue& nameValue,
    int port);

// ---------------------------------------------------------------------------
// Helpers (exposed for testing)
// ---------------------------------------------------------------------------

/**
 * Extract cert data based on TLSA selector field.
 * @param selector  0 = full DER certificate, 1 = SubjectPublicKeyInfo DER
 */
std::vector<uint8_t> NmcDaneExtractCertData(X509* cert, int selector);

/**
 * Compute a DANE matching hash.
 * @param matchType  0 = exact (no hash), 1 = SHA-256, 2 = SHA-512
 */
std::vector<uint8_t> NmcDaneComputeMatch(const std::vector<uint8_t>& data,
                                          int matchType);

/**
 * Compute SHA-256 fingerprint of a DER-encoded certificate (hex string).
 * Used for cache key generation.
 */
std::string NmcDaneCertFingerprint(X509* cert);

/**
 * Extract stapled SPKI and signatures from a cert's ISSUER serialNumber.
 * Returns (pubkeyB64, sigs_json_substring). Both empty if not found.
 *
 * The issuer serialNumber AVA may contain:
 *   {"pubb64":"<url-safe-base64-SPKI>","sigs":{"<addr>":"<sig>",...}}
 */
std::pair<std::string, std::string> NmcDaneExtractStapledSpki(X509* cert);

}  // namespace namecoin

#endif  // CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_DANE_VALIDATOR_H_

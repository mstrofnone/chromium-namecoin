// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// Chromium port of gecko-namecoin nsNamecoinResolver
// Reference: /Users/m/mozilla-central/netwerk/dns/nsNamecoinResolver.{h,cc}

#ifndef NET_DNS_NAMECOIN_NAMECOIN_RESOLVER_H_
#define NET_DNS_NAMECOIN_NAMECOIN_RESOLVER_H_

/**
 * NamecoinResolver — Native Namecoin (.bit) domain resolver for Chromium
 *
 * Resolves .bit domain names by querying the Namecoin blockchain via the
 * ElectrumX JSON-RPC-over-WebSocket protocol.
 *
 * Architecture:
 *   HostResolver::Resolve()
 *     └─ if TLD == "bit"
 *          └─ NamecoinResolver::ResolveSync(host)
 *               ├─ ComputeScripthash (OP_NAME_UPDATE index script + SHA-256)
 *               ├─ WebSocket → ElectrumX: scripthash.get_history
 *               ├─ WebSocket → ElectrumX: transaction.get (verbose)
 *               ├─ Decode NAME_UPDATE output → JSON value
 *               ├─ Parse ip/ip6/map/alias/ns/translate fields
 *               └─ Return addresses + NamecoinNameValue
 *
 * Transport: POSIX raw sockets with manual WebSocket (RFC 6455) framing.
 *            NOT Chromium's net stack (avoids DNS-thread deadlock).
 *
 * Controlled by:
 *   --namecoin-enabled
 *   --namecoin-electrumx-servers (comma-separated ws:// URLs)
 *   --namecoin-cache-ttl (seconds, default 3600)
 *   --namecoin-max-alias-hops (default 5)
 *   --namecoin-timeout-ms (default 10000)
 */

#include <cstdint>
#include <string>
#include <vector>

namespace namecoin {

// ---------------------------------------------------------------------------
// Parsed Namecoin name value (d/ namespace JSON)
// ---------------------------------------------------------------------------

struct NamecoinTLSARecord {
  NamecoinTLSARecord();
  ~NamecoinTLSARecord();
  NamecoinTLSARecord(const NamecoinTLSARecord&);
  NamecoinTLSARecord& operator=(const NamecoinTLSARecord&);
  NamecoinTLSARecord(NamecoinTLSARecord&&);
  NamecoinTLSARecord& operator=(NamecoinTLSARecord&&);

  int usage = 0;        // 2=DANE-TA, 3=DANE-EE
  int selector = 0;     // 0=full cert, 1=SPKI
  int matchType = 0;    // 0=exact, 1=SHA-256, 2=SHA-512
  std::vector<uint8_t> data;  // raw cert/hash bytes (decoded from hex or b64)
};

// Dehydrated certificate (IFA-0003 d8 format) stored in blockchain tls array.
struct NmcDehydratedCert {
  std::string pubkeyB64;      // base64 PKIX public key (SPKI DER)
  int64_t notBeforeScaled = 0;  // Unix seconds / 300
  int64_t notAfterScaled = 0;   // Unix seconds / 300
  int sigAlgo = 0;             // 10 = ECDSAWithSHA256
  std::string sigB64;         // base64 signature
};

struct NamecoinNameValue {
  NamecoinNameValue();
  ~NamecoinNameValue();
  NamecoinNameValue(const NamecoinNameValue&);
  NamecoinNameValue& operator=(const NamecoinNameValue&);
  NamecoinNameValue(NamecoinNameValue&&);
  NamecoinNameValue& operator=(NamecoinNameValue&&);

  std::string ip;                              // IPv4 (A record)
  std::vector<std::string> ip6;                // IPv6 (AAAA records)
  std::vector<std::string> ns;                 // NS delegation targets
  std::vector<NamecoinTLSARecord> tls;         // DANE-TLSA records
  std::vector<NmcDehydratedCert> dehydratedCerts;  // d8 format entries
  std::string alias;                           // CNAME-like, follow chain
  std::string translate;                       // Map to standard domain
  std::string tor;                             // .onion address
  bool hasMap = false;
};

// ---------------------------------------------------------------------------
// Resolution result
// ---------------------------------------------------------------------------

struct NamecoinResolveResult {
  NamecoinResolveResult();
  ~NamecoinResolveResult();
  NamecoinResolveResult(const NamecoinResolveResult&);
  NamecoinResolveResult& operator=(const NamecoinResolveResult&);
  NamecoinResolveResult(NamecoinResolveResult&&);
  NamecoinResolveResult& operator=(NamecoinResolveResult&&);

  bool resolved = false;
  bool expired = false;
  std::vector<std::string> addresses;  // resolved A/AAAA as strings

  NamecoinNameValue nameValue;
  std::string ownerAddress;  // Namecoin P2PKH/P2SH base58check

  uint32_t blockHeight = 0;
  uint32_t updateHeight = 0;
  std::string txHash;
  std::string error;

  uint32_t ttlSeconds = 3600;
};

// ---------------------------------------------------------------------------
// NamecoinResolver — singleton, thread-safe
// ---------------------------------------------------------------------------

class NamecoinResolver {
 public:
  // Get the global singleton instance (created on first call).
  static NamecoinResolver* GetInstance();

  // Initialize with configuration. Call once at startup.
  // |servers| is a comma-separated list of ws:// ElectrumX URLs.
  void Init(const std::string& servers,
            uint32_t cache_ttl_seconds = 3600,
            uint32_t max_alias_hops = 5,
            uint32_t timeout_ms = 10000);

  // Synchronous resolve (blocks calling thread).
  // Returns NMC_OK on success; an NMC_ERR_* code on failure.
  int ResolveSync(const std::string& hostname,
                  NamecoinResolveResult& result);

  // Returns true if hostname ends with ".bit" (case-insensitive).
  static bool IsNamecoinHost(const std::string& hostname);

  // ---- Static helpers (exposed for testing) --------------------------------

  // Compute the ElectrumX scripthash for a Namecoin name (e.g. "d/example").
  // Returns the reversed SHA-256 hex string, or empty on failure.
  static std::string ComputeScripthash(const std::string& name);

  // Decode a NAME_UPDATE output script (hex) → (name, value).
  static bool DecodeNameScript(const std::string& script_hex,
                               std::string& out_name,
                               std::string& out_value);

  // Decode a NAME_UPDATE output script → (name, value, ownerAddress).
  static bool DecodeNameScriptWithAddress(const std::string& script_hex,
                                          std::string& out_name,
                                          std::string& out_value,
                                          std::string& out_address);

  // Parse the Namecoin d/ name value JSON into a NamecoinNameValue struct.
  static int ParseNameValue(const std::string& value_json,
                            const std::string& hostname,
                            NamecoinNameValue& result);

  // ---- Global name-value cache (for DANE hook-in) -------------------------

  // Store a resolved name value for later retrieval (e.g. by TLS verifier).
  static void StoreNameValue(const std::string& hostname,
                             const NamecoinNameValue& value,
                             const std::string& owner_address);

  // Retrieve a stored name value. Returns true if found.
  static bool GetStoredNameValue(const std::string& hostname,
                                 NamecoinNameValue& out_value,
                                 std::string& out_owner);

 private:
  NamecoinResolver();
  ~NamecoinResolver();

  // Forbid copy/move.
  NamecoinResolver(const NamecoinResolver&) = delete;
  NamecoinResolver& operator=(const NamecoinResolver&) = delete;

  // Internal resolution pipeline (blocking, runs on caller's thread).
  int ResolveInternal(const std::string& hostname,
                      NamecoinResolveResult& result);

  // Alias chain resolution (max hops controlled by config).
  int ResolveAlias(const std::string& alias,
                   NamecoinNameValue& result,
                   int hops_remaining);

  // ElectrumX JSON-RPC helpers (POSIX sockets + WebSocket framing).
  // Returns NMC_OK on success, negative error on failure.
  // |result_json| receives the raw "result" field from JSON-RPC response.
  int ElectrumXRequest(const std::string& server,
                       const std::string& method,
                       const std::string& params_json,
                       std::string& result_json);

  // Try servers in order until one succeeds.
  int ElectrumXRequestAny(const std::string& method,
                          const std::string& params_json,
                          std::string& result_json,
                          std::string& used_server);

  // Get current blockchain height via headers.subscribe.
  int GetCurrentBlockHeight(uint32_t& height);

  // Configuration (set by Init, read-only after that).
  std::vector<std::string> servers_;
  uint32_t cache_ttl_seconds_ = 3600;
  uint32_t max_alias_hops_ = 5;
  uint32_t timeout_ms_ = 10000;
  bool initialized_ = false;
};

}  // namespace namecoin

#endif  // NET_DNS_NAMECOIN_NAMECOIN_RESOLVER_H_

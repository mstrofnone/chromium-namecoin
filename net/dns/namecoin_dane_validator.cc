#pragma allow_unsafe_buffers
// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// Chromium port of gecko-namecoin NmcDaneValidator
// Reference: /Users/m/mozilla-central/netwerk/dns/NmcDaneValidator.{h,cc}

#include "net/dns/namecoin/namecoin_dane_validator.h"
#include "net/dns/namecoin/namecoin_resolver.h"
#include "net/dns/namecoin/namecoin_sig_verify.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/base64.h"
#include "base/json/json_reader.h"
#include "base/logging.h"
#include "base/no_destructor.h"
#include "base/synchronization/lock.h"
#include "base/time/time.h"
#include "base/values.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/sha.h"
#include "third_party/boringssl/src/include/openssl/x509.h"
#include "third_party/boringssl/src/include/openssl/x509v3.h"

namespace namecoin {

// ---------------------------------------------------------------------------
// Hex utilities
// ---------------------------------------------------------------------------

namespace {

const char kHexChars[] = "0123456789abcdef";

std::string HexEncode(const uint8_t* data, size_t len) {
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    out.push_back(kHexChars[(data[i] >> 4) & 0xf]);
    out.push_back(kHexChars[data[i] & 0xf]);
  }
  return out;
}

[[maybe_unused]] bool HexDecode(const std::vector<uint8_t>& hex_data,
               std::vector<uint8_t>& out) {
  // Interpret hex_data as ASCII hex characters.
  if (hex_data.size() % 2 != 0) return false;
  out.resize(hex_data.size() / 2);
  for (size_t i = 0; i < out.size(); i++) {
    auto fromHex = [](uint8_t c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    int hi = fromHex(hex_data[i * 2]);
    int lo = fromHex(hex_data[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

[[maybe_unused]] bool HexDecodeString(const std::string& hex, std::vector<uint8_t>& out) {
  if (hex.size() % 2 != 0) return false;
  out.resize(hex.size() / 2);
  for (size_t i = 0; i < out.size(); i++) {
    auto fromHex = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    int hi = fromHex(hex[i * 2]);
    int lo = fromHex(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

// Convert URL-safe base64 to standard base64.
std::string NormalizeBase64(const std::string& input) {
  std::string out = input;
  for (char& c : out) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (out.size() % 4 != 0) {
    out.push_back('=');
  }
  return out;
}

// Convert standard base64 to URL-safe base64 (no padding).
std::string ToUrlSafeBase64(const std::string& input) {
  std::string out = input;
  for (char& c : out) {
    if (c == '+') c = '-';
    else if (c == '/') c = '_';
  }
  // Strip trailing '=' padding.
  while (!out.empty() && out.back() == '=') {
    out.pop_back();
  }
  return out;
}

// Decode a TLSA record's data field (stored as raw bytes that may be
// hex-encoded ASCII, or raw binary). The NamecoinTLSARecord::data is
// already decoded to raw bytes by the resolver, so return as-is.
const std::vector<uint8_t>& RecordDataBytes(const NamecoinTLSARecord& rec) {
  return rec.data;
}

}  // anonymous namespace

// ---------------------------------------------------------------------------
// DANE validation cache
// ---------------------------------------------------------------------------

namespace {

struct DaneCacheEntry {
  NmcDaneResult result;
  base::TimeTicks expiry;
};

// Global DANE validation cache. Thread-safe via internal lock.
class DaneCache {
 public:
  static DaneCache& GetInstance() {
    static base::NoDestructor<DaneCache> instance;
    return *instance;
  }

  std::optional<NmcDaneResult> Lookup(const std::string& key) {
    base::AutoLock lock(lock_);
    auto it = entries_.find(key);
    if (it == entries_.end()) return std::nullopt;
    if (base::TimeTicks::Now() > it->second.expiry) {
      entries_.erase(it);
      DVLOG(1) << "DaneCache: expired entry for " << key;
      return std::nullopt;
    }
    DVLOG(1) << "DaneCache: hit for " << key << " → "
             << static_cast<int>(it->second.result);
    return it->second.result;
  }

  void Put(const std::string& key, NmcDaneResult result,
           uint32_t ttl_seconds) {
    base::AutoLock lock(lock_);
    DaneCacheEntry entry;
    entry.result = result;
    entry.expiry = base::TimeTicks::Now() +
                   base::Seconds(static_cast<int64_t>(ttl_seconds));
    entries_[key] = entry;
    DVLOG(1) << "DaneCache: stored " << key << " → "
             << static_cast<int>(result) << " (ttl=" << ttl_seconds << "s)";
  }

  void InvalidateDomain(const std::string& domain) {
    base::AutoLock lock(lock_);
    std::vector<std::string> to_remove;
    for (const auto& [key, _] : entries_) {
      if (key.size() > domain.size() &&
          key.compare(0, domain.size(), domain) == 0 &&
          key[domain.size()] == ':') {
        to_remove.push_back(key);
      }
    }
    for (const auto& key : to_remove) {
      entries_.erase(key);
    }
    DVLOG(1) << "DaneCache: invalidated " << to_remove.size()
             << " entries for " << domain;
  }

  void EvictExpired() {
    base::AutoLock lock(lock_);
    auto now = base::TimeTicks::Now();
    for (auto it = entries_.begin(); it != entries_.end();) {
      if (now > it->second.expiry) {
        it = entries_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void Clear() {
    base::AutoLock lock(lock_);
    entries_.clear();
  }

  DaneCache() = default;

 private:
  base::Lock lock_;
  std::unordered_map<std::string, DaneCacheEntry> entries_;
};

}  // anonymous namespace

// ---------------------------------------------------------------------------
// NmcDaneExtractCertData
// ---------------------------------------------------------------------------

std::vector<uint8_t> NmcDaneExtractCertData(X509* cert, int selector) {
  std::vector<uint8_t> output;
  if (!cert) {
    LOG(ERROR) << "NmcDaneExtractCertData: null certificate";
    return output;
  }

  switch (selector) {
    case 0: {
      // Selector 0: Full DER-encoded certificate.
      uint8_t* der_ptr = nullptr;
      int der_len = i2d_X509(cert, &der_ptr);
      if (der_len <= 0 || !der_ptr) {
        LOG(ERROR) << "NmcDaneExtractCertData: i2d_X509 failed";
        return output;
      }
      output.assign(der_ptr, der_ptr + der_len);
      OPENSSL_free(der_ptr);
      DVLOG(1) << "NmcDaneExtractCertData: selector=0 (full DER), "
               << output.size() << " bytes";
      return output;
    }

    case 1: {
      // Selector 1: DER-encoded SubjectPublicKeyInfo.
      X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(cert);
      if (!pubkey) {
        LOG(ERROR) << "NmcDaneExtractCertData: X509_get_X509_PUBKEY failed";
        return output;
      }
      uint8_t* der_ptr = nullptr;
      int der_len = i2d_X509_PUBKEY(pubkey, &der_ptr);
      if (der_len <= 0 || !der_ptr) {
        LOG(ERROR) << "NmcDaneExtractCertData: i2d_X509_PUBKEY failed";
        return output;
      }
      output.assign(der_ptr, der_ptr + der_len);
      OPENSSL_free(der_ptr);
      DVLOG(1) << "NmcDaneExtractCertData: selector=1 (SPKI), "
               << output.size() << " bytes";
      return output;
    }

    default:
      LOG(ERROR) << "NmcDaneExtractCertData: unknown selector " << selector;
      return output;
  }
}

// ---------------------------------------------------------------------------
// NmcDaneComputeMatch
// ---------------------------------------------------------------------------

std::vector<uint8_t> NmcDaneComputeMatch(const std::vector<uint8_t>& data,
                                          int matchType) {
  switch (matchType) {
    case 0: {
      // MatchingType 0: Exact — return data as-is.
      DVLOG(1) << "NmcDaneComputeMatch: matchType=0 (exact), "
               << data.size() << " bytes";
      return data;
    }

    case 1: {
      // MatchingType 1: SHA-256 hash.
      std::vector<uint8_t> hash(SHA256_DIGEST_LENGTH);
      SHA256(data.data(), data.size(), hash.data());
      DVLOG(1) << "NmcDaneComputeMatch: matchType=1 (SHA-256), input="
               << data.size() << " bytes";
      return hash;
    }

    case 2: {
      // MatchingType 2: SHA-512 hash.
      std::vector<uint8_t> hash(SHA512_DIGEST_LENGTH);
      SHA512(data.data(), data.size(), hash.data());
      DVLOG(1) << "NmcDaneComputeMatch: matchType=2 (SHA-512), input="
               << data.size() << " bytes";
      return hash;
    }

    default:
      LOG(ERROR) << "NmcDaneComputeMatch: unknown matchType " << matchType;
      return {};
  }
}

// ---------------------------------------------------------------------------
// NmcDaneCertFingerprint
// ---------------------------------------------------------------------------

std::string NmcDaneCertFingerprint(X509* cert) {
  if (!cert) return "";

  uint8_t* der_ptr = nullptr;
  int der_len = i2d_X509(cert, &der_ptr);
  if (der_len <= 0 || !der_ptr) return "";

  uint8_t hash[SHA256_DIGEST_LENGTH];
  SHA256(der_ptr, static_cast<size_t>(der_len), hash);
  OPENSSL_free(der_ptr);

  return HexEncode(hash, SHA256_DIGEST_LENGTH);
}

// ---------------------------------------------------------------------------
// NmcDaneExtractStapledSpki
// ---------------------------------------------------------------------------

std::pair<std::string, std::string> NmcDaneExtractStapledSpki(X509* cert) {
  if (!cert) return {"", ""};

  // Read from the cert's ISSUER serialNumber AVA (NOT the cert's own
  // serial number integer). The Namecoin x--nmc AIA scheme encodes
  // the root CA's SPKI + sigs in the issuer DN's serialNumber attribute.
  //
  // Chain cert (intermediate CA) structure:
  //   Subject: CN=<domain> Domain CA, serialNumber=Namecoin TLS Certificate
  //   Issuer:  CN=<domain> Domain AIA Parent CA,
  //            serialNumber=<JSON with pubb64 and sigs>
  X509_NAME* issuer_name = X509_get_issuer_name(cert);
  if (!issuer_name) {
    DVLOG(1) << "NmcDaneExtractStapledSpki: no issuer name";
    return {"", ""};
  }

  // Extract serialNumber (OID 2.5.4.5 = NID_serialNumber) from issuer DN.
  // The serialNumber AVA can be long (contains JSON), so use a large buffer.
  char buf[4096] = {0};
  int len = X509_NAME_get_text_by_NID(issuer_name, NID_serialNumber,
                                       buf, sizeof(buf));
  if (len <= 0) {
    DVLOG(1) << "NmcDaneExtractStapledSpki: no serialNumber in issuer DN";
    return {"", ""};
  }

  std::string serial_str(buf, static_cast<size_t>(len));
  DVLOG(1) << "NmcDaneExtractStapledSpki: issuer serialNumber = '"
           << serial_str << "'";

  // Look for pubb64 JSON field.
  static const char kPubb64Key[] = "\"pubb64\":\"";
  auto pubb64_pos = serial_str.find(kPubb64Key);
  if (pubb64_pos == std::string::npos) {
    DVLOG(1) << "NmcDaneExtractStapledSpki: no pubb64 in serialNumber";
    return {"", ""};
  }

  size_t value_start = pubb64_pos + strlen(kPubb64Key);
  auto value_end = serial_str.find('"', value_start);
  if (value_end == std::string::npos) {
    DVLOG(1) << "NmcDaneExtractStapledSpki: unterminated pubb64 value";
    return {"", ""};
  }

  std::string pubb64 = serial_str.substr(value_start, value_end - value_start);

  // Extract the sigs object substring.
  // Look for "sigs":{ and extract everything up to the matching }.
  static const char kSigsKey[] = "\"sigs\":{";
  auto sigs_pos = serial_str.find(kSigsKey);
  std::string sigs_json;
  if (sigs_pos != std::string::npos) {
    size_t brace_start = sigs_pos + strlen(kSigsKey) - 1;  // points to '{'
    // Find matching closing brace (simple: no nested braces expected in sigs).
    int depth = 0;
    size_t brace_end = brace_start;
    for (size_t i = brace_start; i < serial_str.size(); i++) {
      if (serial_str[i] == '{') depth++;
      else if (serial_str[i] == '}') {
        depth--;
        if (depth == 0) {
          brace_end = i;
          break;
        }
      }
    }
    if (brace_end > brace_start) {
      sigs_json = serial_str.substr(brace_start,
                                     brace_end - brace_start + 1);
    }
  }

  DVLOG(1) << "NmcDaneExtractStapledSpki: pubb64=" << pubb64
           << " sigs_json=" << sigs_json;
  return {pubb64, sigs_json};
}

// ---------------------------------------------------------------------------
// GetTlsaForPort
// ---------------------------------------------------------------------------

std::vector<NamecoinTLSARecord> GetTlsaForPort(
    const NamecoinNameValue& nameValue,
    int port) {
  // TODO: Support port-specific records from map._tcp._<port>.tls
  // For now, use the top-level tls array (the resolver already copies
  // map-level tls records during subdomain traversal for the common case).

  std::vector<NamecoinTLSARecord> records;
  for (const auto& rec : nameValue.tls) {
    // Only usage 2 (DANE-TA) and 3 (DANE-EE) are supported.
    if (rec.usage != 2 && rec.usage != 3) {
      DVLOG(1) << "GetTlsaForPort: skipping unsupported usage=" << rec.usage;
      continue;
    }
    if (rec.selector > 1) {
      DVLOG(1) << "GetTlsaForPort: skipping unsupported selector="
               << rec.selector;
      continue;
    }
    if (rec.matchType > 2) {
      DVLOG(1) << "GetTlsaForPort: skipping unsupported matchType="
               << rec.matchType;
      continue;
    }
    records.push_back(rec);
  }

  DVLOG(1) << "GetTlsaForPort: " << records.size()
           << " valid TLSA records for port " << port;
  return records;
}

// ---------------------------------------------------------------------------
// Internal: match a single TLSA record against a certificate
// ---------------------------------------------------------------------------

namespace {

bool MatchSingleRecord(const NamecoinTLSARecord& record, X509* cert) {
  // Step 1: Extract cert data based on selector.
  auto cert_data = NmcDaneExtractCertData(cert, record.selector);
  if (cert_data.empty()) {
    LOG(ERROR) << "MatchSingleRecord: failed to extract cert data (selector="
               << record.selector << ")";
    return false;
  }

  // Step 2: Compute match based on matchingType.
  auto computed = NmcDaneComputeMatch(cert_data, record.matchType);
  if (computed.empty() && record.matchType != 0) {
    LOG(ERROR) << "MatchSingleRecord: failed to compute match (matchType="
               << record.matchType << ")";
    return false;
  }

  // Step 3: Compare computed value with the TLSA record data.
  // The NamecoinTLSARecord::data is already decoded to raw bytes by the
  // resolver (from hex or base64 in the blockchain JSON).
  const auto& record_data = RecordDataBytes(record);

  if (computed.size() != record_data.size()) {
    DVLOG(1) << "MatchSingleRecord: length mismatch (computed="
             << computed.size() << ", record=" << record_data.size() << ")";
    return false;
  }

  // Constant-time comparison to prevent timing attacks.
  uint8_t diff = 0;
  for (size_t i = 0; i < computed.size(); i++) {
    diff |= computed[i] ^ record_data[i];
  }

  if (diff != 0) {
    DVLOG(1) << "MatchSingleRecord: data mismatch (usage=" << record.usage
             << ", sel=" << record.selector
             << ", match=" << record.matchType << ")";
    return false;
  }

  DVLOG(1) << "MatchSingleRecord: MATCH (usage=" << record.usage
           << ", sel=" << record.selector
           << ", match=" << record.matchType << ")";
  return true;
}

// Scan raw DER bytes for AIA URL pattern and extract the pub= parameter.
// Returns decoded SPKI bytes, or empty vector if not found.
std::vector<uint8_t> ExtractAiaSpki(X509* cert) {
  if (!cert) return {};

  uint8_t* der_ptr = nullptr;
  int der_len = i2d_X509(cert, &der_ptr);
  if (der_len <= 0 || !der_ptr) return {};

  static const char kAIAPrefix[] = "aia.x--nmc.bit/aia?";
  static const char kPubParam[] = "pub=";
  const size_t prefix_len = strlen(kAIAPrefix);
  const size_t param_len = strlen(kPubParam);

  // Scan for the AIA URL hostname.
  const uint8_t* data = der_ptr;
  size_t data_len = static_cast<size_t>(der_len);
  const uint8_t* found = nullptr;

  for (size_t i = 0; i + prefix_len <= data_len; i++) {
    if (memcmp(data + i, kAIAPrefix, prefix_len) == 0) {
      found = data + i;
      break;
    }
  }

  std::vector<uint8_t> result;
  if (found) {
    size_t remaining = data_len - (found - data);
    // Find pub= parameter.
    const uint8_t* pub_start = nullptr;
    for (size_t j = 0; j + param_len <= remaining; j++) {
      if (memcmp(found + j, kPubParam, param_len) == 0) {
        pub_start = found + j + param_len;
        break;
      }
    }

    if (pub_start) {
      // Read URL-safe base64 characters until a non-base64 char.
      const uint8_t* pub_end = pub_start;
      size_t max_len = remaining - (pub_start - found);
      while (static_cast<size_t>(pub_end - pub_start) < max_len) {
        char c = static_cast<char>(*pub_end);
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '=') {
          pub_end++;
        } else {
          break;
        }
      }

      if (pub_end > pub_start) {
        std::string pub_b64url(reinterpret_cast<const char*>(pub_start),
                               pub_end - pub_start);
        std::string pub_b64 = NormalizeBase64(pub_b64url);
        std::string decoded;
        if (base::Base64Decode(pub_b64, &decoded)) {
          result.assign(decoded.begin(), decoded.end());
          DVLOG(1) << "ExtractAiaSpki: extracted " << result.size()
                   << " bytes from AIA URL pub=";
        }
      }
    }
  }

  OPENSSL_free(der_ptr);
  return result;
}

// Decode SPKI bytes from a base64 pubkey string (handles URL-safe base64).
std::vector<uint8_t> DecodeSpkiFromB64(const std::string& pubb64) {
  std::string normalized = NormalizeBase64(pubb64);
  std::string decoded;
  if (!base::Base64Decode(normalized, &decoded)) {
    return {};
  }
  return std::vector<uint8_t>(decoded.begin(), decoded.end());
}

// Check if SPKI bytes match any DANE-TA (usage==2) record via SHA-256.
bool MatchSpkiAgainstDaneTa(const std::vector<uint8_t>& spki_bytes,
                             const std::vector<NamecoinTLSARecord>& records) {
  if (spki_bytes.empty()) return false;

  // SHA-256 the SPKI bytes.
  uint8_t hash[SHA256_DIGEST_LENGTH];
  SHA256(spki_bytes.data(), spki_bytes.size(), hash);

  for (const auto& rec : records) {
    if (rec.usage != 2) continue;

    const auto& record_data = RecordDataBytes(rec);

    // For matchType 1 (SHA-256), compare our SHA-256 hash directly.
    if (rec.matchType == 1 && record_data.size() == SHA256_DIGEST_LENGTH) {
      uint8_t diff = 0;
      for (size_t i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        diff |= hash[i] ^ record_data[i];
      }
      if (diff == 0) {
        DVLOG(1) << "MatchSpkiAgainstDaneTa: SHA-256 match → OK";
        return true;
      }
    }

    // For matchType 0 (exact), compare raw SPKI.
    if (rec.matchType == 0 &&
        record_data.size() == spki_bytes.size()) {
      uint8_t diff = 0;
      for (size_t i = 0; i < spki_bytes.size(); i++) {
        diff |= spki_bytes[i] ^ record_data[i];
      }
      if (diff == 0) {
        DVLOG(1) << "MatchSpkiAgainstDaneTa: exact SPKI match → OK";
        return true;
      }
    }

    // For matchType 2 (SHA-512), compute and compare.
    if (rec.matchType == 2 && record_data.size() == SHA512_DIGEST_LENGTH) {
      uint8_t hash512[SHA512_DIGEST_LENGTH];
      SHA512(spki_bytes.data(), spki_bytes.size(), hash512);
      uint8_t diff = 0;
      for (size_t i = 0; i < SHA512_DIGEST_LENGTH; i++) {
        diff |= hash512[i] ^ record_data[i];
      }
      if (diff == 0) {
        DVLOG(1) << "MatchSpkiAgainstDaneTa: SHA-512 match → OK";
        return true;
      }
    }
  }

  return false;
}

// Extract SPKI from a cert as standard base64 and URL-safe base64.
std::pair<std::string, std::string> CertSpkiBase64(X509* cert) {
  if (!cert) return {"", ""};

  X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(cert);
  if (!pubkey) return {"", ""};

  uint8_t* der_ptr = nullptr;
  int der_len = i2d_X509_PUBKEY(pubkey, &der_ptr);
  if (der_len <= 0 || !der_ptr) return {"", ""};

  std::string raw(reinterpret_cast<const char*>(der_ptr),
                  static_cast<size_t>(der_len));
  OPENSSL_free(der_ptr);

  std::string standard_b64 = base::Base64Encode(raw);
  std::string urlsafe_b64 = ToUrlSafeBase64(standard_b64);
  return {standard_b64, urlsafe_b64};
}

}  // anonymous namespace

// ---------------------------------------------------------------------------
// NmcValidateDane — Main entry point
// ---------------------------------------------------------------------------

NmcDaneResult NmcValidateDane(const NamecoinNameValue& nameValue,
                               X509* cert,
                               STACK_OF(X509)* certChain,
                               const std::string& host,
                               int port,
                               const std::string& ownerAddress) {
  DVLOG(1) << "NmcValidateDane: host=" << host << " port=" << port
           << " owner=" << ownerAddress;

  if (!cert) {
    LOG(ERROR) << "NmcValidateDane: null server certificate";
    return NMC_DANE_FAIL;
  }

  // Check cache first.
  std::string fingerprint = NmcDaneCertFingerprint(cert);
  if (!fingerprint.empty()) {
    std::string cache_key = host + ":" + fingerprint;
    auto cached = DaneCache::GetInstance().Lookup(cache_key);
    if (cached.has_value()) {
      DVLOG(1) << "NmcValidateDane: cache hit → "
               << static_cast<int>(*cached);
      return *cached;
    }
  }

  // Step 1: Get applicable TLSA records for this port.
  auto records = GetTlsaForPort(nameValue, port);

  if (!records.empty()) {
    // =====================================================================
    // METHOD 1: DANE hash matching (TLSA records exist)
    // =====================================================================
    DVLOG(1) << "NmcValidateDane: checking " << records.size()
             << " TLSA records";

    // Check the EE cert first against all records.
    for (const auto& rec : records) {
      if (rec.usage == 3) {
        // DANE-EE: server cert must match directly.
        if (MatchSingleRecord(rec, cert)) {
          DVLOG(1) << "NmcValidateDane: DANE-EE match → NMC_DANE_OK";
          if (!fingerprint.empty()) {
            DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                         NMC_DANE_OK, 3600);
          }
          return NMC_DANE_OK;
        }
      } else if (rec.usage == 2) {
        // DANE-TA: check EE cert itself (self-signed acting as TA).
        if (MatchSingleRecord(rec, cert)) {
          DVLOG(1) << "NmcValidateDane: DANE-TA match on EE cert → "
                      "NMC_DANE_OK";
          if (!fingerprint.empty()) {
            DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                         NMC_DANE_OK, 3600);
          }
          return NMC_DANE_OK;
        }
      }
    }

    // Walk the certificate chain for DANE-TA matches.
    if (certChain) {
      int chain_len = sk_X509_num(certChain);
      for (int i = 0; i < chain_len; i++) {
        X509* chain_cert = sk_X509_value(certChain, i);
        if (!chain_cert || chain_cert == cert) continue;

        for (const auto& rec : records) {
          if (rec.usage == 2) {
            // Standard match: chain cert's own SPKI/DER.
            if (MatchSingleRecord(rec, chain_cert)) {
              DVLOG(1) << "NmcValidateDane: DANE-TA match on chain cert["
                       << i << "] → NMC_DANE_OK";
              if (!fingerprint.empty()) {
                DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                             NMC_DANE_OK, 3600);
              }
              return NMC_DANE_OK;
            }
          }
        }
      }
    }

    // DANE-TA + AIA URL interception:
    // Scan the EE cert's raw DER for "aia.x--nmc.bit/aia?" and extract
    // the pub= parameter containing the TA's SPKI.
    auto aia_spki = ExtractAiaSpki(cert);
    if (!aia_spki.empty()) {
      if (MatchSpkiAgainstDaneTa(aia_spki, records)) {
        DVLOG(1) << "NmcValidateDane: DANE-TA match via AIA URL pub= SPKI"
                    " → NMC_DANE_OK";
        if (!fingerprint.empty()) {
          DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                       NMC_DANE_OK, 3600);
        }
        return NMC_DANE_OK;
      }
    }

    // DANE-TA + stapled SPKI:
    // Check chain certs for stapled SPKI in issuer serialNumber.
    if (certChain) {
      int chain_len = sk_X509_num(certChain);
      for (int i = 0; i < chain_len; i++) {
        X509* chain_cert = sk_X509_value(certChain, i);
        if (!chain_cert) continue;

        auto [pubb64, sigs_json] = NmcDaneExtractStapledSpki(chain_cert);
        if (!pubb64.empty()) {
          auto spki_bytes = DecodeSpkiFromB64(pubb64);
          if (MatchSpkiAgainstDaneTa(spki_bytes, records)) {
            DVLOG(1) << "NmcValidateDane: DANE-TA match via stapled "
                        "pubb64 in chain cert → NMC_DANE_OK";
            if (!fingerprint.empty()) {
              DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                           NMC_DANE_OK, 3600);
            }
            return NMC_DANE_OK;
          }
        }
      }
    }

    // Also check the EE cert itself for stapled SPKI.
    {
      auto [pubb64, sigs_json] = NmcDaneExtractStapledSpki(cert);
      if (!pubb64.empty()) {
        auto spki_bytes = DecodeSpkiFromB64(pubb64);
        if (MatchSpkiAgainstDaneTa(spki_bytes, records)) {
          DVLOG(1) << "NmcValidateDane: DANE-TA match via stapled pubb64"
                      " in EE cert → NMC_DANE_OK";
          if (!fingerprint.empty()) {
            DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                         NMC_DANE_OK, 3600);
          }
          return NMC_DANE_OK;
        }
      }
    }

    // HARD FAIL: TLSA records exist but none matched.
    LOG(ERROR) << "NmcValidateDane: " << records.size()
               << " TLSA records checked, none matched → NMC_DANE_FAIL for "
               << host;
    if (!fingerprint.empty()) {
      DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                   NMC_DANE_FAIL, 300);
    }
    return NMC_DANE_FAIL;
  }

  // =========================================================================
  // No TLSA records — try fallback methods in order.
  // =========================================================================

  // -----------------------------------------------------------------------
  // METHOD 2: ncgencert signature validation (ownerAddress known)
  //
  // When the server uses ncgencert's AIA mode, a chain cert has the root
  // CA's SPKI + Namecoin address signatures stapled in its issuer
  // serialNumber. We verify the sig proves the domain owner authorized
  // that CA key.
  // -----------------------------------------------------------------------
  if (!ownerAddress.empty()) {
    DVLOG(1) << "NmcValidateDane: no TLSA, trying ncgencert sig (owner="
             << ownerAddress << ")";

    // Check the EE cert and all chain certs for stapled info.
    auto try_sig_verify = [&](X509* target_cert) -> std::optional<NmcDaneResult> {
      auto [pubb64, sigs_json] = NmcDaneExtractStapledSpki(target_cert);
      if (pubb64.empty() || sigs_json.empty()) return std::nullopt;

      // Parse sigs_json to find the signature for our ownerAddress.
      // sigs_json is like: {"N1abc...":"<base64sig>","N2def...":"<base64sig>"}
      auto parsed = base::JSONReader::Read(sigs_json, base::JSON_PARSE_RFC);
      if (!parsed || !parsed->is_dict()) {
        DVLOG(1) << "NmcValidateDane: failed to parse sigs JSON";
        return std::nullopt;
      }

      const std::string* sig_b64 = parsed->GetDict().FindString(ownerAddress);
      if (!sig_b64) {
        DVLOG(1) << "NmcValidateDane: no sig for owner " << ownerAddress;
        return std::nullopt;
      }

      // Extract the server cert's SPKI as URL-safe base64 for the message.
      auto [_, urlsafe_b64] = CertSpkiBase64(cert);
      if (urlsafe_b64.empty()) {
        LOG(ERROR) << "NmcValidateDane: failed to extract server cert SPKI";
        return std::nullopt;
      }

      // Construct the signed message (exact format from Firefox).
      // "Namecoin X.509 Stapled Certification: " + JSON
      // Note: Firefox has a space after the colon.
      std::string message = "Namecoin X.509 Stapled Certification: "
          "{\"address\":\"" + ownerAddress +
          "\",\"domain\":\"" + host +
          "\",\"x509pub\":\"" + urlsafe_b64 + "\"}";

      DVLOG(1) << "NmcValidateDane: verifying ncgencert sig, message="
               << message;

      if (chromium_namecoin::net::NmcVerifyMessageSignature(
              ownerAddress, message, *sig_b64)) {
        DVLOG(1) << "NmcValidateDane: ncgencert sig verified → "
                    "NMC_DANE_OK (owner=" << ownerAddress << ")";
        return NMC_DANE_OK;
      } else {
        LOG(ERROR) << "NmcValidateDane: ncgencert sig FAILED for "
                   << ownerAddress;
        // Sig exists but invalid → hard fail.
        return NMC_DANE_FAIL;
      }
    };

    // Try chain certs first (the stapled info is typically on an
    // intermediate CA cert).
    if (certChain) {
      int chain_len = sk_X509_num(certChain);
      for (int i = 0; i < chain_len; i++) {
        X509* chain_cert = sk_X509_value(certChain, i);
        if (!chain_cert) continue;
        auto result = try_sig_verify(chain_cert);
        if (result.has_value()) {
          if (!fingerprint.empty()) {
            DaneCache::GetInstance().Put(
                host + ":" + fingerprint, *result,
                *result == NMC_DANE_OK ? 3600u : 300u);
          }
          return *result;
        }
      }
    }

    // Also try the EE cert itself.
    auto result = try_sig_verify(cert);
    if (result.has_value()) {
      if (!fingerprint.empty()) {
        DaneCache::GetInstance().Put(
            host + ":" + fingerprint, *result,
            *result == NMC_DANE_OK ? 3600u : 300u);
      }
      return *result;
    }
  }

  // -----------------------------------------------------------------------
  // METHOD 3: Dehydrated certs in blockchain (IFA-0003 d8 format)
  //
  // Compare the server cert's SPKI against each d8 entry's pubkeyB64.
  // -----------------------------------------------------------------------
  if (!nameValue.dehydratedCerts.empty()) {
    DVLOG(1) << "NmcValidateDane: checking " << nameValue.dehydratedCerts.size()
             << " dehydrated cert(s)";

    auto [standard_b64, urlsafe_b64] = CertSpkiBase64(cert);
    if (!standard_b64.empty()) {
      for (const auto& dc : nameValue.dehydratedCerts) {
        // The d8 pubkeyB64 may use URL-safe or standard base64.
        // Normalize both sides and compare.
        std::string dc_standard = NormalizeBase64(dc.pubkeyB64);
        std::string dc_urlsafe = ToUrlSafeBase64(dc.pubkeyB64);

        if (standard_b64 == dc_standard ||
            urlsafe_b64 == dc_urlsafe ||
            standard_b64 == dc.pubkeyB64 ||
            urlsafe_b64 == dc.pubkeyB64) {
          DVLOG(1) << "NmcValidateDane: dehydrated cert SPKI match → "
                      "NMC_DANE_OK";
          if (!fingerprint.empty()) {
            DaneCache::GetInstance().Put(host + ":" + fingerprint,
                                         NMC_DANE_OK, 3600);
          }
          return NMC_DANE_OK;
        }
      }
    } else {
      LOG(ERROR) << "NmcValidateDane: failed to extract server cert SPKI"
                    " for d8 comparison";
    }
  }

  // No validation method succeeded. No TLSA records, no sig match, no d8.
  DVLOG(1) << "NmcValidateDane: no TLSA records → NMC_DANE_NO_RECORD";
  return NMC_DANE_NO_RECORD;
}

}  // namespace namecoin

#pragma allow_unsafe_buffers
// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// Chromium port of gecko-namecoin nsNamecoinResolver
// Reference: /Users/m/mozilla-central/netwerk/dns/nsNamecoinResolver.{h,cc}

/**
 * NamecoinResolver — Native Namecoin (.bit) DNS resolution for Chromium
 *
 * KEY IMPLEMENTATION NOTES:
 *
 * 1. Scripthash computation MUST use OP_NAME_UPDATE (0x53), NOT OP_NAME_SHOW.
 *    Using the wrong opcode produces empty history (silent failure).
 *
 * 2. ElectrumX protocol is JSON-RPC 2.0 over WebSocket.
 *    Transport: ws:// only (raw POSIX sockets — NOT Chromium net stack).
 *
 * 3. Name expiry: (current_height - update_height) > 36000 blocks ≈ 250 days.
 *    Expired names MUST NOT be resolved (re-registration risk).
 *
 * 4. POSIX sockets used directly to avoid DNS-thread deadlock: the Chromium
 *    net stack would try to resolve ElectrumX hostnames through the same
 *    DNS resolver we're called from.
 */

#include "net/dns/namecoin/namecoin_resolver.h"
#include "net/dns/namecoin/namecoin_errors.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/json/json_reader.h"
#include "base/base64.h"
#include "base/logging.h"
#include "base/no_destructor.h"
#include "base/synchronization/lock.h"
#include "base/values.h"
#include "third_party/boringssl/src/include/openssl/sha.h"

namespace namecoin {

// ---------------------------------------------------------------------------
// Out-of-line constructors/destructors (Chromium style requirement)
// ---------------------------------------------------------------------------

NamecoinTLSARecord::NamecoinTLSARecord() = default;
NamecoinTLSARecord::~NamecoinTLSARecord() = default;
NamecoinTLSARecord::NamecoinTLSARecord(const NamecoinTLSARecord&) = default;
NamecoinTLSARecord& NamecoinTLSARecord::operator=(const NamecoinTLSARecord&) = default;
NamecoinTLSARecord::NamecoinTLSARecord(NamecoinTLSARecord&&) = default;
NamecoinTLSARecord& NamecoinTLSARecord::operator=(NamecoinTLSARecord&&) = default;

NamecoinNameValue::NamecoinNameValue() = default;
NamecoinNameValue::~NamecoinNameValue() = default;
NamecoinNameValue::NamecoinNameValue(const NamecoinNameValue&) = default;
NamecoinNameValue& NamecoinNameValue::operator=(const NamecoinNameValue&) = default;
NamecoinNameValue::NamecoinNameValue(NamecoinNameValue&&) = default;
NamecoinNameValue& NamecoinNameValue::operator=(NamecoinNameValue&&) = default;

NamecoinResolveResult::NamecoinResolveResult() = default;
NamecoinResolveResult::~NamecoinResolveResult() = default;
NamecoinResolveResult::NamecoinResolveResult(const NamecoinResolveResult&) = default;
NamecoinResolveResult& NamecoinResolveResult::operator=(const NamecoinResolveResult&) = default;
NamecoinResolveResult::NamecoinResolveResult(NamecoinResolveResult&&) = default;
NamecoinResolveResult& NamecoinResolveResult::operator=(NamecoinResolveResult&&) = default;

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

static constexpr uint32_t kNameExpiry   = 36000;  // blocks
static constexpr uint8_t  kOpNameUpdate = 0x53;   // CRITICAL: NOT 0x51
static constexpr uint8_t  kOp2Drop      = 0x6d;
static constexpr uint8_t  kOpDrop       = 0x75;
static constexpr uint8_t  kOpReturn     = 0x6a;
static constexpr uint8_t  kOpPushData1  = 0x4c;
static constexpr uint8_t  kOpPushData2  = 0x4d;

// Namecoin mainnet address version bytes
static constexpr uint8_t kNmcP2PKHVersion = 0x34;
static constexpr uint8_t kNmcP2SHVersion  = 0x0d;

// Default server (IP address to avoid DNS deadlock)
static constexpr char kDefaultServers[] = "ws://162.212.154.52:50003";

// ---------------------------------------------------------------------------
// Hex utilities
// ---------------------------------------------------------------------------

static std::string HexEncode(const uint8_t* data, size_t len) {
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.resize(len * 2);
  for (size_t i = 0; i < len; i++) {
    out[i * 2]     = kHex[(data[i] >> 4) & 0xf];
    out[i * 2 + 1] = kHex[data[i] & 0xf];
  }
  return out;
}

static int HexCharVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool HexDecode(const std::string& hex, std::vector<uint8_t>& out) {
  if (hex.size() % 2 != 0) return false;
  out.resize(hex.size() / 2);
  for (size_t i = 0; i < out.size(); i++) {
    int hi = HexCharVal(hex[i * 2]);
    int lo = HexCharVal(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

// Decode a TLSA cert-association-data field which may be hex or base64.
// Namecoin name values use base64 (often URL-safe) for TLSA data, but the
// original DANE RFC uses hex. Try hex first; if it fails, try base64.
static bool DecodeDataField(const std::string& input,
                            std::vector<uint8_t>& out) {
  // Try hex first.
  if (HexDecode(input, out)) {
    return true;
  }
  // Try base64 (normalizing URL-safe chars and padding).
  std::string normalized = input;
  for (char& c : normalized) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (normalized.size() % 4 != 0) {
    normalized += '=';
  }
  std::string decoded;
  if (base::Base64Decode(normalized, &decoded)) {
    out.assign(decoded.begin(), decoded.end());
    return true;
  }
  out.clear();
  return false;
}

// ---------------------------------------------------------------------------
// Push-data encoding (Bitcoin script encoding)
// ---------------------------------------------------------------------------

static void AppendPushData(const uint8_t* data, size_t len,
                           std::vector<uint8_t>& script) {
  if (len < 0x4c) {
    script.push_back(static_cast<uint8_t>(len));
  } else if (len <= 0xff) {
    script.push_back(kOpPushData1);
    script.push_back(static_cast<uint8_t>(len));
  } else {
    script.push_back(kOpPushData2);
    script.push_back(static_cast<uint8_t>(len & 0xff));
    script.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
  }
  if (data && len > 0) {
    script.insert(script.end(), data, data + len);
  }
}

// ---------------------------------------------------------------------------
// Push-data reading (Bitcoin script decoding)
// ---------------------------------------------------------------------------

static bool ReadPushData(const std::vector<uint8_t>& bytes, size_t& i,
                         std::vector<uint8_t>& out) {
  size_t len = bytes.size();
  if (i >= len) return false;
  uint8_t opcode = bytes[i++];
  size_t datalen = 0;

  if (opcode == 0x00) {
    out.clear();
    return true;
  } else if (opcode >= 0x01 && opcode <= 0x4b) {
    datalen = opcode;
  } else if (opcode == kOpPushData1) {
    if (i >= len) return false;
    datalen = bytes[i++];
  } else if (opcode == kOpPushData2) {
    if (i + 1 >= len) return false;
    datalen = static_cast<size_t>(bytes[i]) |
              (static_cast<size_t>(bytes[i + 1]) << 8);
    i += 2;
  } else {
    return false;
  }

  if (i + datalen > len) return false;
  out.assign(bytes.begin() + i, bytes.begin() + i + datalen);
  i += datalen;
  return true;
}

// ---------------------------------------------------------------------------
// Base58 encoding for Namecoin addresses
// ---------------------------------------------------------------------------

static const char kBase58Alphabet[] =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static std::string Base58Encode(const uint8_t* payload, size_t len) {
  // Count leading zeros
  size_t zeros = 0;
  while (zeros < len && payload[zeros] == 0) zeros++;

  std::vector<uint8_t> digits;
  for (size_t i = 0; i < len; i++) {
    int carry = payload[i];
    for (size_t j = 0; j < digits.size(); j++) {
      carry += 256 * static_cast<int>(digits[j]);
      digits[j] = static_cast<uint8_t>(carry % 58);
      carry /= 58;
    }
    while (carry > 0) {
      digits.push_back(static_cast<uint8_t>(carry % 58));
      carry /= 58;
    }
  }

  std::string out;
  for (size_t i = 0; i < zeros; i++) out += '1';
  for (int i = static_cast<int>(digits.size()) - 1; i >= 0; i--) {
    out += kBase58Alphabet[digits[i]];
  }
  return out;
}

// Base58Check address from version byte + 20-byte hash160
static std::string EncodeNmcAddress(uint8_t version,
                                    const uint8_t* hash160) {
  uint8_t versioned[21];
  versioned[0] = version;
  memcpy(versioned + 1, hash160, 20);

  // Double SHA-256 for checksum
  uint8_t tmp[SHA256_DIGEST_LENGTH];
  uint8_t checksum[SHA256_DIGEST_LENGTH];
  SHA256(versioned, 21, tmp);
  SHA256(tmp, SHA256_DIGEST_LENGTH, checksum);

  uint8_t payload[25];
  memcpy(payload, versioned, 21);
  memcpy(payload + 21, checksum, 4);

  return Base58Encode(payload, 25);
}

// Extract Namecoin address from remaining script bytes after NAME_UPDATE data.
// Handles P2PKH and P2SH script patterns.
static bool DecodeScriptToNmcAddress(const std::vector<uint8_t>& bytes,
                                     size_t offset,
                                     std::string& address) {
  size_t len = bytes.size();
  if (offset >= len) return false;

  size_t i = offset;
  // Skip OP_2DROP (0x6d) and OP_DROP (0x75) if present
  if (i < len && bytes[i] == 0x6d) i++;
  if (i < len && bytes[i] == 0x75) i++;

  // P2PKH: OP_DUP(76) OP_HASH160(a9) 14 <20-byte-hash> OP_EQUALVERIFY(88) OP_CHECKSIG(ac)
  if (i + 25 <= len &&
      bytes[i] == 0x76 && bytes[i + 1] == 0xa9 && bytes[i + 2] == 0x14 &&
      bytes[i + 23] == 0x88 && bytes[i + 24] == 0xac) {
    address = EncodeNmcAddress(kNmcP2PKHVersion, &bytes[i + 3]);
    return true;
  }

  // P2SH: OP_HASH160(a9) 14 <20-byte-hash> OP_EQUAL(87)
  if (i + 23 <= len &&
      bytes[i] == 0xa9 && bytes[i + 1] == 0x14 && bytes[i + 22] == 0x87) {
    address = EncodeNmcAddress(kNmcP2SHVersion, &bytes[i + 2]);
    return true;
  }

  return false;  // unrecognized script type (e.g. P2WPKH bech32)
}

// ---------------------------------------------------------------------------
// URL-safe base64 normalization
// ---------------------------------------------------------------------------

static std::string NormalizeUrlSafeBase64(const std::string& input) {
  std::string out = input;
  for (char& c : out) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  // Add '=' padding if needed
  while (out.size() % 4 != 0) {
    out += '=';
  }
  return out;
}

// ---------------------------------------------------------------------------
// Static name-value cache
// ---------------------------------------------------------------------------

struct NameValueCacheEntry {
  NamecoinNameValue value;
  std::string ownerAddress;
};

static base::Lock& GetCacheLock() {
  static base::NoDestructor<base::Lock> lock;
  return *lock;
}

static std::unordered_map<std::string, NameValueCacheEntry>& GetCache() {
  static base::NoDestructor<std::unordered_map<std::string, NameValueCacheEntry>> cache;
  return *cache;
}

static std::string ToLower(const std::string& s) {
  std::string out = s;
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') c += ('a' - 'A');
  }
  return out;
}

// ---------------------------------------------------------------------------
// WebSocket + ElectrumX transport (POSIX raw sockets)
// ---------------------------------------------------------------------------

namespace {

// Simple RAII socket wrapper
class PosixSocket {
 public:
  PosixSocket() : fd_(-1) {}
  ~PosixSocket() { Close(); }

  bool Connect(const std::string& host, int port, uint32_t timeout_ms) {
    Close();

    // Resolve host
    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    std::string port_str = std::to_string(port);
    struct addrinfo* res = nullptr;
    int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || !res) {
      LOG(ERROR) << "namecoin: getaddrinfo failed for " << host << ":" << port
                 << " — " << gai_strerror(rc);
      return false;
    }

    // Try each address
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
      fd_ = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
      if (fd_ < 0) continue;

      // Set timeouts
      struct timeval tv;
      tv.tv_sec = timeout_ms / 1000;
      tv.tv_usec = (timeout_ms % 1000) * 1000;
      setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

      if (::connect(fd_, rp->ai_addr, rp->ai_addrlen) == 0) {
        freeaddrinfo(res);
        return true;
      }
      ::close(fd_);
      fd_ = -1;
    }

    freeaddrinfo(res);
    LOG(ERROR) << "namecoin: connect failed to " << host << ":" << port;
    return false;
  }

  bool SendAll(const void* data, size_t len) {
    if (fd_ < 0) return false;
    const uint8_t* p = static_cast<const uint8_t*>(data);
    size_t sent = 0;
    while (sent < len) {
      ssize_t n = ::send(fd_, p + sent, len - sent, 0);
      if (n <= 0) return false;
      sent += n;
    }
    return true;
  }

  bool RecvAll(void* data, size_t len) {
    if (fd_ < 0) return false;
    uint8_t* p = static_cast<uint8_t*>(data);
    size_t received = 0;
    while (received < len) {
      ssize_t n = ::recv(fd_, p + received, len - received, 0);
      if (n <= 0) return false;
      received += n;
    }
    return true;
  }

  bool RecvByte(uint8_t& byte) {
    return RecvAll(&byte, 1);
  }

  void Close() {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

  bool IsOpen() const { return fd_ >= 0; }
  int fd() const { return fd_; }

 private:
  int fd_;
};

// Parse "ws://host:port/path" → host, port, path
bool ParseWsUrl(const std::string& url,
                std::string& host, int& port, std::string& path) {
  if (url.substr(0, 5) != "ws://") return false;
  std::string rest = url.substr(5);

  size_t slash_pos = rest.find('/');
  std::string host_port;
  if (slash_pos != std::string::npos) {
    host_port = rest.substr(0, slash_pos);
    path = rest.substr(slash_pos);
  } else {
    host_port = rest;
    path = "/";
  }

  size_t colon_pos = host_port.find(':');
  if (colon_pos != std::string::npos) {
    host = host_port.substr(0, colon_pos);
    port = std::stoi(host_port.substr(colon_pos + 1));
  } else {
    host = host_port;
    port = 80;
  }
  return !host.empty() && port > 0;
}

// Generate a random 16-byte WebSocket key and base64-encode it.
// Uses a simple LCG — cryptographic quality not required for WS handshake.
static std::string GenerateWsKey() {
  static std::atomic<uint32_t> seed{
      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&seed))};

  uint8_t key_bytes[16];
  for (int i = 0; i < 16; i++) {
    uint32_t s = seed.fetch_add(1, std::memory_order_relaxed);
    // xorshift32
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    seed.store(s, std::memory_order_relaxed);
    key_bytes[i] = static_cast<uint8_t>(s & 0xff);
  }

  // Simple base64 encode
  static const char kB64[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  for (int i = 0; i < 16; i += 3) {
    uint32_t triple = (static_cast<uint32_t>(key_bytes[i]) << 16);
    if (i + 1 < 16) triple |= (static_cast<uint32_t>(key_bytes[i + 1]) << 8);
    if (i + 2 < 16) triple |= static_cast<uint32_t>(key_bytes[i + 2]);

    out += kB64[(triple >> 18) & 0x3f];
    out += kB64[(triple >> 12) & 0x3f];
    if (i + 1 < 16)
      out += kB64[(triple >> 6) & 0x3f];
    else
      out += '=';
    if (i + 2 < 16)
      out += kB64[triple & 0x3f];
    else
      out += '=';
  }
  return out;
}

// WebSocket connection to an ElectrumX server.
class ElectrumXConnection {
 public:
  ElectrumXConnection(const std::string& server_url, uint32_t timeout_ms)
      : server_url_(server_url),
        timeout_ms_(timeout_ms),
        handshake_done_(false),
        version_sent_(false) {}

  ~ElectrumXConnection() { Close(); }

  // Send a JSON-RPC request and receive the response (blocking).
  // Returns NMC_OK on success.
  int SendRequest(int32_t req_id,
                  const std::string& request,
                  std::string& result_json) {
    int rc = EnsureConnected();
    if (rc != NMC_OK) return rc;

    DVLOG(1) << "namecoin: SendRequest id=" << req_id
             << " request=" << request;

    rc = SendWsTextFrame(request);
    if (rc != NMC_OK) {
      Close();
      return rc;
    }

    // Build the pattern to match our request ID
    std::string id_pattern = "\"id\":" + std::to_string(req_id);

    // Read frames until we find our response
    for (int attempts = 0; attempts < 50; attempts++) {
      std::string frame;
      rc = RecvWsTextFrame(frame);
      if (rc != NMC_OK) {
        Close();
        return rc;
      }

      if (frame.find(id_pattern) != std::string::npos) {
        result_json = frame;
        return NMC_OK;
      }
      // Non-matching frame (subscription push, etc.) — ignore
    }

    LOG(ERROR) << "namecoin: timeout waiting for response id=" << req_id;
    Close();
    return NMC_ERR_TIMEOUT;
  }

  void Close() {
    socket_.Close();
    handshake_done_ = false;
    version_sent_ = false;
  }

  bool IsOpen() const { return socket_.IsOpen() && handshake_done_; }

 private:
  int EnsureConnected() {
    if (socket_.IsOpen() && handshake_done_) return NMC_OK;
    Close();

    std::string host, path;
    int port;
    if (!ParseWsUrl(server_url_, host, port, path)) {
      LOG(ERROR) << "namecoin: bad URL: " << server_url_;
      return NMC_ERR_NO_SERVERS;
    }

    DVLOG(1) << "namecoin: connecting to " << host << ":" << port << path;

    if (!socket_.Connect(host, port, timeout_ms_)) {
      return NMC_ERR_NO_SERVERS;
    }

    // --- WebSocket Handshake (RFC 6455) ---
    std::string ws_key = GenerateWsKey();

    std::string req = "GET " + path + " HTTP/1.1\r\n"
                      "Host: " + host + ":" + std::to_string(port) + "\r\n"
                      "Upgrade: websocket\r\n"
                      "Connection: Upgrade\r\n"
                      "Sec-WebSocket-Key: " + ws_key + "\r\n"
                      "Sec-WebSocket-Version: 13\r\n\r\n";

    if (!socket_.SendAll(req.data(), req.size())) {
      LOG(ERROR) << "namecoin: WS handshake send failed";
      Close();
      return NMC_ERR_WS_HANDSHAKE;
    }

    // Read HTTP response until \r\n\r\n
    std::string response;
    response.reserve(512);
    while (true) {
      uint8_t byte;
      if (!socket_.RecvByte(byte)) {
        LOG(ERROR) << "namecoin: WS handshake recv failed";
        Close();
        return NMC_ERR_WS_HANDSHAKE;
      }
      response += static_cast<char>(byte);
      if (response.size() >= 4 &&
          response.substr(response.size() - 4) == "\r\n\r\n") {
        break;
      }
      if (response.size() > 4096) {
        LOG(ERROR) << "namecoin: WS handshake response too large";
        Close();
        return NMC_ERR_WS_HANDSHAKE;
      }
    }

    if (response.substr(0, 12) != "HTTP/1.1 101") {
      LOG(ERROR) << "namecoin: WS upgrade rejected: " << response;
      Close();
      return NMC_ERR_WS_HANDSHAKE;
    }

    handshake_done_ = true;
    DVLOG(1) << "namecoin: WebSocket connected to " << server_url_;

    // Send server.version handshake
    if (!version_sent_) {
      int rc = SendVersionHandshake();
      if (rc != NMC_OK) {
        Close();
        return rc;
      }
      version_sent_ = true;
    }

    return NMC_OK;
  }

  int SendVersionHandshake() {
    static std::atomic<int32_t> next_id{1};
    int32_t vid = next_id.fetch_add(1, std::memory_order_relaxed);

    std::string req = "{\"jsonrpc\":\"2.0\",\"id\":" +
                      std::to_string(vid) +
                      ",\"method\":\"server.version\","
                      "\"params\":[\"chromium-namecoin\",\"1.4\"]}";

    int rc = SendWsTextFrame(req);
    if (rc != NMC_OK) return rc;

    // Read the version response
    std::string id_pattern = "\"id\":" + std::to_string(vid);
    for (int attempts = 0; attempts < 10; attempts++) {
      std::string frame;
      rc = RecvWsTextFrame(frame);
      if (rc != NMC_OK) return rc;
      if (frame.find(id_pattern) != std::string::npos) {
        DVLOG(1) << "namecoin: server.version response: " << frame;
        return NMC_OK;
      }
    }
    return NMC_ERR_TIMEOUT;
  }

  // --- WebSocket framing (RFC 6455) ---

  int SendWsTextFrame(const std::string& data) {
    std::vector<uint8_t> frame;
    size_t data_len = data.size();

    // FIN + opcode text
    frame.push_back(0x81);

    // Length + MASK bit (client MUST mask)
    uint8_t mask_bit = 0x80;
    if (data_len < 126) {
      frame.push_back(static_cast<uint8_t>(data_len) | mask_bit);
    } else if (data_len <= 0xffff) {
      frame.push_back(126 | mask_bit);
      frame.push_back(static_cast<uint8_t>(data_len >> 8));
      frame.push_back(static_cast<uint8_t>(data_len & 0xff));
    } else {
      frame.push_back(127 | mask_bit);
      for (int i = 7; i >= 0; i--) {
        frame.push_back(
            static_cast<uint8_t>((data_len >> (i * 8)) & 0xff));
      }
    }

    // 4-byte random masking key
    static std::atomic<uint32_t> mask_seed{12345};
    uint8_t mask[4];
    for (int i = 0; i < 4; i++) {
      uint32_t s = mask_seed.fetch_add(1, std::memory_order_relaxed);
      s ^= s << 13;
      s ^= s >> 17;
      s ^= s << 5;
      mask_seed.store(s, std::memory_order_relaxed);
      mask[i] = static_cast<uint8_t>(s & 0xff);
    }
    frame.insert(frame.end(), mask, mask + 4);

    // Masked payload
    const uint8_t* src = reinterpret_cast<const uint8_t*>(data.data());
    for (size_t i = 0; i < data_len; i++) {
      frame.push_back(src[i] ^ mask[i % 4]);
    }

    if (!socket_.SendAll(frame.data(), frame.size())) {
      LOG(ERROR) << "namecoin: WS send frame failed";
      return NMC_ERR_RESOLVE_FAILED;
    }
    return NMC_OK;
  }

  int RecvWsTextFrame(std::string& data) {
    // Read one WebSocket frame (server frames are unmasked per RFC 6455)
    uint8_t header[2];
    if (!socket_.RecvAll(header, 2)) {
      LOG(ERROR) << "namecoin: WS recv header failed";
      return NMC_ERR_RESOLVE_FAILED;
    }

    // uint8_t fin_opcode = header[0];
    uint8_t len_byte = header[1];
    bool masked = (len_byte & 0x80) != 0;
    uint64_t payload_len = len_byte & 0x7f;

    if (payload_len == 126) {
      uint8_t ext[2];
      if (!socket_.RecvAll(ext, 2)) return NMC_ERR_RESOLVE_FAILED;
      payload_len = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
    } else if (payload_len == 127) {
      uint8_t ext[8];
      if (!socket_.RecvAll(ext, 8)) return NMC_ERR_RESOLVE_FAILED;
      payload_len = 0;
      for (int i = 0; i < 8; i++) {
        payload_len = (payload_len << 8) | ext[i];
      }
    }

    uint8_t mask[4] = {0, 0, 0, 0};
    if (masked) {
      if (!socket_.RecvAll(mask, 4)) return NMC_ERR_RESOLVE_FAILED;
    }

    if (payload_len > 4 * 1024 * 1024) {  // 4 MB safety limit
      LOG(ERROR) << "namecoin: WS frame too large: " << payload_len;
      return NMC_ERR_RESOLVE_FAILED;
    }

    std::vector<uint8_t> payload(static_cast<size_t>(payload_len));
    if (payload_len > 0 &&
        !socket_.RecvAll(payload.data(), static_cast<size_t>(payload_len))) {
      LOG(ERROR) << "namecoin: WS recv payload failed";
      return NMC_ERR_RESOLVE_FAILED;
    }

    if (masked) {
      for (size_t i = 0; i < payload_len; i++) {
        payload[i] ^= mask[i % 4];
      }
    }

    data.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
    return NMC_OK;
  }

  std::string server_url_;
  uint32_t timeout_ms_;
  PosixSocket socket_;
  bool handshake_done_;
  bool version_sent_;
};

}  // anonymous namespace

// ===========================================================================
// NamecoinResolver implementation
// ===========================================================================

// Singleton instance
static NamecoinResolver* g_instance = nullptr;
static std::once_flag g_init_flag;

NamecoinResolver::NamecoinResolver() = default;
NamecoinResolver::~NamecoinResolver() = default;

/* static */
NamecoinResolver* NamecoinResolver::GetInstance() {
  std::call_once(g_init_flag, []() {
    g_instance = new NamecoinResolver();
  });
  return g_instance;
}

void NamecoinResolver::Init(const std::string& servers,
                            uint32_t cache_ttl_seconds,
                            uint32_t max_alias_hops,
                            uint32_t timeout_ms) {
  cache_ttl_seconds_ = cache_ttl_seconds;
  max_alias_hops_ = max_alias_hops;
  timeout_ms_ = timeout_ms;

  servers_.clear();
  std::string s = servers.empty() ? std::string(kDefaultServers) : servers;

  // Split on comma
  size_t start = 0;
  while (start < s.size()) {
    size_t comma = s.find(',', start);
    if (comma == std::string::npos) comma = s.size();
    std::string server = s.substr(start, comma - start);
    // Trim whitespace
    size_t f = server.find_first_not_of(" \t");
    size_t l = server.find_last_not_of(" \t");
    if (f != std::string::npos && l != std::string::npos) {
      server = server.substr(f, l - f + 1);
    }
    if (!server.empty()) {
      servers_.push_back(server);
      DVLOG(1) << "namecoin: Init server: " << server;
    }
    start = comma + 1;
  }

  if (servers_.empty()) {
    LOG(ERROR) << "namecoin: no ElectrumX servers configured";
  }

  initialized_ = true;
  DVLOG(1) << "namecoin: initialized with " << servers_.size()
           << " servers, timeout=" << timeout_ms_ << "ms";
}

// ---------------------------------------------------------------------------
// IsNamecoinHost (static)
// ---------------------------------------------------------------------------

/* static */
bool NamecoinResolver::IsNamecoinHost(const std::string& hostname) {
  if (hostname.size() <= 4) return false;
  std::string lower = ToLower(hostname);
  return lower.size() > 4 &&
         lower.substr(lower.size() - 4) == ".bit";
}

// ---------------------------------------------------------------------------
// ComputeScripthash (static)
// ---------------------------------------------------------------------------

/* static */
std::string NamecoinResolver::ComputeScripthash(const std::string& name) {
  /**
   * Build the canonical Namecoin name-index script:
   *
   *   OP_NAME_UPDATE (0x53)
   *   + pushdata(name_bytes)
   *   + pushdata("")               // empty value (index only cares about name)
   *   + OP_2DROP (0x6d)
   *   + OP_DROP  (0x75)
   *   + OP_RETURN (0x6a)
   *
   * Then SHA-256 the script bytes, REVERSE the hash, and hex-encode.
   *
   * CRITICAL: Must use OP_NAME_UPDATE (0x53).
   * Using OP_NAME_SHOW (0xd1) produces empty history — silent failure.
   */

  std::vector<uint8_t> script;

  // OP_NAME_UPDATE
  script.push_back(kOpNameUpdate);

  // pushdata(name)
  const uint8_t* name_bytes = reinterpret_cast<const uint8_t*>(name.data());
  AppendPushData(name_bytes, name.size(), script);

  // pushdata("") — empty value
  AppendPushData(nullptr, 0, script);

  // OP_2DROP + OP_DROP + OP_RETURN
  script.push_back(kOp2Drop);
  script.push_back(kOpDrop);
  script.push_back(kOpReturn);

  // SHA-256
  uint8_t hash[SHA256_DIGEST_LENGTH];
  SHA256(script.data(), script.size(), hash);

  // Reverse (ElectrumX uses reversed byte order)
  for (int i = 0; i < 16; i++) {
    std::swap(hash[i], hash[31 - i]);
  }

  std::string result = HexEncode(hash, SHA256_DIGEST_LENGTH);
  DVLOG(1) << "namecoin: ComputeScripthash: " << name << " → " << result;
  return result;
}

// ---------------------------------------------------------------------------
// DecodeNameScript (static)
// ---------------------------------------------------------------------------

/* static */
bool NamecoinResolver::DecodeNameScript(const std::string& script_hex,
                                        std::string& out_name,
                                        std::string& out_value) {
  std::vector<uint8_t> bytes;
  if (!HexDecode(script_hex, bytes)) return false;
  if (bytes.empty() || bytes[0] != kOpNameUpdate) return false;

  size_t i = 1;  // skip OP_NAME_UPDATE
  std::vector<uint8_t> name_data, value_data;
  if (!ReadPushData(bytes, i, name_data)) return false;
  if (!ReadPushData(bytes, i, value_data)) return false;

  out_name.assign(reinterpret_cast<const char*>(name_data.data()),
                  name_data.size());
  out_value.assign(reinterpret_cast<const char*>(value_data.data()),
                   value_data.size());
  return true;
}

// ---------------------------------------------------------------------------
// DecodeNameScriptWithAddress (static)
// ---------------------------------------------------------------------------

/* static */
bool NamecoinResolver::DecodeNameScriptWithAddress(
    const std::string& script_hex,
    std::string& out_name,
    std::string& out_value,
    std::string& out_address) {
  std::vector<uint8_t> bytes;
  if (!HexDecode(script_hex, bytes)) return false;
  if (bytes.empty() || bytes[0] != kOpNameUpdate) return false;

  size_t i = 1;
  std::vector<uint8_t> name_data, value_data;
  if (!ReadPushData(bytes, i, name_data)) return false;
  if (!ReadPushData(bytes, i, value_data)) return false;

  out_name.assign(reinterpret_cast<const char*>(name_data.data()),
                  name_data.size());
  out_value.assign(reinterpret_cast<const char*>(value_data.data()),
                   value_data.size());

  // Try to decode owner address from remaining bytes
  DecodeScriptToNmcAddress(bytes, i, out_address);
  return true;
}

// ---------------------------------------------------------------------------
// ParseNameValue (static)
// ---------------------------------------------------------------------------

// Helper: populate NamecoinNameValue fields from a base::DictValue
static void PopulateNameValue(const base::DictValue& obj,
                              NamecoinNameValue& out) {
  // String fields
  const std::string* ip_str = obj.FindString("ip");
  if (ip_str && !ip_str->empty()) out.ip = *ip_str;

  const std::string* alias_str = obj.FindString("alias");
  if (alias_str && !alias_str->empty()) out.alias = *alias_str;

  const std::string* translate_str = obj.FindString("translate");
  if (translate_str && !translate_str->empty()) out.translate = *translate_str;

  const std::string* tor_str = obj.FindString("tor");
  if (tor_str && !tor_str->empty()) out.tor = *tor_str;

  // ip6: can be a string or array of strings
  const base::Value* ip6_val = obj.Find("ip6");
  if (ip6_val) {
    if (ip6_val->is_string() && !ip6_val->GetString().empty()) {
      out.ip6.push_back(ip6_val->GetString());
    } else if (ip6_val->is_list()) {
      for (const auto& elem : ip6_val->GetList()) {
        if (elem.is_string() && !elem.GetString().empty()) {
          out.ip6.push_back(elem.GetString());
        }
      }
    }
  }

  // ns: array of strings
  const base::ListValue* ns_list = obj.FindList("ns");
  if (ns_list) {
    for (const auto& elem : *ns_list) {
      if (elem.is_string() && !elem.GetString().empty()) {
        out.ns.push_back(elem.GetString());
      }
    }
  }

  // tls: array of entries
  // Each entry is either:
  //   - Classic DANE array: [usage, selector, matchType, data_hex]
  //   - Dehydrated cert object: {"d8": [1, pubkeyB64, notBefore, notAfter, sigAlgo, sigB64]}
  //   - Object-wrapped DANE: {"dane": [usage, selector, matchType, data_hex]}
  const base::ListValue* tls_list = obj.FindList("tls");
  if (tls_list) {
    for (const auto& entry : *tls_list) {
      if (entry.is_dict()) {
        const base::DictValue& entry_dict = entry.GetDict();

        // Check for d8 (dehydrated cert)
        const base::ListValue* d8_arr = entry_dict.FindList("d8");
        if (d8_arr && d8_arr->size() >= 6) {
          const auto& a = *d8_arr;
          if (a[0].is_int() && a[0].GetInt() == 1 &&
              a[1].is_string() && (a[2].is_int() || a[2].is_double()) &&
              (a[3].is_int() || a[3].is_double()) && a[4].is_int() && a[5].is_string()) {
            NmcDehydratedCert dc;
            dc.pubkeyB64 = NormalizeUrlSafeBase64(a[1].GetString());
            dc.notBeforeScaled =
                a[2].is_int() ? a[2].GetInt() :
                                static_cast<int64_t>(a[2].GetDouble());
            dc.notAfterScaled =
                a[3].is_int() ? a[3].GetInt() :
                                static_cast<int64_t>(a[3].GetDouble());
            dc.sigAlgo = a[4].GetInt();
            dc.sigB64 = NormalizeUrlSafeBase64(a[5].GetString());
            out.dehydratedCerts.push_back(std::move(dc));
          }
        }

        // Check for object-wrapped DANE: {"dane": [...]}
        const base::ListValue* dane_arr = entry_dict.FindList("dane");
        if (dane_arr && dane_arr->size() >= 4) {
          const auto& a = *dane_arr;
          if (a[0].is_int() && a[1].is_int() &&
              a[2].is_int() && a[3].is_string()) {
            NamecoinTLSARecord rec;
            rec.usage = a[0].GetInt();
            rec.selector = a[1].GetInt();
            rec.matchType = a[2].GetInt();
            // Decode hex data to bytes
            DecodeDataField(a[3].GetString(), rec.data);
            out.tls.push_back(std::move(rec));
          }
        }
        continue;
      }

      // Classic array format: [usage, selector, matchType, data_hex]
      if (entry.is_list() && entry.GetList().size() >= 4) {
        const auto& a = entry.GetList();
        if (a[0].is_int() && a[1].is_int() &&
            a[2].is_int() && a[3].is_string()) {
          NamecoinTLSARecord rec;
          rec.usage = a[0].GetInt();
          rec.selector = a[1].GetInt();
          rec.matchType = a[2].GetInt();
          DecodeDataField(a[3].GetString(), rec.data);
          out.tls.push_back(std::move(rec));
        }
      }
    }
  }

  // Check for map presence
  const base::DictValue* map_dict = obj.FindDict("map");
  out.hasMap = (map_dict != nullptr);

  // Also collect TLSA records from map["*"] (wildcard applies to current
  // level — used by testls.bit / x--nmc AIA scheme for apex TLSA).
  if (map_dict) {
    const base::DictValue* wildcard = map_dict->FindDict("*");
    if (wildcard) {
      const base::ListValue* w_tls = wildcard->FindList("tls");
      if (w_tls) {
        for (const auto& entry : *w_tls) {
          if (entry.is_list() && entry.GetList().size() >= 4) {
            const auto& a = entry.GetList();
            if (a[0].is_int() && a[1].is_int() &&
                a[2].is_int() && a[3].is_string()) {
              NamecoinTLSARecord rec;
              rec.usage = a[0].GetInt();
              rec.selector = a[1].GetInt();
              rec.matchType = a[2].GetInt();
              DecodeDataField(a[3].GetString(), rec.data);
              out.tls.push_back(std::move(rec));
            }
          }
          // Also handle object-wrapped DANE in wildcard
          if (entry.is_dict()) {
            const base::ListValue* dane_arr =
                entry.GetDict().FindList("dane");
            if (dane_arr && dane_arr->size() >= 4) {
              const auto& a = *dane_arr;
              if (a[0].is_int() && a[1].is_int() &&
                  a[2].is_int() && a[3].is_string()) {
                NamecoinTLSARecord rec;
                rec.usage = a[0].GetInt();
                rec.selector = a[1].GetInt();
                rec.matchType = a[2].GetInt();
                DecodeDataField(a[3].GetString(), rec.data);
                out.tls.push_back(std::move(rec));
              }
            }
            // d8 dehydrated certs in wildcard
            const base::ListValue* d8_arr =
                entry.GetDict().FindList("d8");
            if (d8_arr && d8_arr->size() >= 6) {
              const auto& a = *d8_arr;
              if (a[0].is_int() && a[0].GetInt() == 1 &&
                  a[1].is_string() && (a[2].is_int() || a[2].is_double()) &&
                  (a[3].is_int() || a[3].is_double()) && a[4].is_int() &&
                  a[5].is_string()) {
                NmcDehydratedCert dc;
                dc.pubkeyB64 = NormalizeUrlSafeBase64(a[1].GetString());
                dc.notBeforeScaled =
                    a[2].is_int() ? a[2].GetInt() :
                                    static_cast<int64_t>(a[2].GetDouble());
                dc.notAfterScaled =
                    a[3].is_int() ? a[3].GetInt() :
                                    static_cast<int64_t>(a[3].GetDouble());
                dc.sigAlgo = a[4].GetInt();
                dc.sigB64 = NormalizeUrlSafeBase64(a[5].GetString());
                out.dehydratedCerts.push_back(std::move(dc));
              }
            }
          }
        }
      }
    }
  }
}

// Extract subdomain labels from a lowercased hostname.
// e.g. hostname="www.sub.example.bit", apex="example" → labels=["www","sub"]
// (outermost label first)
static void ExtractSubdomainLabels(const std::string& lower,
                                   const std::string& apex,
                                   std::vector<std::string>& labels) {
  // Strip .bit suffix
  std::string without_bit = lower.substr(0, lower.size() - 4);
  // Expected suffix: ".<apex>"
  std::string suffix = "." + apex;
  if (without_bit.size() <= suffix.size()) return;
  if (without_bit.substr(without_bit.size() - suffix.size()) != suffix) return;

  std::string sub_part =
      without_bit.substr(0, without_bit.size() - suffix.size());
  if (sub_part.empty()) return;

  // Split on '.'
  size_t start = 0;
  while (start < sub_part.size()) {
    size_t dot = sub_part.find('.', start);
    if (dot == std::string::npos) dot = sub_part.size();
    if (dot > start) {
      labels.push_back(sub_part.substr(start, dot - start));
    }
    start = dot + 1;
  }
}

/* static */
int NamecoinResolver::ParseNameValue(const std::string& value_json,
                                     const std::string& hostname,
                                     NamecoinNameValue& result) {
  DVLOG(1) << "namecoin: ParseNameValue hostname=" << hostname
           << " value_len=" << value_json.size();

  // Non-JSON values are common (e.g. "reserved", "claimed").
  // A valid d/ object starts with '{'.
  {
    size_t i = 0;
    while (i < value_json.size() &&
           (value_json[i] == ' ' || value_json[i] == '\t' ||
            value_json[i] == '\n' || value_json[i] == '\r'))
      i++;
    if (i >= value_json.size() || value_json[i] != '{') {
      DVLOG(1) << "namecoin: ParseNameValue: non-JSON value — unresolvable";
      return NMC_OK;
    }
  }

  // Parse JSON using Chromium's base::JSONReader
  std::optional<base::Value> parsed = base::JSONReader::Read(value_json, base::JSON_PARSE_RFC);
  if (!parsed || !parsed->is_dict()) {
    LOG(ERROR) << "namecoin: ParseNameValue: JSON parse error for "
               << hostname;
    return NMC_OK;  // Malformed — treat as unresolvable
  }

  const base::DictValue& root = parsed->GetDict();

  // Extract apex and subdomain labels
  std::string lower = ToLower(hostname);
  std::string without_bit = lower.substr(0, lower.size() - 4);
  size_t dot_pos = without_bit.rfind('.');
  std::string apex;
  if (dot_pos != std::string::npos) {
    apex = without_bit.substr(dot_pos + 1);
  } else {
    apex = without_bit;
  }

  std::vector<std::string> labels;
  ExtractSubdomainLabels(lower, apex, labels);

  DVLOG(1) << "namecoin: ParseNameValue: apex=" << apex
           << " subdomain_labels=" << labels.size();

  if (labels.empty()) {
    // Apex lookup — use top-level fields directly
    PopulateNameValue(root, result);
    DVLOG(1) << "namecoin: ParseNameValue: apex → ip=" << result.ip;
    return NMC_OK;
  }

  // Subdomain map traversal.
  // labels = ["www","sub"] for www.sub.example.bit
  // Traverse innermost label first: root.map["sub"].map["www"]
  const base::DictValue* map_node = root.FindDict("map");
  if (!map_node) {
    // No map — apex fallback
    PopulateNameValue(root, result);
    DVLOG(1) << "namecoin: ParseNameValue: no map, apex fallback";
    return NMC_OK;
  }

  const base::DictValue* resolved_entry = nullptr;

  // Iterate innermost (labels.back()) to outermost (labels[0])
  for (int i = static_cast<int>(labels.size()) - 1; i >= 0; i--) {
    const std::string& label = labels[i];

    // Exact match first, then wildcard "*"
    const base::DictValue* entry = map_node->FindDict(label);
    if (!entry) entry = map_node->FindDict("*");

    if (!entry) {
      // No map entry at this level — apex fallback
      DVLOG(1) << "namecoin: ParseNameValue: no map entry for label '"
               << label << "', apex fallback";
      PopulateNameValue(root, result);
      return NMC_OK;
    }

    resolved_entry = entry;

    if (i > 0) {
      // Need to descend further: get nested map
      map_node = entry->FindDict("map");
      if (!map_node) {
        // Map chain broken — use this entry
        break;
      }
    }
  }

  if (resolved_entry) {
    PopulateNameValue(*resolved_entry, result);
    DVLOG(1) << "namecoin: ParseNameValue: map resolve → ip=" << result.ip;
  } else {
    PopulateNameValue(root, result);
    DVLOG(1) << "namecoin: ParseNameValue: map traversal null, apex fallback";
  }

  return NMC_OK;
}

// ---------------------------------------------------------------------------
// ElectrumX JSON-RPC helpers
// ---------------------------------------------------------------------------

// Extract the "result" field from a JSON-RPC response string.
// Returns the substring starting after "result":
static bool ExtractJsonRpcResult(const std::string& response,
                                 std::string& result) {
  // Check for error first
  if (response.find("\"error\":") != std::string::npos) {
    // Crude check: error might be null (which is fine)
    size_t err_pos = response.find("\"error\":");
    if (err_pos != std::string::npos) {
      size_t val_start = err_pos + 8;
      // Skip whitespace
      while (val_start < response.size() &&
             (response[val_start] == ' ' || response[val_start] == '\t'))
        val_start++;
      if (val_start < response.size() && response[val_start] != 'n') {
        // Non-null error
        LOG(ERROR) << "namecoin: JSON-RPC error: " << response;
        return false;
      }
    }
  }

  std::string needle = "\"result\":";
  size_t pos = response.find(needle);
  if (pos == std::string::npos) return false;

  result = response.substr(pos + needle.size());
  return true;
}

int NamecoinResolver::ElectrumXRequest(const std::string& server,
                                       const std::string& method,
                                       const std::string& params_json,
                                       std::string& result_json) {
  ElectrumXConnection conn(server, timeout_ms_);

  static std::atomic<int32_t> next_id{100};
  int32_t req_id = next_id.fetch_add(1, std::memory_order_relaxed);

  // Build JSON-RPC 2.0 request
  std::string request = "{\"jsonrpc\":\"2.0\",\"id\":" +
                        std::to_string(req_id) +
                        ",\"method\":\"" + method +
                        "\",\"params\":" + params_json + "}";

  DVLOG(1) << "namecoin: ElectrumX → " << server << ": " << request;

  std::string raw_response;
  int rc = conn.SendRequest(req_id, request, raw_response);
  if (rc != NMC_OK) {
    LOG(ERROR) << "namecoin: ElectrumX " << server << " failed: " << rc;
    return rc;
  }

  // Extract "result" field
  if (!ExtractJsonRpcResult(raw_response, result_json)) {
    LOG(ERROR) << "namecoin: ElectrumX JSON-RPC error from " << server;
    return NMC_ERR_RESOLVE_FAILED;
  }

  DVLOG(1) << "namecoin: ElectrumX ← " << server << ": "
           << result_json.substr(0, 200);
  return NMC_OK;
}

int NamecoinResolver::ElectrumXRequestAny(const std::string& method,
                                          const std::string& params_json,
                                          std::string& result_json,
                                          std::string& used_server) {
  for (const auto& server : servers_) {
    int rc = ElectrumXRequest(server, method, params_json, result_json);
    if (rc == NMC_OK) {
      used_server = server;
      return NMC_OK;
    }
    DVLOG(1) << "namecoin: server " << server << " failed, trying next";
  }

  LOG(ERROR) << "namecoin: all ElectrumX servers failed for " << method;
  return NMC_ERR_NO_SERVERS;
}

int NamecoinResolver::GetCurrentBlockHeight(uint32_t& height) {
  std::string result, server;
  int rc = ElectrumXRequestAny("blockchain.headers.subscribe", "[]",
                               result, server);
  if (rc != NMC_OK) {
    height = 0;
    return rc;
  }

  // Result looks like: {"height":823456,"hex":"..."}
  // or just the object if extracted after "result":
  size_t pos = result.find("\"height\":");
  if (pos == std::string::npos) {
    // Try parsing as a simple number (some servers return just the header)
    pos = result.find("height");
    if (pos == std::string::npos) {
      height = 0;
      return NMC_ERR_RESOLVE_FAILED;
    }
    pos = result.find(':', pos);
    if (pos == std::string::npos) {
      height = 0;
      return NMC_ERR_RESOLVE_FAILED;
    }
    pos++;
  } else {
    pos += 9;  // skip past "height":
  }

  // Parse the integer
  while (pos < result.size() &&
         (result[pos] == ' ' || result[pos] == '\t'))
    pos++;

  uint32_t h = 0;
  while (pos < result.size() && result[pos] >= '0' && result[pos] <= '9') {
    h = h * 10 + (result[pos] - '0');
    pos++;
  }

  height = h;
  DVLOG(1) << "namecoin: GetCurrentBlockHeight: " << height
           << " from " << server;
  return NMC_OK;
}

// ---------------------------------------------------------------------------
// Internal resolution pipeline
// ---------------------------------------------------------------------------

int NamecoinResolver::ResolveInternal(const std::string& hostname,
                                      NamecoinResolveResult& result) {
  DVLOG(1) << "namecoin: ResolveInternal START " << hostname;

  if (!IsNamecoinHost(hostname)) {
    result.error = "Not a .bit hostname";
    return NMC_ERR_NOT_BIT;
  }

  // Step 1: Build d/name lookup key
  std::string lower = ToLower(hostname);
  // Remove .bit
  std::string without_bit = lower.substr(0, lower.size() - 4);
  // Find apex (last label before .bit)
  size_t dot_pos = without_bit.rfind('.');
  std::string apex;
  if (dot_pos != std::string::npos) {
    apex = without_bit.substr(dot_pos + 1);
  } else {
    apex = without_bit;
  }

  std::string name_path = "d/" + apex;
  DVLOG(1) << "namecoin: " << hostname << " → lookup " << name_path;

  // Step 2: Compute scripthash
  std::string scripthash = ComputeScripthash(name_path);
  if (scripthash.empty()) {
    result.error = "Failed to compute scripthash";
    return NMC_ERR_RESOLVE_FAILED;
  }

  // Step 3: Query history
  std::string history_params = "[\"" + scripthash + "\"]";
  std::string history_json, used_server;
  int rc = ElectrumXRequestAny("blockchain.scripthash.get_history",
                               history_params, history_json, used_server);
  if (rc != NMC_OK) {
    result.error = "ElectrumX servers unreachable";
    return NMC_ERR_NO_SERVERS;
  }

  // Step 4: Parse history — find most recent confirmed tx (highest height)
  // History looks like: [{"tx_hash":"abc","height":123}, ...]
  uint32_t best_height = 0;
  std::string best_tx_hash;

  {
    // Use base::JSONReader for reliable parsing
    std::optional<base::Value> history_val =
        base::JSONReader::Read(history_json, base::JSON_PARSE_RFC);
    if (history_val && history_val->is_list()) {
      for (const auto& entry : history_val->GetList()) {
        if (!entry.is_dict()) continue;
        const base::DictValue& d = entry.GetDict();
        std::optional<int> h = d.FindInt("height");
        const std::string* tx = d.FindString("tx_hash");
        if (h && tx && *h > 0 &&
            static_cast<uint32_t>(*h) > best_height) {
          best_height = static_cast<uint32_t>(*h);
          best_tx_hash = *tx;
        }
      }
    } else {
      // Fallback: manual parsing for the common case where the result
      // is prefixed with whitespace or embedded in the response
      size_t search_pos = 0;
      while (true) {
        size_t hp = history_json.find("\"tx_hash\":\"", search_pos);
        if (hp == std::string::npos) break;
        size_t tx_start = hp + 11;
        size_t tx_end = history_json.find('"', tx_start);
        if (tx_end == std::string::npos) break;

        std::string tx_hash =
            history_json.substr(tx_start, tx_end - tx_start);

        // Find height near this entry
        size_t height_pos = history_json.find("\"height\":", hp);
        if (height_pos != std::string::npos &&
            height_pos < hp + 200) {
          size_t num_start = height_pos + 9;
          while (num_start < history_json.size() &&
                 (history_json[num_start] == ' ' ||
                  history_json[num_start] == '\t'))
            num_start++;
          uint32_t h = 0;
          while (num_start < history_json.size() &&
                 history_json[num_start] >= '0' &&
                 history_json[num_start] <= '9') {
            h = h * 10 + (history_json[num_start] - '0');
            num_start++;
          }
          if (h > best_height) {
            best_height = h;
            best_tx_hash = tx_hash;
          }
        }
        search_pos = tx_end + 1;
      }
    }
  }

  if (best_tx_hash.empty()) {
    result.error = "Name not found on blockchain";
    result.resolved = false;
    LOG(ERROR) << "namecoin: no history for " << name_path;
    return NMC_ERR_NOT_FOUND;
  }

  result.updateHeight = best_height;
  result.txHash = best_tx_hash;
  DVLOG(1) << "namecoin: best tx=" << best_tx_hash
           << " at height=" << best_height;

  // Step 5: Fetch verbose transaction
  std::string tx_params = "[\"" + best_tx_hash + "\",true]";
  std::string tx_json, tx_server;
  rc = ElectrumXRequestAny("blockchain.transaction.get",
                           tx_params, tx_json, tx_server);
  if (rc != NMC_OK) {
    result.error = "ElectrumX tx fetch failed";
    return NMC_ERR_NO_SERVERS;
  }

  DVLOG(1) << "namecoin: tx fetched len=" << tx_json.size();

  // Step 6: Current block height for expiry
  uint32_t current_height = 0;
  GetCurrentBlockHeight(current_height);  // failure is non-fatal
  result.blockHeight = current_height;

  // Step 8: Check expiry BEFORE decoding (fail fast)
  if (current_height > 0 && best_height > 0 &&
      (current_height - best_height) > kNameExpiry) {
    LOG(ERROR) << "namecoin: name " << name_path << " is EXPIRED"
               << " (height=" << best_height
               << ", current=" << current_height
               << ", expired by "
               << ((current_height - best_height) - kNameExpiry)
               << " blocks)";
    result.expired = true;
    result.error = "Namecoin name has expired";
    return NMC_ERR_EXPIRED;
  }

  // Step 7: Decode NAME_UPDATE script from vout
  // Find "hex":"..." values in the verbose tx JSON and try to decode each
  // as a NAME_UPDATE script.
  std::string name_value;
  {
    size_t search_pos = 0;
    while (true) {
      size_t hex_pos = tx_json.find("\"hex\":\"", search_pos);
      if (hex_pos == std::string::npos) break;
      size_t hex_start = hex_pos + 7;
      size_t hex_end = tx_json.find('"', hex_start);
      if (hex_end == std::string::npos) break;

      std::string script_hex =
          tx_json.substr(hex_start, hex_end - hex_start);

      std::string decoded_name, decoded_value, owner_addr;
      if (DecodeNameScriptWithAddress(script_hex, decoded_name,
                                      decoded_value, owner_addr)) {
        if (decoded_name == name_path) {
          name_value = decoded_value;
          if (!owner_addr.empty()) {
            result.ownerAddress = owner_addr;
            DVLOG(1) << "namecoin: owner address for " << name_path
                     << ": " << owner_addr;
          }
          DVLOG(1) << "namecoin: decoded value for " << name_path
                   << ": " << name_value;
          break;
        }
      }
      search_pos = hex_end + 1;
    }
  }

  if (name_value.empty()) {
    result.error = "Could not decode name value from transaction";
    return NMC_ERR_RESOLVE_FAILED;
  }

  // Step 9: Parse value JSON
  rc = ParseNameValue(name_value, hostname, result.nameValue);
  if (rc != NMC_OK) return rc;

  DVLOG(1) << "namecoin: parsed ip=" << result.nameValue.ip
           << " ip6_count=" << result.nameValue.ip6.size();

  // Step 10: Follow alias if needed
  if (!result.nameValue.alias.empty() && max_alias_hops_ > 0) {
    DVLOG(1) << "namecoin: following alias → " << result.nameValue.alias;
    NamecoinNameValue alias_value;
    rc = ResolveAlias(result.nameValue.alias, alias_value,
                      max_alias_hops_ - 1);
    if (rc == NMC_OK) {
      result.nameValue = std::move(alias_value);
    }
  }

  // Step 11: Collect addresses
  if (!result.nameValue.ip.empty()) {
    result.addresses.push_back(result.nameValue.ip);
    DVLOG(1) << "namecoin: resolved " << hostname
             << " → " << result.nameValue.ip;
  }
  for (const auto& addr : result.nameValue.ip6) {
    result.addresses.push_back(addr);
  }

  if (result.addresses.empty() && result.nameValue.translate.empty() &&
      result.nameValue.ns.empty()) {
    result.error = "Name resolved but no usable address found";
    LOG(ERROR) << "namecoin: " << hostname
               << " exists but has no IP/NS/translate";
    return NMC_ERR_NO_ADDRESS;
  }

  // Step 12: Cache TTL from remaining blocks to expiry
  if (current_height > 0 && best_height > 0) {
    uint32_t blocks_used = current_height - best_height;
    uint32_t blocks_remaining =
        (kNameExpiry > blocks_used) ? kNameExpiry - blocks_used : 0;
    // ~10 minutes per block, cap to configured TTL
    uint32_t suggested_ttl =
        std::min(blocks_remaining * 600u, cache_ttl_seconds_);
    result.ttlSeconds = suggested_ttl > 60 ? suggested_ttl : 60;
  } else {
    result.ttlSeconds = cache_ttl_seconds_;
  }

  result.resolved = true;
  DVLOG(1) << "namecoin: SUCCESS " << hostname
           << " ip=" << result.nameValue.ip
           << " ttl=" << result.ttlSeconds << "s";
  return NMC_OK;
}

// ---------------------------------------------------------------------------
// Alias chain resolution
// ---------------------------------------------------------------------------

int NamecoinResolver::ResolveAlias(const std::string& alias,
                                   NamecoinNameValue& result,
                                   int hops_remaining) {
  if (hops_remaining <= 0) {
    LOG(ERROR) << "namecoin: max alias hops reached";
    return NMC_ERR_ALIAS_LOOP;
  }

  if (!IsNamecoinHost(alias)) {
    LOG(ERROR) << "namecoin: alias " << alias << " is not a .bit domain";
    return NMC_ERR_NOT_BIT;
  }

  NamecoinResolveResult alias_result;
  int rc = ResolveInternal(alias, alias_result);
  if (rc != NMC_OK) return rc;

  result = std::move(alias_result.nameValue);
  return NMC_OK;
}

// ---------------------------------------------------------------------------
// Public API: ResolveSync
// ---------------------------------------------------------------------------

int NamecoinResolver::ResolveSync(const std::string& hostname,
                                  NamecoinResolveResult& result) {
  if (!initialized_ || servers_.empty()) {
    // Auto-init with defaults if not explicitly initialized
    if (!initialized_) {
      Init(kDefaultServers);
    }
    if (servers_.empty()) {
      result.error = "No ElectrumX servers configured";
      return NMC_ERR_NO_SERVERS;
    }
  }

  int rc = ResolveInternal(hostname, result);

  // Store in cache on success (for DANE hook-in)
  if (rc == NMC_OK && result.resolved) {
    StoreNameValue(hostname, result.nameValue, result.ownerAddress);
  }

  return rc;
}

// ---------------------------------------------------------------------------
// Static name-value cache
// ---------------------------------------------------------------------------

/* static */
void NamecoinResolver::StoreNameValue(const std::string& hostname,
                                      const NamecoinNameValue& value,
                                      const std::string& owner_address) {
  base::AutoLock lock(GetCacheLock());

  std::string key = ToLower(hostname);
  NameValueCacheEntry entry;
  entry.value = value;
  entry.ownerAddress = owner_address;
  GetCache()[key] = std::move(entry);

  DVLOG(1) << "namecoin: StoreNameValue: cached " << hostname
           << " (tlsa=" << value.tls.size()
           << ", owner=" << owner_address << ")";
}

/* static */
bool NamecoinResolver::GetStoredNameValue(const std::string& hostname,
                                          NamecoinNameValue& out_value,
                                          std::string& out_owner) {
  base::AutoLock lock(GetCacheLock());

  std::string key = ToLower(hostname);
  auto& cache = GetCache();
  auto it = cache.find(key);
  if (it == cache.end()) {
    return false;
  }

  out_value = it->second.value;
  out_owner = it->second.ownerAddress;

  DVLOG(1) << "namecoin: GetStoredNameValue: found " << hostname
           << " (tlsa=" << out_value.tls.size()
           << ", owner=" << out_owner << ")";
  return true;
}

}  // namespace namecoin

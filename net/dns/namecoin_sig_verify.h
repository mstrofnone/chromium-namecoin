// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// Chromium port of gecko-namecoin NmcSigVerify
// Reference: /Users/m/mozilla-central/netwerk/dns/NmcSigVerify.{h,cpp}

#ifndef CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_SIG_VERIFY_H_
#define CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_SIG_VERIFY_H_

/**
 * NmcSigVerify — Namecoin message signature verification
 *
 * Implements Bitcoin-compatible "signmessage" signature verification for
 * Namecoin addresses. Used to verify that the caAIAMessage.txt produced by
 * ncgencert (https://github.com/namecoin/ncgencert) was signed by the
 * private key corresponding to the Namecoin address that controls a domain.
 *
 * Signature format (65 bytes, base64-encoded):
 *   byte 0:     recovery flag (27, 28, 29, or 30; +4 for compressed key)
 *   bytes 1-32: r (big-endian)
 *   bytes 33-64: s (big-endian)
 *
 * Message hashing:
 *   prefix = "\x18Bitcoin Signed Message:\n" + varint(len(message)) + message
 *   hash   = SHA256d(prefix)  (double SHA-256)
 *
 * Address derivation from recovered public key:
 *   1. SHA-256 of compressed public key bytes
 *   2. RIPEMD-160 of step 1
 *   3. Prepend version byte (0x34 = Namecoin mainnet)
 *   4. Checksum = first 4 bytes of SHA256d(versioned payload)
 *   5. Base58Check encode (versioned payload + checksum)
 *
 * Curve: secp256k1
 *   p  = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFC2F
 *   n  = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141
 *   Gx = 79BE667E F9DCBBAC 55A06295 CE870B07 029BFCDB 2DCE28D9 59F2815B 16F81798
 *   Gy = 483ADA77 26A3C465 5DA4FBFC 0E1108A8 FD17B448 A6855419 9C47D08F FB10D4B8
 */

#include <cstdint>
#include <string>

namespace chromium_namecoin {
namespace net {

// 256-bit unsigned integer (4 × uint64_t, little-endian limbs).
struct U256 {
  uint64_t limbs[4];  // limbs[0] = least significant

  U256() { limbs[0] = limbs[1] = limbs[2] = limbs[3] = 0; }

  static U256 fromBE(const uint8_t* bytes);
  void toBE(uint8_t* bytes) const;
  bool isZero() const;
  bool operator==(const U256& o) const;
  bool operator<(const U256& o) const;
  bool operator>=(const U256& o) const;
};

// Affine point on secp256k1.
struct AffPoint {
  U256 x;
  U256 y;
};

// Verify a Namecoin message signature.
//
// |address|    Expected Namecoin address (Base58Check, e.g. "N...")
// |message|    The message that was signed (UTF-8 string)
// |sig_base64| Base64-encoded 65-byte signature
// Returns true if the signature is valid for this address+message pair.
bool NmcVerifyMessageSignature(const std::string& address,
                               const std::string& message,
                               const std::string& sig_base64);

// Recover the Namecoin address from a message signature.
//
// |message|    The signed message
// |sig_base64| Base64-encoded 65-byte signature
// Returns the recovered Namecoin address, or empty string on failure.
std::string NmcRecoverSigningAddress(const std::string& message,
                                     const std::string& sig_base64);

}  // namespace net
}  // namespace chromium_namecoin

#endif  // CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_SIG_VERIFY_H_

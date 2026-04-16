// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// TLS hook: intercepts .bit certificate verification failures and applies
// DANE-TLSA validation from Namecoin blockchain data.
//
// Chromium port of the Firefox DANE hook in
// security/manager/ssl/SSLServerCertVerification.cpp (lines ~831-960).

#include "chromium-namecoin/net/cert/namecoin_cert_verify_proc.h"

#include "base/feature_list.h"
#include "base/logging.h"
#include "chromium-namecoin/net/base/namecoin_features.h"
#include "chromium-namecoin/net/dns/namecoin_dane_validator.h"
#include "chromium-namecoin/net/dns/namecoin_resolver.h"
#include "net/base/net_errors.h"
#include "net/cert/cert_status_flags.h"
#include "net/cert/cert_verify_result.h"
#include "net/cert/x509_certificate.h"
#include "third_party/boringssl/src/include/openssl/pool.h"
#include "third_party/boringssl/src/include/openssl/x509.h"

namespace namecoin {

namespace {

// Convert a Chromium CRYPTO_BUFFER (DER-encoded cert) to a BoringSSL X509*.
// Returns nullptr on failure. Caller owns the result via bssl::UniquePtr.
bssl::UniquePtr<X509> CryptoBufferToX509(const CRYPTO_BUFFER* buffer) {
  const uint8_t* data = CRYPTO_BUFFER_data(buffer);
  size_t len = CRYPTO_BUFFER_len(buffer);
  const uint8_t* ptr = data;
  return bssl::UniquePtr<X509>(d2i_X509(nullptr, &ptr, static_cast<long>(len)));
}

// Build a STACK_OF(X509)* from an X509Certificate's intermediate chain.
// Caller owns the stack and must free it. Individual X509* refs are up_ref'd
// into the stack, so the stack can be freed independently.
// Returns nullptr if allocation fails.
struct StackX509Deleter {
  void operator()(STACK_OF(X509)* sk) const {
    sk_X509_pop_free(sk, X509_free);
  }
};
using ScopedStackX509 = std::unique_ptr<STACK_OF(X509), StackX509Deleter>;

ScopedStackX509 BuildChainStack(net::X509Certificate* cert) {
  STACK_OF(X509)* chain = sk_X509_new_null();
  if (!chain)
    return nullptr;

  for (const auto& intermediate : cert->intermediate_buffers()) {
    bssl::UniquePtr<X509> x509 = CryptoBufferToX509(intermediate.get());
    if (!x509) {
      sk_X509_pop_free(chain, X509_free);
      return nullptr;
    }
    // sk_X509_push takes ownership; we must release from UniquePtr.
    if (!sk_X509_push(chain, x509.get())) {
      sk_X509_pop_free(chain, X509_free);
      return nullptr;
    }
    x509.release();  // Ownership transferred to stack.
  }

  return ScopedStackX509(chain);
}

}  // namespace

// ---------------------------------------------------------------------------
// NamecoinCertVerifyProc
// ---------------------------------------------------------------------------

NamecoinCertVerifyProc::NamecoinCertVerifyProc(
    scoped_refptr<CertVerifyProc> underlying)
    : underlying_(std::move(underlying)) {
  DCHECK(underlying_);
}

NamecoinCertVerifyProc::~NamecoinCertVerifyProc() = default;

int NamecoinCertVerifyProc::VerifyInternal(
    net::X509Certificate* cert,
    const std::string& hostname,
    const std::string& ocsp_response,
    const std::string& sct_list,
    int flags,
    net::CertVerifyResult* verify_result,
    const net::NetLogWithSource& net_log) {
  // Step 1: Run the standard certificate verification.
  int result = underlying_->VerifyInternal(cert, hostname, ocsp_response,
                                           sct_list, flags, verify_result,
                                           net_log);

  // Step 2: Feature gate — bail early if Namecoin is disabled.
  if (!base::FeatureList::IsEnabled(net::features::kNamecoin))
    return result;

  // Step 3: Only intercept .bit domains.
  if (!NamecoinResolver::IsNamecoinHost(hostname))
    return result;

  // Step 4: Only intercept cert authority failures. If standard validation
  // succeeded (or failed for a different reason), don't interfere.
  if (result != net::ERR_CERT_AUTHORITY_INVALID)
    return result;

  // Step 5: Look up cached Namecoin name value (populated during DNS phase).
  NamecoinNameValue nameValue;
  std::string ownerAddress;
  if (!NamecoinResolver::GetStoredNameValue(hostname, nameValue,
                                            ownerAddress)) {
    DVLOG(1) << "NamecoinCertVerifyProc: no stored name value for "
             << hostname << " — cannot DANE-validate";
    return result;
  }

  // Step 6: Convert the leaf cert to BoringSSL X509* for DANE validation.
  bssl::UniquePtr<X509> x509_cert =
      CryptoBufferToX509(cert->cert_buffer());
  if (!x509_cert) {
    LOG(WARNING) << "NamecoinCertVerifyProc: failed to decode leaf cert DER "
                 << "for " << hostname;
    return result;
  }

  // Step 7: Build the intermediate chain stack.
  ScopedStackX509 chain = BuildChainStack(cert);
  if (!chain) {
    LOG(WARNING) << "NamecoinCertVerifyProc: failed to build cert chain stack "
                 << "for " << hostname;
    return result;
  }

  // Step 8: Run DANE-TLSA validation against blockchain records.
  NmcDaneResult dane_result = NmcValidateDane(
      nameValue, x509_cert.get(), chain.get(), hostname, 443, ownerAddress);

  switch (dane_result) {
    case NMC_DANE_OK:
      // DANE validated — override the CA failure.
      //
      // CRITICAL (from Firefox crash #9): verified_cert MUST be populated.
      // In Firefox, an empty builtChainBytesArray caused a crash in
      // Dispatch(). In Chromium, an empty verified_cert triggers assertion
      // failures downstream. Safest: reuse the input cert object.
      DVLOG(1) << "NamecoinCertVerifyProc: DANE-TLSA validation PASSED for "
               << hostname << " — overriding CA failure";

      // Clear authority-related error status bits.
      verify_result->cert_status &= ~net::CERT_STATUS_AUTHORITY_INVALID;

      // Populate verified_cert with the server-presented chain.
      verify_result->verified_cert = cert;
      verify_result->is_issued_by_known_root = false;

      return net::OK;

    case NMC_DANE_FAIL:
      // TLSA records exist but cert doesn't match — hard fail.
      // Do NOT allow click-through: the blockchain explicitly specifies
      // which certs are trusted and this one isn't.
      LOG(WARNING) << "NamecoinCertVerifyProc: DANE-TLSA validation FAILED "
                   << "for " << hostname << " — rejecting connection";
      return net::ERR_CERT_AUTHORITY_INVALID;

    case NMC_DANE_NO_RECORD:
      // No TLSA data in blockchain — fall through to standard error.
      DVLOG(1) << "NamecoinCertVerifyProc: no TLSA records for " << hostname
               << " — falling through to standard error";
      return result;
  }

  // Unreachable, but satisfy the compiler.
  return result;
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

scoped_refptr<net::CertVerifyProc> CreateNamecoinCertVerifyProc(
    scoped_refptr<net::CertVerifyProc> underlying) {
  return base::MakeRefCounted<NamecoinCertVerifyProc>(std::move(underlying));
}

}  // namespace namecoin

// ===========================================================================
// PATCH NOTES — Wiring into Chromium
// ===========================================================================
//
// This CertVerifyProc is designed to WRAP the existing system/builtin
// CertVerifyProc. Non-.bit sites are completely unaffected — the underlying
// verifier handles them and this class returns the result unchanged.
//
// To integrate, wrap the CertVerifyProc at one of these injection points:
//
// Option A: content/browser/network_service_instance_impl.cc
//   At CertVerifyProc creation time, wrap it:
//     auto proc = CreateDefaultCertVerifyProc(...);
//     proc = namecoin::CreateNamecoinCertVerifyProc(std::move(proc));
//   This is the cleanest approach — a single interception point for all
//   profiles and network contexts.
//
// Option B: chrome/browser/net/profile_network_context_service.cc
//   Wrap the CertVerifyProc in the profile's network context configuration.
//   Per-profile, but more complexity.
//
// Option C: Custom CertVerifierFactory
//   Subclass CertVerifierFactory to create a CertVerifier that uses
//   NamecoinCertVerifyProc internally. Most flexible, most invasive.
//
// Recommended: Option A for initial integration.
//
// Key principle: WRAP, don't replace. The underlying CertVerifyProc does
// all the real work. We only intervene for .bit domains with CA failures,
// consulting the blockchain's DANE-TLSA records to determine trust.
// ===========================================================================

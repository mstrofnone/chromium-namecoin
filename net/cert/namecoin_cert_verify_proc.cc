#pragma allow_unsafe_buffers
// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// TLS hook: DANE-TLSA validation for .bit domains.

#include "net/cert/namecoin/namecoin_cert_verify_proc.h"

#include "net/base/namecoin/namecoin_features.h"
#include "net/dns/namecoin/namecoin_dane_validator.h"
#include "net/dns/namecoin/namecoin_resolver.h"

#include "base/feature_list.h"
#include "base/logging.h"
#include "net/base/net_errors.h"
#include "net/cert/cert_verify_result.h"
#include "net/cert/x509_certificate.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/pool.h"
#include "third_party/boringssl/src/include/openssl/x509.h"

namespace namecoin {

namespace {

// Convert a Chromium X509Certificate to a BoringSSL X509*.
// Caller owns the returned pointer (use bssl::UniquePtr<X509>).
bssl::UniquePtr<X509> ChromiumCertToX509(net::X509Certificate* cert) {
  if (!cert || !cert->cert_buffer()) {
    return nullptr;
  }
  const uint8_t* data = CRYPTO_BUFFER_data(cert->cert_buffer());
  size_t len = CRYPTO_BUFFER_len(cert->cert_buffer());
  return bssl::UniquePtr<X509>(d2i_X509(nullptr, &data, len));
}

// Build a STACK_OF(X509)* from intermediate certs.
// Caller must free with sk_X509_pop_free(stack, X509_free).
STACK_OF(X509)* BuildChainStack(net::X509Certificate* cert) {
  STACK_OF(X509)* chain = sk_X509_new_null();
  if (!chain) return nullptr;

  for (const auto& intermediate : cert->intermediate_buffers()) {
    const uint8_t* data = CRYPTO_BUFFER_data(intermediate.get());
    size_t len = CRYPTO_BUFFER_len(intermediate.get());
    X509* x = d2i_X509(nullptr, &data, len);
    if (x) {
      sk_X509_push(chain, x);
    }
  }
  return chain;
}

}  // namespace

int MaybeOverrideWithDane(net::X509Certificate* cert,
                          const std::string& hostname,
                          int original_error,
                          net::CertVerifyResult* verify_result) {
  // Only intervene for .bit domains with authority-invalid errors.
  if (!base::FeatureList::IsEnabled(net::features::kNamecoin)) {
    return original_error;
  }
  if (!NamecoinResolver::IsNamecoinHost(hostname)) {
    return original_error;
  }
  if (original_error != net::ERR_CERT_AUTHORITY_INVALID) {
    return original_error;
  }

  // Retrieve cached name value from DNS resolution phase.
  // In Chromium's multi-process architecture, cert verification may run in a
  // different process (browser/cert verifier service) than DNS resolution
  // (network service), so the in-process cache may be empty. Fall back to a
  // fresh synchronous ElectrumX lookup if needed.
  NamecoinNameValue name_value;
  std::string owner_address;
  if (!NamecoinResolver::GetStoredNameValue(hostname, name_value,
                                            owner_address)) {
    DVLOG(1) << "Namecoin DANE: no cached name value for " << hostname
             << ", doing fresh lookup";
    NamecoinResolveResult resolve_result;
    int nmc_rv = NamecoinResolver::GetInstance()->ResolveSync(
        hostname, resolve_result);
    if (nmc_rv != 0 || !resolve_result.resolved) {
      LOG(ERROR) << "Namecoin DANE: fresh lookup failed for " << hostname
                 << " (nmc_rv=" << nmc_rv << ")";
      return original_error;
    }
    name_value = resolve_result.nameValue;
    owner_address = resolve_result.ownerAddress;
    DVLOG(1) << "Namecoin DANE: fresh lookup got tlsa="
             << name_value.tls.size() << " for " << hostname;
  }

  // Convert cert to BoringSSL types.
  bssl::UniquePtr<X509> x509_cert = ChromiumCertToX509(cert);
  if (!x509_cert) {
    LOG(ERROR) << "Namecoin DANE: failed to convert cert for " << hostname;
    return original_error;
  }

  STACK_OF(X509)* chain = BuildChainStack(cert);
  if (!chain) {
    LOG(ERROR) << "Namecoin DANE: failed to build chain for " << hostname;
    return original_error;
  }

  // Run DANE validation.
  NmcDaneResult dane_result = NmcValidateDane(
      name_value, x509_cert.get(), chain, hostname, 443, owner_address);

  sk_X509_pop_free(chain, X509_free);

  switch (dane_result) {
    case NMC_DANE_OK:
      DVLOG(1) << "Namecoin DANE: validated " << hostname << " via blockchain";
      // CRITICAL (Firefox crash #9): must populate verified_cert.
      verify_result->verified_cert = cert;
      verify_result->cert_status &= ~net::CERT_STATUS_AUTHORITY_INVALID;
      verify_result->is_issued_by_known_root = false;
      return net::OK;

    case NMC_DANE_FAIL:
      LOG(WARNING) << "Namecoin DANE: HARD FAIL for " << hostname
                   << " — TLSA records exist but no match";
      return net::ERR_CERT_AUTHORITY_INVALID;

    case NMC_DANE_NO_RECORD:
      DVLOG(1) << "Namecoin DANE: no DANE records for " << hostname
               << ", falling through to standard error";
      return original_error;
  }

  return original_error;
}

}  // namespace namecoin

// ===========================================================================
// INTEGRATION NOTES
// ===========================================================================
//
// This is a standalone function, not a CertVerifyProc subclass.
// Integration approach: patch net/cert/cert_verify_proc.cc's Verify()
// method to call MaybeOverrideWithDane() when the standard verification
// returns ERR_CERT_AUTHORITY_INVALID for a .bit hostname.
//
// PATCH POINT in net/cert/cert_verify_proc.cc, CertVerifyProc::Verify():
//
//   #include "net/cert/namecoin/namecoin_cert_verify_proc.h"
//   ...
//   // After VerifyInternal() returns:
//   if (rv == ERR_CERT_AUTHORITY_INVALID) {
//     rv = namecoin::MaybeOverrideWithDane(cert, hostname, rv, verify_result);
//   }
//
// Alternatively, patch the CertVerifier layer (MultiThreadedCertVerifier
// or CachingCertVerifier) for the same effect.
// ===========================================================================

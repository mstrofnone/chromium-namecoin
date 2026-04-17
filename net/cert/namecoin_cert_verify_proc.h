// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// TLS hook: intercepts .bit certificate verification failures and applies
// DANE-TLSA validation from Namecoin blockchain data.

#ifndef NET_CERT_NAMECOIN_NAMECOIN_CERT_VERIFY_PROC_H_
#define NET_CERT_NAMECOIN_NAMECOIN_CERT_VERIFY_PROC_H_

#include "net/base/net_export.h"
#include "net/cert/cert_verifier.h"

namespace net {
class X509Certificate;
class CertVerifyResult;
class NetLogWithSource;
}  // namespace net

namespace namecoin {

// Post-verification DANE check for .bit domains.
// Call this after standard cert verification fails with
// ERR_CERT_AUTHORITY_INVALID. If the domain is .bit and DANE validates,
// returns net::OK and updates verify_result. Otherwise returns the
// original error unchanged.
NET_EXPORT int MaybeOverrideWithDane(net::X509Certificate* cert,
                          const std::string& hostname,
                          int original_error,
                          net::CertVerifyResult* verify_result);

}  // namespace namecoin

#endif  // NET_CERT_NAMECOIN_NAMECOIN_CERT_VERIFY_PROC_H_

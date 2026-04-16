// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// TLS hook: intercepts .bit certificate verification failures and applies
// DANE-TLSA validation from Namecoin blockchain data.
//
// This is the Chromium equivalent of the Firefox DANE hook in
// SSLServerCertVerification.cpp (lines ~831-960). Where Firefox hooks into
// the AuthCertificate callback, Chromium hooks at the CertVerifyProc layer.

#ifndef CHROMIUM_NAMECOIN_NET_CERT_NAMECOIN_CERT_VERIFY_PROC_H_
#define CHROMIUM_NAMECOIN_NET_CERT_NAMECOIN_CERT_VERIFY_PROC_H_

#include "base/memory/scoped_refptr.h"
#include "net/cert/cert_verify_proc.h"

namespace namecoin {

// Wraps an existing CertVerifyProc. For .bit domains where standard
// CA validation fails (ERR_CERT_AUTHORITY_INVALID), consults the
// Namecoin blockchain's DANE-TLSA records to determine trust.
//
// Non-.bit domains pass through to the underlying verifier unmodified.
class NamecoinCertVerifyProc : public net::CertVerifyProc {
 public:
  // |underlying| is the standard CertVerifyProc (system/builtin).
  explicit NamecoinCertVerifyProc(scoped_refptr<CertVerifyProc> underlying);

  NamecoinCertVerifyProc(const NamecoinCertVerifyProc&) = delete;
  NamecoinCertVerifyProc& operator=(const NamecoinCertVerifyProc&) = delete;

 protected:
  ~NamecoinCertVerifyProc() override;

  int VerifyInternal(net::X509Certificate* cert,
                     const std::string& hostname,
                     const std::string& ocsp_response,
                     const std::string& sct_list,
                     int flags,
                     net::CertVerifyResult* verify_result,
                     const net::NetLogWithSource& net_log) override;

 private:
  scoped_refptr<CertVerifyProc> underlying_;
};

// Creates a NamecoinCertVerifyProc wrapping the given underlying verifier.
// Convenience factory for wiring into Chromium's cert verifier creation path.
scoped_refptr<net::CertVerifyProc> CreateNamecoinCertVerifyProc(
    scoped_refptr<net::CertVerifyProc> underlying);

}  // namespace namecoin

#endif  // CHROMIUM_NAMECOIN_NET_CERT_NAMECOIN_CERT_VERIFY_PROC_H_

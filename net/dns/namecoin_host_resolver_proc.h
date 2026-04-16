// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// DNS hook: intercepts .bit hostname resolution and delegates to NamecoinResolver.

#ifndef CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_HOST_RESOLVER_PROC_H_
#define CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_HOST_RESOLVER_PROC_H_

#include "net/dns/host_resolver_proc.h"

namespace namecoin {

// Subclass of net::HostResolverProc that intercepts .bit domains
// and resolves them via Namecoin's blockchain (ElectrumX).
// Non-.bit domains are delegated to the previous resolver proc (system DNS).
class NamecoinHostResolverProc : public net::HostResolverProc {
 public:
  // |previous| is the fallback resolver for non-.bit hosts (usually system DNS).
  explicit NamecoinHostResolverProc(scoped_refptr<HostResolverProc> previous);

  // net::HostResolverProc:
  int Resolve(const std::string& host,
              net::AddressFamily address_family,
              net::HostResolverFlags host_resolver_flags,
              net::AddressList* addrlist,
              int* os_error) override;

 private:
  ~NamecoinHostResolverProc() override;
};

// Creates and installs the Namecoin resolver proc as the system-wide
// HostResolverProc, wrapping the current default.
void InstallNamecoinHostResolverProc();

}  // namespace namecoin

#endif  // CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_HOST_RESOLVER_PROC_H_

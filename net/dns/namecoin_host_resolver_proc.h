// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// DNS hook: intercepts .bit hostname resolution and delegates to NamecoinResolver.

#ifndef NET_DNS_NAMECOIN_NAMECOIN_HOST_RESOLVER_PROC_H_
#define NET_DNS_NAMECOIN_NAMECOIN_HOST_RESOLVER_PROC_H_

#include "net/base/net_export.h"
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

// Factory: creates a NamecoinHostResolverProc wrapping |previous|.
// Pass to HostResolver::ManagerOptions::proc or ScopedDefaultHostResolverProc.
NET_EXPORT scoped_refptr<NamecoinHostResolverProc>
CreateNamecoinHostResolverProc(
    scoped_refptr<net::HostResolverProc> previous);

// Installs a NamecoinHostResolverProc as the global default resolver proc.
// Wraps the existing default proc (if any) so non-.bit domains still work.
// Called once at startup when the Namecoin feature is enabled.
NET_EXPORT void InstallNamecoinDefaultResolverProc();

}  // namespace namecoin

#endif  // NET_DNS_NAMECOIN_NAMECOIN_HOST_RESOLVER_PROC_H_

#pragma allow_unsafe_buffers
// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// DNS hook: intercepts .bit hostname resolution and delegates to NamecoinResolver.

#include "net/dns/namecoin/namecoin_host_resolver_proc.h"

#include "net/base/namecoin/namecoin_features.h"
#include "net/dns/namecoin/namecoin_resolver.h"

#include "base/feature_list.h"
#include "base/logging.h"
#include "base/no_destructor.h"
#include "net/base/address_list.h"
#include "net/base/ip_address.h"
#include "net/base/ip_endpoint.h"
#include "net/base/net_errors.h"
#include "net/dns/host_resolver_proc.h"

namespace namecoin {

// ---------------------------------------------------------------------------
// NamecoinHostResolverProc
// ---------------------------------------------------------------------------

NamecoinHostResolverProc::NamecoinHostResolverProc(
    scoped_refptr<HostResolverProc> previous)
    : HostResolverProc(std::move(previous)) {}

NamecoinHostResolverProc::~NamecoinHostResolverProc() = default;

int NamecoinHostResolverProc::Resolve(
    const std::string& host,
    net::AddressFamily address_family,
    net::HostResolverFlags host_resolver_flags,
    net::AddressList* addrlist,
    int* os_error) {
  // 1. Feature gate — if Namecoin is disabled, fall through to system DNS.
  if (!base::FeatureList::IsEnabled(net::features::kNamecoin)) {
    return ResolveUsingPrevious(host, address_family, host_resolver_flags,
                                addrlist, os_error);
  }

  // 2. Only intercept .bit hostnames.
  if (!NamecoinResolver::IsNamecoinHost(host)) {
    return ResolveUsingPrevious(host, address_family, host_resolver_flags,
                                addrlist, os_error);
  }

  // 3. Resolve via Namecoin blockchain (synchronous, blocks DNS thread).
  NamecoinResolveResult result;
  int nmc_rv = NamecoinResolver::GetInstance()->ResolveSync(host, result);
  if (nmc_rv != 0 || !result.resolved) {
    LOG(ERROR) << "Namecoin: failed to resolve " << host
               << " (nmc_rv=" << nmc_rv
               << ", error=" << result.error << ")";
    if (os_error)
      *os_error = 0;
    return net::ERR_NAME_NOT_RESOLVED;
  }

  // 4. Expired names MUST NOT resolve (Namecoin consensus rule: names expire
  //    after ~36000 blocks without renewal).
  if (result.expired) {
    LOG(ERROR) << "Namecoin: name " << host << " is expired"
               << " (update_height=" << result.updateHeight
               << ", block_height=" << result.blockHeight << ")";
    if (os_error)
      *os_error = 0;
    return net::ERR_NAME_NOT_RESOLVED;
  }

  // 5. Cache the full name value + owner for the TLS/DANE verification hook.
  NamecoinResolver::StoreNameValue(host, result.nameValue,
                                   result.ownerAddress);

  // 6. Convert string addresses to IPEndPoints for the AddressList.
  std::vector<net::IPEndPoint> endpoints;
  for (const auto& addr_str : result.addresses) {
    net::IPAddress ip_address;
    if (!ip_address.AssignFromIPLiteral(addr_str)) {
      LOG(ERROR) << "Namecoin: invalid IP address \"" << addr_str
                 << "\" in resolution for " << host;
      continue;
    }

    // Respect the requested address family filter.
    if (address_family == net::ADDRESS_FAMILY_IPV4 &&
        !ip_address.IsIPv4()) {
      continue;
    }
    if (address_family == net::ADDRESS_FAMILY_IPV6 &&
        !ip_address.IsIPv6()) {
      continue;
    }

    endpoints.emplace_back(ip_address, /*port=*/0);
  }

  if (endpoints.empty()) {
    LOG(ERROR) << "Namecoin: resolved " << host
               << " but no usable addresses for requested family";
    if (os_error)
      *os_error = 0;
    return net::ERR_NAME_NOT_RESOLVED;
  }

  *addrlist = net::AddressList(endpoints[0]);
  for (size_t i = 1; i < endpoints.size(); ++i) {
    addrlist->push_back(endpoints[i]);
  }

  DVLOG(1) << "Namecoin: resolved " << host << " → "
           << endpoints.size() << " address(es)"
           << " [tx=" << result.txHash
           << ", height=" << result.updateHeight << "]";

  if (os_error)
    *os_error = 0;
  return net::OK;
}

// ---------------------------------------------------------------------------
// InstallNamecoinHostResolverProc
// ---------------------------------------------------------------------------

scoped_refptr<NamecoinHostResolverProc> CreateNamecoinHostResolverProc(
    scoped_refptr<net::HostResolverProc> previous) {
  return base::MakeRefCounted<NamecoinHostResolverProc>(std::move(previous));
}

void InstallNamecoinDefaultResolverProc() {
  scoped_refptr<net::HostResolverProc> previous(
      net::HostResolverProc::GetDefault());
  // Static ref ensures the proc lives for the process lifetime.
  // Wrapped in NoDestructor to avoid -Wexit-time-destructors.
  static base::NoDestructor<scoped_refptr<NamecoinHostResolverProc>>
      g_namecoin_proc(
          base::MakeRefCounted<NamecoinHostResolverProc>(std::move(previous)));
  net::HostResolverProc::SetDefault(g_namecoin_proc->get());
}

}  // namespace namecoin

// ===========================================================================
// PATCH NOTES — Wiring this into Chromium
// ===========================================================================
//
// NamecoinHostResolverProc hooks into Chromium via the HostResolverProc
// extension point (net/dns/host_resolver_proc.h). This is the simplest
// integration path — no core Chromium code needs modification, just one
// call from the browser startup sequence.
//
// WHERE TO CALL InstallNamecoinHostResolverProc():
//
//   chrome/browser/chrome_browser_main.cc
//     — in ChromeBrowserMainParts::PreMainMessageLoopRunImpl(),
//       after IOThread is created but before any DNS resolution occurs.
//
//   Or equivalently:
//   chrome/browser/net/chrome_mojo_proxy_resolver_factory.cc
//     — early in the network service setup.
//
// PATCH POINT:
//   After Chrome creates its HostResolverManager (which reads the default
//   HostResolverProc), call:
//
//     #include "net/dns/namecoin/namecoin_host_resolver_proc.h"
//     ...
//     namecoin::InstallNamecoinHostResolverProc();
//
//   The proc must be installed BEFORE any HostResolver instances are created,
//   since HostResolverManager snapshots the default proc at construction time.
//
// ALTERNATIVE — HostResolver::ManagerOptions:
//   Instead of the global SetDefault() approach, you can pass a
//   HostResolverProc directly via HostResolver::ManagerOptions::proc
//   when creating the HostResolverManager in ChromeBrowserMainParts.
//   This is more surgical but requires touching ChromeBrowserMainParts
//   or SystemNetworkContextManager setup code directly:
//
//     auto options = net::HostResolver::ManagerOptions();
//     options.proc = base::MakeRefCounted<namecoin::NamecoinHostResolverProc>(
//         net::HostResolverProc::GetDefault());
//     // Pass options to HostResolverManager constructor
//
// Both approaches are valid. SetDefault() is lower-touch; ManagerOptions
// is more explicit and avoids global state.
// ===========================================================================

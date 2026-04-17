// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
#ifndef NET_BASE_NAMECOIN_NAMECOIN_FEATURES_H_
#define NET_BASE_NAMECOIN_NAMECOIN_FEATURES_H_

#include "base/feature_list.h"
#include "net/base/net_export.h"

namespace net::features {

// Master on/off switch for Namecoin .bit resolution and DANE-TLSA validation.
// Disabled by default; enable via --enable-features=Namecoin or chrome://flags.
NET_EXPORT BASE_DECLARE_FEATURE(kNamecoin);

}  // namespace net::features

#endif  // NET_BASE_NAMECOIN_NAMECOIN_FEATURES_H_

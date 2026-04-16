// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
#ifndef CHROMIUM_NAMECOIN_NET_BASE_NAMECOIN_FEATURES_H_
#define CHROMIUM_NAMECOIN_NET_BASE_NAMECOIN_FEATURES_H_

#include "base/feature_list.h"

namespace net::features {

// Master on/off switch for Namecoin .bit resolution and DANE-TLSA validation.
// Disabled by default; enable via --enable-features=Namecoin or chrome://flags.
BASE_DECLARE_FEATURE(kNamecoin);

}  // namespace net::features

#endif  // CHROMIUM_NAMECOIN_NET_BASE_NAMECOIN_FEATURES_H_

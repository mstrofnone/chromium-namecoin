#pragma allow_unsafe_buffers
// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
#include "net/base/namecoin/namecoin_features.h"

#include "base/feature_list.h"

namespace net::features {

BASE_FEATURE(kNamecoin, "Namecoin", base::FEATURE_DISABLED_BY_DEFAULT);

}  // namespace net::features

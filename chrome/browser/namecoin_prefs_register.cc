// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
#include "chromium-namecoin/chrome/browser/namecoin_prefs_register.h"

#include "chromium-namecoin/chrome/browser/namecoin_pref_names.h"
#include "components/prefs/pref_registry_simple.h"

namespace namecoin {

void RegisterNamecoinPrefs(PrefRegistrySimple* registry) {
  registry->RegisterBooleanPref(prefs::kEnabled, false);
  registry->RegisterStringPref(prefs::kElectrumXServers, "");
  registry->RegisterIntegerPref(prefs::kCacheTtlSeconds, 3600);
  registry->RegisterIntegerPref(prefs::kMaxAliasHops, 5);
  registry->RegisterIntegerPref(prefs::kConnectionTimeoutMs, 10000);
  registry->RegisterBooleanPref(prefs::kRequireTls, true);
}

}  // namespace namecoin

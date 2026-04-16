// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
#ifndef CHROMIUM_NAMECOIN_CHROME_BROWSER_NAMECOIN_PREFS_REGISTER_H_
#define CHROMIUM_NAMECOIN_CHROME_BROWSER_NAMECOIN_PREFS_REGISTER_H_

class PrefRegistrySimple;

namespace namecoin {

// Registers all Namecoin-related preferences with their default values.
void RegisterNamecoinPrefs(PrefRegistrySimple* registry);

}  // namespace namecoin

#endif  // CHROMIUM_NAMECOIN_CHROME_BROWSER_NAMECOIN_PREFS_REGISTER_H_

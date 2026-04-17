// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
#ifndef CHROME_BROWSER_NAMECOIN_NAMECOIN_PREFS_REGISTER_H_
#define CHROME_BROWSER_NAMECOIN_NAMECOIN_PREFS_REGISTER_H_

class PrefRegistrySimple;

namespace namecoin {

// Registers all Namecoin-related preferences with their default values.
void RegisterNamecoinPrefs(PrefRegistrySimple* registry);

}  // namespace namecoin

#endif  // CHROME_BROWSER_NAMECOIN_NAMECOIN_PREFS_REGISTER_H_

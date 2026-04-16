// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
#ifndef CHROMIUM_NAMECOIN_CHROME_BROWSER_NAMECOIN_PREF_NAMES_H_
#define CHROMIUM_NAMECOIN_CHROME_BROWSER_NAMECOIN_PREF_NAMES_H_

namespace namecoin::prefs {

// Whether Namecoin .bit resolution is enabled.
// Type: bool. Default: false.
inline constexpr char kEnabled[] = "namecoin.enabled";

// Comma-separated list of ElectrumX server URLs (ws:// or wss://).
// Type: string. Default: "" (empty — user must configure).
// Example: "wss://electrum.namecoin.org:50004"
inline constexpr char kElectrumXServers[] = "namecoin.electrumx_servers";

// How long to cache resolved name → address mappings (seconds).
// Type: int. Default: 3600 (1 hour).
inline constexpr char kCacheTtlSeconds[] = "namecoin.cache_ttl_seconds";

// Maximum number of alias (CNAME-like) hops to follow during resolution.
// Prevents infinite loops. Type: int. Default: 5.
inline constexpr char kMaxAliasHops[] = "namecoin.max_alias_hops";

// Timeout for ElectrumX connections and queries (milliseconds).
// Type: int. Default: 10000 (10 seconds).
inline constexpr char kConnectionTimeoutMs[] = "namecoin.connection_timeout_ms";

// Whether to require TLS (wss://) for ElectrumX connections.
// Type: bool. Default: true.
inline constexpr char kRequireTls[] = "namecoin.require_tls";

}  // namespace namecoin::prefs

#endif  // CHROMIUM_NAMECOIN_CHROME_BROWSER_NAMECOIN_PREF_NAMES_H_

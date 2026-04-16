// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// Chromium port of gecko-namecoin nsNamecoinErrors
// Reference: /Users/m/mozilla-central/netwerk/dns/nsNamecoinErrors.h

#ifndef CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_ERRORS_H_
#define CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_ERRORS_H_

/**
 * Namecoin-specific error codes for the Chromium resolver.
 *
 * These mirror the Firefox module-77 error codes but use simple integer
 * constants instead of NS_ERROR macros.  Positive = success, negative = error.
 */

// Success
constexpr int NMC_OK = 0;

// All configured ElectrumX servers are unreachable.
constexpr int NMC_ERR_NO_SERVERS = -1;

// Name not found on the Namecoin blockchain (empty scripthash history).
constexpr int NMC_ERR_NOT_FOUND = -2;

// Name exists but has expired (> 36 000 blocks since last update).
constexpr int NMC_ERR_EXPIRED = -3;

// Name resolved but contains no usable address (no ip/ip6/ns/translate).
constexpr int NMC_ERR_NO_ADDRESS = -4;

// DANE/TLSA validation failed (Phase 2).
constexpr int NMC_ERR_DANE_FAIL = -5;

// Generic resolution failure (JSON parse error, script decode error, etc.).
constexpr int NMC_ERR_RESOLVE_FAILED = -6;

// Connection to ElectrumX timed out.
constexpr int NMC_ERR_TIMEOUT = -7;

// WebSocket handshake rejected by the ElectrumX server.
constexpr int NMC_ERR_WS_HANDSHAKE = -8;

// Alias chain exceeded maximum allowed hops.
constexpr int NMC_ERR_ALIAS_LOOP = -9;

// Not a .bit hostname.
constexpr int NMC_ERR_NOT_BIT = -10;

#endif  // CHROMIUM_NAMECOIN_NET_DNS_NAMECOIN_ERRORS_H_

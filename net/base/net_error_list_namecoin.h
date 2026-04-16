// Copyright 2026 The Chromium Authors. See chromium-namecoin for license info.
// Namecoin-specific net error codes.
// These use negative integers starting at -2001 (avoiding collision with
// Chromium's built-in error codes which go up to about -900).

#ifndef CHROMIUM_NAMECOIN_NET_BASE_NET_ERROR_LIST_NAMECOIN_H_
#define CHROMIUM_NAMECOIN_NET_BASE_NET_ERROR_LIST_NAMECOIN_H_

// DANE validation failed: TLSA records existed but no certificate matched.
// Hard failure — no user bypass allowed.
NET_ERROR(NAMECOIN_DANE_FAIL, -2001)

// The .bit name was found in the blockchain but has expired (> 36,000 blocks
// since last update).
NET_ERROR(NAMECOIN_NAME_EXPIRED, -2002)

// ElectrumX connection or query failed.
NET_ERROR(NAMECOIN_RESOLVE_FAILED, -2003)

// No ElectrumX servers configured or all servers unreachable.
NET_ERROR(NAMECOIN_NO_SERVERS, -2004)

#endif  // CHROMIUM_NAMECOIN_NET_BASE_NET_ERROR_LIST_NAMECOIN_H_

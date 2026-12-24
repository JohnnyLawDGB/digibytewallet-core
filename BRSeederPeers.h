//
//  BRSeederPeers.h
//
//  The seeder's peer list (https://api.digiscope.me/api/peers?capability=filter): which peers
//  it adds to the manager's candidate pool, tagged with which services, and when the cached list
//  is fetched again. The wallet's first choice is always the peer canon (BRPeerCanon.h); the
//  seeder's filter-validated peers are added beside it at every sync start, so the wallet still
//  has filter peers when the canon cannot be reached. Both platforms must add the same peers
//  with the same service bits, or the filter-first selection picks differently.
//
//  Until 2026-10 these rules lived in Android-only code: the service parse in
//  PeerServicesPolicy.kt (parseSeederServicesHex), the default tag in the JNI bridge
//  (jni_peer.c, INJECT_DEFAULT_SERVICES) and the refresh interval in SyncService.kt.
//  Each is now the one copy on both platforms: iOS imports these functions, and Android calls
//  them through JNI (jni_seeder_peers.c: BRSeederShouldRefresh replaced
//  SeederRefreshPolicy.isStale, which took the interval as an argument; every caller passed one
//  hour. BRSeederServicesParse replaced parseSeederServicesHex, and jni_peer.c's injectPeerByIp
//  tags and adds with BRSeederPeerServices, BRSeederPeerAddress and BRSeederPeerAdd).
//
//  The rules:
//    - services_hex: ASCII-trimmed, one leading "0x"/"0X" removed, then 1 to 16 hex digits with
//      a value that fits a signed 64-bit integer (Kotlin's Long). Anything else is 0, "unknown";
//    - a peer whose services are unknown (0) is added tagged BR_PEER_CANON_SERVICES (full blocks
//      + compact filters), never as bloom-only: the wallet is filter-only, and an untagged peer
//      must still count toward the filter-first pool;
//    - only an IPv4 dotted-quad literal is added (the seeder serves IPv4), as IPv4-mapped;
//    - the cached list is fetched again when it is empty or older than
//      BR_SEEDER_REFRESH_MS (one hour);
//    - one seeder answer contributes at most BR_SEEDER_MAX_PEERS peers (the first ones listed),
//      and a cached pool that merges answers holds at most BR_SEEDER_POOL_MAX_PEERS, dropping
//      its oldest entries to make room. The answer's size was the only bound before 2026-11
//      (256 KiB on Android: room for some 14,000 minimal entries), each stored, merged into a
//      pool that only grew, and added one by one. The seeder serves a few dozen.
//  The Kotlin parse (trim(), removePrefix("0x"), removePrefix("0X"), toLongOrNull(16)) read more
//  than this, and those forms are now 0: a sign ("-1" was -1, every service bit; "+44d" was
//  0x44d), leading zeros past 16 digits, a second prefix ("0x0X44d" was 0x44d), non-ASCII digits
//  (Character.digit reads fullwidth and other Unicode digits) and non-ASCII or U+001C..U+001F
//  space around the value. The seeder writes plain "0x44d", which both read the same.
//
//  An own-node in exclusive mode adds no seeder peer at all; that state is the platform's (it
//  pins the node), so the platform skips this call then.
//
//  Host KAT: digibytewallet-android native/src/test/host/seeder_peers_kat/. Four comparison
//  seams, each failing only its own cases: SEEDER_PEERS_RED (the service parse and tag),
//  SEEDER_SERVICES_RED (the Kotlin parse's ASCII leniencies), SEEDER_REFRESH_RED (the
//  refresh decision) and SEEDER_CAP_RED (no bound on an answer or on a pool).
//  Header-only, static inline.
//

#ifndef BRSeederPeers_h
#define BRSeederPeers_h

#include "BRPeerManager.h"
#include "BRPeerCanon.h"
#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// How long a fetched seeder list is used before it is fetched again: one hour.
#define BR_SEEDER_REFRESH_MS 3600000LL

// The most peers one seeder answer contributes. The seeder serves a few dozen filter peers; a
// thousand leaves room for growth and keeps the work of one answer small.
#define BR_SEEDER_MAX_PEERS 1024

// The most peers a cached pool holds when it merges answers over time (Android's general pool).
#define BR_SEEDER_POOL_MAX_PEERS 4096

static inline int _BRSeederIsSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

// The seeder's services_hex, as service bits; 0 when it is absent or cannot be read.
static inline uint64_t BRSeederServicesParse(const char *s, size_t len)
{
    size_t a = 0, b = len, i;
    uint64_t v = 0;

#ifdef SEEDER_SERVICES_RED
    int neg = 0;
#endif

    if (! s) return 0;
    while (a < b && _BRSeederIsSpace(s[a])) a++;
    while (b > a && _BRSeederIsSpace(s[b - 1])) b--;
#if defined(SEEDER_PEERS_RED)
    // RED ARM SEAM (seeder_peers_kat): the prefix is not removed, so "0x44d" reads as 0.
#elif defined(SEEDER_SERVICES_RED)
    // RED ARM SEAM (seeder_peers_kat): the Kotlin copy's ASCII leniencies (Android's
    // parseSeederServicesHex): "0x" and then "0X" removed, a sign, any number of leading zeros.
    if (b - a >= 2 && s[a] == '0' && s[a + 1] == 'x') a += 2;
    if (b - a >= 2 && s[a] == '0' && s[a + 1] == 'X') a += 2;
    if (b - a >= 2 && (s[a] == '+' || s[a] == '-')) neg = (s[a++] == '-');
    while (b - a > 16 && s[a] == '0') a++;
#else
    if (b - a >= 2 && s[a] == '0' && (s[a + 1] == 'x' || s[a + 1] == 'X')) a += 2;
#endif
    if (a == b || b - a > 16) return 0;
    for (i = a; i < b; i++) {
        char c = s[i];
        int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
        if (d < 0) return 0;
        v = v << 4 | (uint64_t)d;
    }
#ifdef SEEDER_SERVICES_RED
    if (neg) return (v > (uint64_t)INT64_MAX + 1) ? 0 : (uint64_t)0 - v;
#endif
    return (v > (uint64_t)INT64_MAX) ? 0 : v;
}

// The service bits a seeder peer is added with: its own, or the canon's when unknown.
static inline uint64_t BRSeederPeerServices(uint64_t parsed)
{
#ifdef SEEDER_PEERS_RED
    return parsed;                      // RED: an unknown peer is added with no services at all
#else
    return parsed != 0 ? parsed : (uint64_t)BR_PEER_CANON_SERVICES;
#endif
}

// Whether a cached list fetched at lastFetchMs (0: never) is fetched again at nowMs: it is
// empty, or more than BR_SEEDER_REFRESH_MS old (exactly one hour old is kept). A clock that went
// back gives a negative age, which keeps the list. Time differences wrap as Kotlin's Long does.
static inline int BRSeederShouldRefresh(int64_t lastFetchMs, int64_t nowMs, size_t cachedCount)
{
    int64_t age = (int64_t)((uint64_t)nowMs - (uint64_t)lastFetchMs);
#ifdef SEEDER_REFRESH_RED
    // RED ARM SEAM (seeder_peers_kat): an empty cache waits out the hour, and an hour-old list is
    // refetched. Only the hour half is history: SyncWorker compared with ">=" before Android #187,
    // but it fetched at once when nothing was cached.
    (void)cachedCount;
    return age >= BR_SEEDER_REFRESH_MS;
#else
    return cachedCount == 0 || age > BR_SEEDER_REFRESH_MS;
#endif
}

// How many of an answer's `listed` peers are taken: the first BR_SEEDER_MAX_PEERS at most. The
// platform reads, stores and adds only that many, whatever the answer holds.
static inline size_t BRSeederPeersAccepted(size_t listed)
{
#ifdef SEEDER_CAP_RED
    return listed;                      // RED ARM SEAM (seeder_peers_kat): every listed peer is taken
#else
    return listed < (size_t)BR_SEEDER_MAX_PEERS ? listed : (size_t)BR_SEEDER_MAX_PEERS;
#endif
}

// How many of its OLDEST entries a pool of `pooled` peers drops so that `adding` new ones fit
// within BR_SEEDER_POOL_MAX_PEERS. Never more than `pooled`: when `adding` alone is over the
// limit the whole pool goes, and the caller adds only what BRSeederPeersAccepted allows.
static inline size_t BRSeederPoolDrop(size_t pooled, size_t adding)
{
#ifdef SEEDER_CAP_RED
    (void)pooled; (void)adding;
    return 0;                           // RED ARM SEAM (seeder_peers_kat): the pool only grows
#else
    size_t room;

    if (pooled > (size_t)BR_SEEDER_POOL_MAX_PEERS) {                    // an older, unbounded pool
        if (adding >= (size_t)BR_SEEDER_POOL_MAX_PEERS) return pooled;
        return pooled - ((size_t)BR_SEEDER_POOL_MAX_PEERS - adding);
    }
    room = (size_t)BR_SEEDER_POOL_MAX_PEERS - pooled;
    if (adding <= room) return 0;
    return (adding - room < pooled) ? adding - room : pooled;
#endif
}

// Parses an IPv4 dotted-quad literal into the manager's IPv4-mapped form. Returns 1 on success.
static inline int BRSeederPeerAddress(const char *ipv4, UInt128 *out)
{
    struct in_addr a;
    if (! ipv4 || ! out || inet_pton(AF_INET, ipv4, &a) != 1) return 0;
    *out = UINT128_ZERO;
    out->u16[5] = 0xffff;
    memcpy(&out->u32[3], &a, 4);
    return 1;
}

// Adds one seeder peer to the manager's candidate pool, through BRPeerManagerAddPeer. Returns 1 if
// newly added, 0 if it was already known, the full list keeps it out (BRPeerListCap.h: it is not
// newer than the oldest unprotected peer), or ipv4 is not an IPv4 literal.
static inline int BRSeederPeerAdd(BRPeerManager *manager, const char *ipv4, uint16_t port, uint64_t parsedServices)
{
    UInt128 addr;
    if (! manager || ! BRSeederPeerAddress(ipv4, &addr)) return 0;
    return BRPeerManagerAddPeer(manager, addr, port, BRSeederPeerServices(parsedServices));
}

#ifdef __cplusplus
}
#endif

#endif // BRSeederPeers_h

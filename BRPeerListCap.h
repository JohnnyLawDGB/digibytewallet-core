//
//  BRPeerListCap.h
//
//  The limit on the peer manager's candidate list (manager->peers), and where a new peer goes
//  when the list is full (PEER-LIST-CAP-ON-ADD).
//
//  Until 2026-12 the limit was a literal 2500 in one caller, _peerRelayedPeers (sort newest
//  first, truncate), and the bridge restated it as SAVED_PEERS_MAX_COUNT. Every other way in
//  added without a bound: BRPeerManagerAddPeer (the canon, the seeder's peers, the own node),
//  the DNS seed threads and the saved list given to BRPeerManagerNew. The seeder's limits
//  (BRSeederPeers.h) bound what one answer and one cached pool contribute, not the list itself.
//  The limit is now stated once, here, and applied by the one add every path goes through
//  (_BRPeerManagerAddPeer), by the relayed-peers trim and by BRPeerManagerNew. The bridge's
//  SAVED_PEERS_MAX_COUNT is defined as this value.
//
//  The rule at the limit is the one the relayed-peers trim always applied: the list keeps its
//  newest peers. A new peer replaces the OLDEST peer in the list when that one is older than it,
//  and is refused otherwise (a sort by timestamp followed by a truncation would drop it). Two
//  kinds of peer are never replaced: the pinned peer (BRPeerIsPinned: the own node, or a
//  watchdog's pin) and a canon peer (BRPeerCanon.h, matched by address as the penalty restore
//  matches them). A new peer of either kind is never refused for its age: it replaces the oldest
//  unprotected peer whatever that one's age. A list that holds nothing but protected peers
//  refuses (it cannot happen at this limit: the canon is 14 peers and the pin one).
//
//  Header-only, static inline, no BRPeerManager, no locking, no I/O. Host KAT:
//  digibytewallet-android native/src/test/host/peer_list_cap_kat/ (red arm
//  -DPEER_LIST_CAP_UNFIXED, the uncapped add, in BRPeerManager.c).
//

#ifndef BRPeerListCap_h
#define BRPeerListCap_h

#include <stddef.h>
#include <stdint.h>
#include "BRInt.h"
#include "BRPeer.h"
#include "BRPeerPin.h"

#ifdef __cplusplus
extern "C" {
#endif

// The most peers the manager's candidate list holds. A plain literal, so Swift imports it.
#define BR_PEER_LIST_MAX_PEERS 2500

// BRPeerListCapSlot's answer when the new peer is not added.
#define BR_PEER_LIST_REFUSE ((size_t)-1)

static inline int _BRPeerListProtected(const BRPeer *p, UInt128 pinnedAddr, uint16_t pinnedPort,
                                       const UInt128 canon[], size_t canonCount)
{
    size_t i;

    if (BRPeerIsPinned(pinnedAddr, pinnedPort, p->address, p->port)) return 1;
    for (i = 0; i < canonCount; i++) if (UInt128Eq(canon[i], p->address)) return 1;
    return 0;
}

// Where `incoming` (not already in the list) goes in a list of `count` peers: `count` when
// there is room (append), the index of the peer it replaces when the list is full, or
// BR_PEER_LIST_REFUSE. `canon` holds the network's canon addresses (BRPeerCanonAddrs).
static inline size_t BRPeerListCapSlot(const BRPeer peers[], size_t count, const BRPeer *incoming,
                                       UInt128 pinnedAddr, uint16_t pinnedPort,
                                       const UInt128 canon[], size_t canonCount)
{
    size_t i, victim = BR_PEER_LIST_REFUSE;

    if (count < BR_PEER_LIST_MAX_PEERS) return count;

    for (i = 0; i < count; i++) {
        if (_BRPeerListProtected(&peers[i], pinnedAddr, pinnedPort, canon, canonCount)) continue;
        if (victim == BR_PEER_LIST_REFUSE || peers[i].timestamp < peers[victim].timestamp) victim = i;
    }
    if (victim == BR_PEER_LIST_REFUSE) return BR_PEER_LIST_REFUSE;
    if (_BRPeerListProtected(incoming, pinnedAddr, pinnedPort, canon, canonCount)) return victim;
    return (peers[victim].timestamp < incoming->timestamp) ? victim : BR_PEER_LIST_REFUSE;
}

#ifdef __cplusplus
}
#endif

#endif // BRPeerListCap_h

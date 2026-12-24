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
//  kinds of peer are PROTECTED, never replaced and never trimmed: the pinned peer (BRPeerIsPinned:
//  the own node, or a watchdog's pin, by address AND port) and a canon peer (BRPeerCanon.h): a
//  canon ADDRESS on the network's standard port, the only port the canon is dialled on. A canon
//  address on any other port is an ordinary peer: matched by address alone, a peer relaying the
//  canon addresses on a thousand ports would fill the list with entries nothing can replace, and
//  then refuse the own node and every fresh seeder peer. With the port, the protected set is at
//  most the canon plus the pin (17 on mainnet). A new protected peer is never refused for its
//  age: it replaces the oldest unprotected peer whatever that one's age. A list that holds
//  nothing but protected peers refuses (it cannot happen at this limit).
//
//  The trims (the relayed-peers handler's limit and its "older than 3 hours, down to 1000", and
//  BRPeerManagerNew's limit) cut from the end of a list sorted newest first. Their stamps are not
//  refreshed while they sit in the list, so before each trim BRPeerListProtectedFirst moves the
//  protected peers to the front, and the trim never reaches them.
//
//  Header-only, static inline, no BRPeerManager, no locking, no I/O. Host KAT:
//  digibytewallet-android native/src/test/host/peer_list_cap_kat/. Red arms: -DPEER_LIST_CAP_UNFIXED
//  (the uncapped add and untrimmed saved list, in BRPeerManager.c), -DPEER_LIST_CANON_ANY_PORT_RED
//  (the canon matched by address alone, here) and -DPEER_LIST_TRIM_UNPROTECTED_RED (the trims
//  without BRPeerListProtectedFirst, in BRPeerManager.c).
//

#ifndef BRPeerListCap_h
#define BRPeerListCap_h

#include <stddef.h>
#include <stdint.h>
#include <string.h>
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

// Is p protected: the pinned peer, or a canon address on the canon's port (canonPort, the
// network's standardPort)?
static inline int BRPeerListIsProtected(const BRPeer *p, UInt128 pinnedAddr, uint16_t pinnedPort,
                                        const UInt128 canon[], size_t canonCount, uint16_t canonPort)
{
    size_t i;

    if (BRPeerIsPinned(pinnedAddr, pinnedPort, p->address, p->port)) return 1;
#ifndef PEER_LIST_CANON_ANY_PORT_RED
    if (p->port != canonPort) return 0;   // a canon address on another port is an ordinary peer
#else
    (void)canonPort;                      // RED ARM SEAM (peer_list_cap_kat): the canon by address alone
#endif
    for (i = 0; i < canonCount; i++) if (UInt128Eq(canon[i], p->address)) return 1;
    return 0;
}

// Where `incoming` (not already in the list) goes in a list of `count` peers: `count` when
// there is room (append), the index of the peer it replaces when the list is full, or
// BR_PEER_LIST_REFUSE. `canon` holds the network's canon addresses (BRPeerCanonAddrs), dialled
// on canonPort.
static inline size_t BRPeerListCapSlot(const BRPeer peers[], size_t count, const BRPeer *incoming,
                                       UInt128 pinnedAddr, uint16_t pinnedPort,
                                       const UInt128 canon[], size_t canonCount, uint16_t canonPort)
{
    size_t i, victim = BR_PEER_LIST_REFUSE;

    if (count < BR_PEER_LIST_MAX_PEERS) return count;

    for (i = 0; i < count; i++) {
        if (BRPeerListIsProtected(&peers[i], pinnedAddr, pinnedPort, canon, canonCount, canonPort)) continue;
        if (victim == BR_PEER_LIST_REFUSE || peers[i].timestamp < peers[victim].timestamp) victim = i;
    }
    if (victim == BR_PEER_LIST_REFUSE) return BR_PEER_LIST_REFUSE;
    if (BRPeerListIsProtected(incoming, pinnedAddr, pinnedPort, canon, canonCount, canonPort)) return victim;
    return (peers[victim].timestamp < incoming->timestamp) ? victim : BR_PEER_LIST_REFUSE;
}

// Moves the protected peers to the front of the list, keeping the order of the protected ones
// and of the others, so a trim that cuts from the end never removes one. Returns how many are
// protected. Each move is one memmove of the entries before it; there are at most a handful.
static inline size_t BRPeerListProtectedFirst(BRPeer peers[], size_t count, UInt128 pinnedAddr, uint16_t pinnedPort,
                                              const UInt128 canon[], size_t canonCount, uint16_t canonPort)
{
    size_t i, front = 0;

    for (i = 0; i < count; i++) {
        if (! BRPeerListIsProtected(&peers[i], pinnedAddr, pinnedPort, canon, canonCount, canonPort)) continue;
        if (i > front) {
            BRPeer p = peers[i];
            memmove(&peers[front + 1], &peers[front], (i - front) * sizeof(BRPeer));
            peers[front] = p;
        }
        front++;
    }
    return front;
}

#ifdef __cplusplus
}
#endif

#endif // BRPeerListCap_h

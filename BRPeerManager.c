//
//  BRPeerManager.c
//
//  Created by Aaron Voisine on 9/2/15.
//  Copyright (c) 2015 breadwallet LLC.
//
//  Permission is hereby granted, free of charge, to any person obtaining a copy
//  of this software and associated documentation files (the "Software"), to deal
//  in the Software without restriction, including without limitation the rights
//  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//  copies of the Software, and to permit persons to whom the Software is
//  furnished to do so, subject to the following conditions:
//
//  The above copyright notice and this permission notice shall be included in
//  all copies or substantial portions of the Software.
//
//  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
//  THE SOFTWARE.

#include <arpa/inet.h>   // inet_ntop for IPv6-correct peer logging
#include "BRPeerManager.h"
#include "BRPublishOutcome.h"
#include "BRWalletCancelSwap.h"   // the wallet halves of BRPeerManagerCancelSend, declared for this file only
#include "BRPeerConnectPolicy.h"
#include "BRSet.h"
#include "BRArray.h"
#include "BRInt.h"
#include "BRCompactFilterChain.h"
#include "BRCompactFilterCheckpoints.h"
#include "BRGCSFilter.h"
#include "BRWalletFilterElements.h"
#include "BRNetwork.h"
#include "BRPeerServices.h"
#include "BRPeerPenalty.h"
#include "BRPeerPin.h"
#include "BRPeerCanon.h"
#include "BRPeerListCap.h"
#include "BRPeerCFStatus.h"
#include "BRCFScanLedger.h"
#include <stdlib.h>
#include <stdatomic.h>
#include <stdio.h>
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#include <sys/time.h>
#include <assert.h>
#include <pthread.h>
#include <errno.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define PROTOCOL_TIMEOUT      20.0
// A send screen's wait for a verdict (BRPublishOutcome.h) must outlast the publish timeout, or it
// would give up before the core could answer ETIMEDOUT.
_Static_assert(BR_PUBLISH_AWAIT_TIMEOUT_MS > (int)PROTOCOL_TIMEOUT * 1000,
               "BR_PUBLISH_AWAIT_TIMEOUT_MS must outlast PROTOCOL_TIMEOUT");
#define MAX_CONNECT_FAILURES  20 // notify user of network problems after this many connect failures in a row
#define PEER_FLAG_SYNCED      0x01
#define PEER_FLAG_NEEDSUPDATE 0x02

// Agreed sync target (_BRPeerManagerRecomputeEstimatedHeight). estimatedHeight is the lower median
// of the heights the connected, handshaken peers reported, bounded above by how far the chain can
// plausibly have grown since the last verified header: at least ESTIMATED_HEIGHT_GROWTH_FLOOR blocks
// (the 2-hour timestamp tolerance _peerConnected already grants a peer, in 15 s blocks), otherwise
// twice the elapsed seconds divided by the target block spacing (the x2 leaves real growth a full
// margin). The floor is deliberately small: a wider one lets a single high report hold the target
// that far above the tip for as long as its peer stays connected.
#define ESTIMATED_HEIGHT_GROWTH_FLOOR 480
#define ESTIMATED_HEIGHT_BLOCK_SECS   15

// Session-scoped "don't re-dial this peer yet" penalty (churn fix). A peer
// rejected by _peerConnected as "node isn't synced" (BRPeerManager.c ~914)
// goes on this list so the filter-first dial loop (BRPeerManagerConnect,
// ~2448) skips it for PEER_PENALTY_SECONDS instead of immediately re-dialing
// the same still-behind peer every connect pass -- observed live as one
// peer dialed 122x in a tight loop while the wallet held 0 peers. Fixed-size
// ring buffer, not persisted across process restarts.
//
// SIZED FOR THE REAL WORKING SET (raised 32 -> 256, 2026-08-02). 32 was far below the
// number of distinct peers that pass through this table in normal operation, and the
// insert policy evicted the OLDEST INSERT unconditionally, so a live 10-minute
// "doesn't support SPV mode" ban was routinely thrown out by an unrelated 30-second
// redial cooldown. Measured on a Note 8 during a deep restore: 41 distinct non-SPV
// peers producing 3,520 disconnects in about ONE MINUTE (~86 redials each), which
// consumed every connection slot. Adding PEER_REDIAL_COOLDOWN_SECONDS on every clean
// disconnect (same day) made it worse by pumping evictions with short-lived entries.
// 256 entries x (16 + 2 + 8) B ~= 6.6 KB -- irrelevant next to the churn it prevents.
#define PEER_PENALTY_MAX     256
// A serialized set is sized from BRPeerPenalty.h's BR_PEER_PENALTY_MAX: the two must agree.
CF_STATIC_ASSERT(PEER_PENALTY_MAX == BR_PEER_PENALTY_MAX, "BR_PEER_PENALTY_MAX must equal PEER_PENALTY_MAX");
#define PEER_PENALTY_SECONDS (10*60) // 10 min; a genuinely-behind node is skipped this long
// Short cooldown applied after ANY disconnect, INCLUDING a clean one (error == 0).
// _peerDisconnected only removes a peer from the pool when error != 0, so a clean
// disconnect left it immediately re-dialable and the next connect pass picked it
// straight back up. Measured on a Note 8, 2026-08-02, one fresh-wallet run:
// 12,677 connect attempts / 12,670 disconnects against only 8 connect errors, i.e.
// the churn was almost entirely self-inflicted redialling, not peers refusing us.
// Deliberately far shorter than PEER_PENALTY_SECONDS: a peer that merely dropped has
// done nothing wrong and must come back quickly. This only stops the redial storm.
// After this change the same window measured 884 attempts / 878 disconnects (~14x less).
#define PEER_REDIAL_COOLDOWN_SECONDS 30

#define genesis_block_hash(params) UInt256Reverse((params)->checkpoints[0].hash)

#ifndef BITCOIN_TESTNET
#define BITCOIN_TESTNET 0
#endif

// Since many users experience data corruption issues on iOS, we
//  implement the following procedure in order to prevent the issues.
// We will pass 0xAAAAAAAAAAAAAAAA to the native side (iOS/android), which will then check its value before saving the blocks.
// Important: stackIntegrityCheck_val is marked as volatile memory in order to prevent the compiler from optimizing this variable to a constant.
// CORRECTED 2026-07-26: the memory corruption this canary was chasing was NOT an
// app-shutdown artifact ("iOS killing the C part first" — that story was wrong and
// misled diagnosis for years). It was a lock-release-then-use RACE: saveBlocks used
// to be handed LIVE pointers into manager->blocks AFTER manager->lock was released,
// and a concurrent peer thread's reorg (BRSetRemove + BRMerkleBlockFree) freed a
// block while the callback serialized it → heap-overflow / use-after-free. Fixed by
// serializing the blocks to bytes UNDER the lock (see _serializeSavedBlocks +
// _peerRelayedBlock) so no manager-owned pointer crosses the unlock. The canary is
// kept as belt-and-suspenders, but the real defect is closed at the source.
volatile uint64_t stackIntegrityCheck = 0xAAAAAAAAAAAAAAAA;

typedef struct {
    BRPeerManager *manager;
    const char *hostname;
    uint64_t services;
} BRFindPeersInfo;

typedef struct {
    BRPeer *peer;
    BRPeerManager *manager;
    UInt256 hash;
} BRPeerCallbackInfo;

typedef struct {
    BRTransaction *tx;
    void *info;
    void (*callback)(void *info, int error);
    // Which owner this entry's object belongs to. 1: the publish list owns the object and is the
    // one that releases it. 0: the object is a record the wallet owns (walked in as a send's
    // parent input, or re-added from the wallet by the relay path) — the wallet releases it, and
    // the publish list never does. An entry's owner does not change when its callback does. When
    // the wallet becomes the owner of a listed object, the entry follows it to owned = 0. The
    // invariant: every object has exactly one owner, and each owner releases only what it owns.
    int owned;
    // Dandelion stem phase (BRPeerManagerStemPublishTx until BRPeerManagerFluffTx): the tx may be
    // announced to, and asked of, its stem peer only — anything else tells that peer this wallet
    // originated it. See _BRPeerManagerStemHidesFrom.
    int stemming;
    UInt128 stemAddress;
    uint16_t stemPort;
} BRPublishedTx;

// A publish verdict taken from an entry under manager->lock and delivered after the lock is
// released (_BRPeerManagerFlushAnswers). Every callback is answered exactly once, and never
// under the lock: a consumer's callback may re-enter the manager.
typedef struct {
    void *info;
    void (*callback)(void *info, int error);
    int error;
} BRPublishAnswer;

typedef struct {
    UInt256 txHash;
    BRPeer *peers;
} BRTxPeerList;

// true if peer is contained in the list of peers associated with txHash
static int _BRTxPeerListHasPeer(const BRTxPeerList *list, UInt256 txHash, const BRPeer *peer)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (! UInt256Eq(list[i - 1].txHash, txHash)) continue;

        for (size_t j = array_count(list[i - 1].peers); j > 0; j--) {
            if (BRPeerEq(&list[i - 1].peers[j - 1], peer)) return 1;
        }
        
        break;
    }
    
    return 0;
}

// number of peers associated with txHash
static size_t _BRTxPeerListCount(const BRTxPeerList *list, UInt256 txHash)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (UInt256Eq(list[i - 1].txHash, txHash)) return array_count(list[i - 1].peers);
    }
    
    return 0;
}

// adds peer to the list of peers associated with txHash and returns the new total number of peers
static size_t _BRTxPeerListAddPeer(BRTxPeerList **list, UInt256 txHash, const BRPeer *peer)
{
    for (size_t i = array_count(*list); i > 0; i--) {
        if (! UInt256Eq((*list)[i - 1].txHash, txHash)) continue;
        
        for (size_t j = array_count((*list)[i - 1].peers); j > 0; j--) {
            if (BRPeerEq(&(*list)[i - 1].peers[j - 1], peer)) return array_count((*list)[i - 1].peers);
        }
        
        array_add((*list)[i - 1].peers, *peer);
        return array_count((*list)[i - 1].peers);
    }

    array_add(*list, ((BRTxPeerList) { txHash, NULL }));
    array_new((*list)[array_count(*list) - 1].peers, PEER_MAX_CONNECTIONS);
    array_add((*list)[array_count(*list) - 1].peers, *peer);
    return 1;
}

// removes peer from the list of peers associated with txHash, returns true if peer was found. The
// record for txHash stays, even with no peer left in it: see _BRTxPeerListHasRecord.
static int _BRTxPeerListRemovePeer(BRTxPeerList *list, UInt256 txHash, const BRPeer *peer)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (! UInt256Eq(list[i - 1].txHash, txHash)) continue;
        
        for (size_t j = array_count(list[i - 1].peers); j > 0; j--) {
            if (! BRPeerEq(&list[i - 1].peers[j - 1], peer)) continue;
            array_rm(list[i - 1].peers, j - 1);
            return 1;
        }
        
        break;
    }
    
    return 0;
}

// true while the list holds a record for txHash, with or without peers in it. For txRelays this is
// the evidence that a peer had the transaction: a peer that relayed, announced or asked for it leaves
// the record when it disconnects, answers notfound or rejects it, but the record stays until the
// transaction confirms or the wallet removes it.
static int _BRTxPeerListHasRecord(const BRTxPeerList *list, UInt256 txHash)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (UInt256Eq(list[i - 1].txHash, txHash)) return 1;
    }

    return 0;
}

// forgets every peer associated with txHash
static void _BRTxPeerListDrop(BRTxPeerList *list, UInt256 txHash)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (! UInt256Eq(list[i - 1].txHash, txHash)) continue;
        array_free(list[i - 1].peers);
        array_rm(list, i - 1);
        break;
    }
}

// Rejecting peers recorded per transaction. Two in distinct network groups are the evidence
// BRPeerManagerTxRefusedByNetwork needs; a few more cover peers sharing a group.
#define TX_REJECTS_PER_TX_MAX 8

// comparator for sorting peers by timestamp, most recent first
inline static int _peerTimestampCompare(const void *peer, const void *otherPeer)
{
    if (((const BRPeer *)peer)->timestamp < ((const BRPeer *)otherPeer)->timestamp) return 1;
    if (((const BRPeer *)peer)->timestamp > ((const BRPeer *)otherPeer)->timestamp) return -1;
    return 0;
}

// returns a hash value for a block's prevBlock value suitable for use in a hashtable
inline static size_t _BRPrevBlockHash(const void *block)
{
    return (size_t)((const BRMerkleBlock *)block)->prevBlock.u32[0];
}

// true if block and otherBlock have equal prevBlock values
inline static int _BRPrevBlockEq(const void *block, const void *otherBlock)
{
    return UInt256Eq(((const BRMerkleBlock *)block)->prevBlock, ((const BRMerkleBlock *)otherBlock)->prevBlock);
}

// returns a hash value for a block's height value suitable for use in a hashtable
inline static size_t _BRBlockHeightHash(const void *block)
{
    // (FNV_OFFSET xor height)*FNV_PRIME
    return (size_t)((0x811C9dc5 ^ ((const BRMerkleBlock *)block)->height)*0x01000193);
}

// true if block and otherBlock have equal height values
inline static int _BRBlockHeightEq(const void *block, const void *otherBlock)
{
    return (((const BRMerkleBlock *)block)->height == ((const BRMerkleBlock *)otherBlock)->height);
}

// ---- CF full-block SOLICITATION table (C1 request-gate) ---------------------
// A CF scan height is completed (BRCFScanLedgerMarkEvaluated) by the arrival of the full
// block for that height, in _peerRelayedBlockTxns. That handler is fed by BRPeer.c's
// `block` message path, which is NOT request-gated (BRPeer.c dispatches MSG_BLOCK
// unconditionally) and does NOT check the delivered tx list against the header's committed
// merkle root. So without this table, ANY peer the wallet dials can complete an outstanding
// height with an unsolicited `block` (real public header + one arbitrary tx), or the peer
// serving that height can answer our getdata with the real header and the wallet's payment
// STRIPPED out of the tx list. Either way scannedThrough sails past a height that was never
// scanned, the ledger persists it, and the receive is invisible until a manual rescan.
//
// So: every getdata dispatched after a cfilter that VERIFIED against the committed cfheader
// chain and MATCHED is recorded here, and only a block found here may complete a height.
//
// Deliberately NOT keyed by peer: content integrity is proven by the merkle-root check
// against OUR OWN header, so it does not matter which peer hands us the bytes; the table's
// job is only "did this wallet ever ask for this height at all".
//
// Manager-INLINE and bounded: no allocation, so nothing new to free (BRPeerManagerFree is
// untouched). When full, the OLDEST solicitation is evicted; losing an entry only costs a
// re-request (the height simply stays outstanding), never a silent completion. Entries are
// dropped on successful completion and the whole table is cleared whenever the scan is
// re-anchored/re-armed/disabled/restored (the solicitation belongs to the old scan) and on
// BRPeerManagerDisconnect (the getdata died with the connections).
#define CF_SOLICITED_BLOCKS_MAX 256

typedef struct {
    UInt256  blockHash;
    uint32_t height;   // the height we believed this hash sat at when we asked
    uint64_t seq;      // insertion order, for oldest-first eviction (0 == free slot)
    int      used;
} BRCFSolicitedBlock;

// CF-UNSOLICITED: one getcfheaders range in flight. `seq` orders them (0: free slot).
typedef struct {
    UInt128  address;
    UInt256  stopHash;
    uint32_t start, stop;
    uint32_t seq;
    uint16_t port;
    uint8_t  filterType;
} BRCFHeadersAsk;

// The driver has one request in flight and moves it once per timeout; a divergence probes the other filter peers once.
// Four rounds of either across the whole connected pool. When full, the oldest is forgotten and its answer dropped.
#define CF_HEADERS_ASK_MAX (4 * PEER_MAX_CONNECTIONS)

#if DGB_HEADER_DIFF_CHECK >= 1
// the most checkpoint difficulty contexts (BRCheckPointContext) a manager uses; the newest are kept
#define DIFF_V4_CONTEXTS_MAX 4
#endif

// Wallet transactions found in a block that is not yet confirmable (_BRPeerManagerConfirmableLocked): each waits here,
// unconfirmed, until the chain reaches the checkpoint that pins its block, and is then confirmed at that block's
// height if the block is still on the main chain. Manager-inline and bounded; a delivery that would not fit is left
// for the scan to fetch again (its height stays outstanding), so nothing is dropped silently.
#define CONFIRM_HELD_MAX 1024

typedef struct {
    UInt256 txHash, blockHash;
    uint32_t height, timestamp;
} BRConfirmHeld;

// the sparse main-chain index (_BRPeerManagerMainHashAtHeightLocked): one entry every MAIN_INDEX_STRIDE heights, at
// most MAIN_INDEX_MAX entries (262,144 heights below the top one; a deeper query walks on from the lowest entry)
#define MAIN_INDEX_STRIDE 256u
#define MAIN_INDEX_MAX    1024u

struct BRPeerManagerStruct {
    const BRChainParams *params;
    BRWallet *wallet;
    int isConnected, connectFailureCount, misbehavinCount, dnsThreadCount, maxConnectCount, peerThreadCount;
    // BRPeerManagerFree was called while peer/dns threads were still alive (BRPeerManagerDisconnect
    // gave up its bounded wait). The manager stays allocated as a zombie and the LAST thread to
    // exit frees it -- see _BRPeerManagerDeferredFreeDue. Guarded by manager->lock.
    int freeDeferred;
    // DISCONNECT LEDGER (BRPeer.h). Running histogram of WHO closed each connection, so an
    // overnight run answers "are we being evicted, or are we hanging up on ourselves?" from
    // one summary line instead of a hand-count over thousands of scattered log lines.
    // Written only under manager->lock in _peerDisconnected.
    uint32_t closeCounts[BR_CLOSE_CAUSE_COUNT];
    uint32_t closeTagCounts[BR_DISC_TAG_COUNT];
    uint32_t closeTotal;
    double   closeShortLived;   // count of closes with lifetime < CLOSE_LEDGER_SHORT_SECS
    BRPeer *peers, *downloadPeer, fixedPeer, **connectedPeers;
    char downloadPeerName[INET6_ADDRSTRLEN + 6];
    uint32_t earliestKeyTime, syncStartHeight, estimatedHeight;
    BRSet *blocks, *orphans, *checkpoints;
    BRMerkleBlock *lastBlock, *lastOrphan;
    BRMerkleBlock *startSyncFrom;
#if DGB_HEADER_DIFF_CHECK >= 1
    // The checkpoint difficulty contexts of params that verified at construction (BRCheckPointContextVerify), and the
    // block hash of the checkpoint each one ends at. Read-only after BRPeerManagerNewEx; they point into params.
    const BRCheckPointContext *diffContexts[DIFF_V4_CONTEXTS_MAX];
    UInt256 diffContextHashes[DIFF_V4_CONTEXTS_MAX];
    size_t diffContextCount;
#endif
    BRConfirmHeld confirmHeld[CONFIRM_HELD_MAX];   // see CONFIRM_HELD_MAX
    size_t confirmHeldCount;
    // Bound on the parentless-header ("orphan") set -- see ORPHAN_SET_* in BRPeerManager.h.
    // orphanBytes is the resident byte total across manager->orphans. Every path that adds a
    // header to the set or takes one out adjusts it (_BRPeerManagerStoreOrphanLocked and
    // _BRPeerManagerOrphanLeftSetLocked), so it always equals the resident sum and the byte
    // limit needs no full walk. orphanReanchorClocks holds the last orphan re-anchor time per
    // peer (keyed by addr/port) so the request is spaced per peer; orphanChainAsked records
    // whether the chain lastOrphan belongs to has had its request; orphanReanchorRequests
    // counts authorized requests so a host KAT can observe the spacing. All guarded by
    // manager->lock.
    size_t   orphanBytes;
    struct { UInt128 addr; uint16_t port; time_t last; } orphanReanchorClocks[PEER_MAX_CONNECTIONS];
    int      orphanChainAsked;
    uint64_t orphanReanchorRequests;
    BRTxPeerList *txRelays, *txRequests;
    // Peers that rejected a transaction this wallet holds or publishes as invalid, non-standard or
    // dust: the evidence BRPeerManagerTxRefusedByNetwork weighs. Guarded by manager->lock.
    BRTxPeerList *txRejects;
    BRPublishedTx *publishedTx;
    UInt256 *publishedTxHashes;
    // Verdicts taken from publish entries under the lock, delivered by the next
    // _BRPeerManagerFlushAnswers after the lock is released. Guarded by manager->lock.
    BRPublishAnswer *pendingAnswers;
    void *info;
    void (*syncStarted)(void *info);
    void (*syncStopped)(void *info, int error);
    void (*txStatusUpdate)(void *info);
    void (*saveBlocks)(void *info, int replace, const uint8_t *bytes, size_t len, uint64_t* stackIntegrityCheck);
    void (*savePeers)(void *info, int replace, const BRPeer peers[], size_t peersCount);
    int (*networkIsReachable)(void *info);
    void (*threadCleanup)(void *info);
    // Dandelion++ stem submission (broadcast-origin privacy)
    int dandelionEnabled;            // wallet setting: stem-submit on broadcast (default on)
    UInt128 *dandelionPeers;         // addresses known Dandelion-capable (no service bit exists)
    // BIP 158 compact-filter sync (inert unless syncMode != BLOOM_ONLY)
    BRSyncMode syncMode;
    BRCompactFilterChain *compactFilterChain;
    void *saveFilterHeadersInfo;
    void (*saveFilterHeaders)(void *info, const BRCompactFilterChain *chain);
    // Per-height CF scan-completeness ledger (Phase 1: observe-only). Populated by
    // the CF request/eval/drop paths while manager->lock is held; persisted via the
    // saveCFLedger callback (coalesced Kotlin-side, same as saveFilterHeaders).
    void *saveCFLedgerInfo;
    void (*saveCFLedger)(void *info, const uint8_t *bytes, size_t len);
    BRCFScanLedger cfLedger;
    // C1 request-gate: full blocks THIS wallet asked for after a verified cfilter match.
    // See BRCFSolicitedBlock above. calloc'd with the manager -> starts empty.
    BRCFSolicitedBlock cfSolicitedBlocks[CF_SOLICITED_BLOCKS_MAX];
    uint64_t cfSolicitedSeq;
    // Sparse index of the main chain (see _BRPeerManagerMainHashAtHeightLocked). calloc'd with the manager ->
    // starts empty (mainIndexCount 0).
    UInt256 mainIndexTip;              // the lastBlock the entries descend from
    uint32_t mainIndexTipHeight;
    uint32_t mainIndexTop;             // height of mainIndex[0], a multiple of MAIN_INDEX_STRIDE
    size_t mainIndexCount;             // mainIndex[k] is the main-chain hash at mainIndexTop - k*MAIN_INDEX_STRIDE
    UInt256 mainIndex[MAIN_INDEX_MAX];
    // Cached BIP 158 wallet element set, reused across arriving cfilters. Rebuilding it
    // per filter was 98.8% of the per-filter cost (see _BRPeerManagerFilterElementsLocked).
    // cfElemsAddrCount is the address count the cache was built from and is the ONLY
    // validity condition — never a timer.
    BRWalletFilterElements *cfElems;
    uint64_t cfElemsAddrGen;      // wallet's address-set generation the cache was built from
    size_t cfElemsAddrCount;      // ...and its address count (defence-in-depth)
    int cfElemsIsTestnet;         // ...and the network, which changes the encoded BYTES
    int autoFetchCFiltersEnabled;
    uint32_t autoFetchCFiltersStart;     // wallet birth height (inclusive)
    uint32_t autoFetchCFiltersThrough;   // highest height already requested (or
                                         // start-1 if no request has fired yet)
    uint32_t autoFetchCFiltersRequested; // the floor the APP asked for, BEFORE
                                         // BRPeerManagerEnableAutoCompactFilterFetch's
                                         // resolvability clamp moved it (0 = never armed).
                                         // Kept so the resume reconciliation can tell a
                                         // ledger that was CLAMPED above the requested floor
                                         // (and never restored) from one that legitimately
                                         // starts there — see C-1 in
                                         // BRPeerManagerSnapAutoFetchThroughToScanFrontier.
    // BIP 158 cfheaders are a linear chain — only one getcfheaders batch may be
    // in flight at a time, else the rapid per-block driver kicks send duplicate
    // requests whose late responses fail the continuity check and get filter
    // peers disconnected. These serialize the driver: the next batch isn't
    // requested until the in-flight one lands, fails, or times out.
    uint32_t cfHeadersRequestedThrough;  // batchEnd of the in-flight request (0 = none)
    time_t   cfHeadersRequestTime;       // when it was sent, for the timeout
    UInt128  cfHeadersPeerAddr;          // peer the in-flight request was sent to, so a
                                         // timed-out (blackholing) filter peer is rotated
                                         // away from on retry instead of re-dialed forever
    UInt128  cfTriedPeers[16];           // filter peers already tried for the CURRENT batch;
    uint8_t  cfTriedCount;               // when all connected filter peers are in here and
                                         // none answered, the whole set is stalled → drop one
                                         // for a fresh peer (self-heal). Reset on batch advance.
    // CF-UNSOLICITED: every getcfheaders range sent and not yet answered (the driver's and the divergence probes';
    // the single-height re-check has its own tag, cfCkProbeStop). A cfheaders batch is considered only as the answer
    // to one of these. Several per peer: a peer slower than the timeout answers the request before the last.
    BRCFHeadersAsk cfHeadersAsks[CF_HEADERS_ASK_MAX];
    uint32_t cfHeadersAskSeq;
    // CF-WINDOW-RESCAN: who stands behind the filter-header chain. For the two network groups that vouch for it
    // highest, the group and the height it vouches through (0: none). A filter header commits to every one below it,
    // so agreeing at a height is agreeing through it. Two groups, so the lower of the two is what a second host backs.
    uint64_t cfBackGroup[2];
    uint32_t cfBackThrough[2];
    uint32_t cfRescanHigh;               // highest height a rebuild has sent back to be scanned again in this run
    uint32_t cfRescanSettled;            // ...and in the runs before it: never sent back again
    uint8_t  cfRescanCount;              // ...and how many rebuilds did so (CF_RESCAN_MAX)
    uint32_t cfRestoredNext;             // the height after the filter headers restored from disk; 0: none were, or the
                                         // ledger stored beside them is restored already
    // PACED-CONVOY driver B1.3 (spec Part B1 step 3): the block-header tip seen at
    // the END of the previous KeepAlive tick. The getheaders re-kick fires only
    // when the header frontier did NOT advance across a whole tick — unlike the
    // cfheaders half, BRPeerSendGetheaders has no in-flight serialize guard of its
    // own, so an unconditional per-tick re-issue would duplicate every 2000-header
    // batch during ordinary open-window sync (~0.44 MB per tick of redundant
    // traffic on exactly the deep restore the convoy exists to make cheap). 0 on a
    // calloc'd manager, so the first tick only samples (never re-kicks).
    uint32_t convoyLastHdrTip;
    // ...and a frozen tip alone is NOT sufficient: BRPeer.c issues its continuation
    // BEFORE the relay loop, so lastBlock stays put until the whole ~440 KB batch is
    // parsed, and an estimatedHeight still above every reachable header (it follows
    // the connected peers' agreed height and the growth bound, but only on peer
    // events and KeepAlive ticks) keeps a synced wallet "frozen below the network
    // tip" until the next recompute. So the re-kick is also
    // rate-limited: convoyLastHdrKickAt stamps the last one, convoyHdrKickBackoff is
    // the interval before the next (doubling while unproductive, capped at
    // CF_CONVOY_HDR_REKICK_MAX_SECS, RESET to CF_CONVOY_HDR_REKICK_BASE_SECS the
    // moment the header tip actually advances). Both 0 on a calloc'd manager: 0
    // backoff reads as BASE, 0 stamp reads as "never kicked" (immediately due).
    time_t   convoyLastHdrKickAt;
    uint32_t convoyHdrKickBackoff;
    // ...and the header-window verdict at the END of the previous tick, so the
    // GATED->open transition can be detected. The backoff punishes UNPRODUCTIVE
    // RE-KICKS, and a gated period contains no re-kicks at all, so it must not
    // carry a penalty across: a reopen is exactly the event B1.3 exists to serve
    // (the held continuation has to resume) and is served on the very next tick.
    // Without this the two predicates drift apart -- CF_CONVOY_HDR_GATED can flip
    // open->full->open purely from scanFrontier movement (B1.2's floor-snap /
    // re-anchor) with lastBlock->height never advancing, so the !hdrFrozen reset
    // never fires and a reopen waits out a stale, pre-gate interval (up to
    // CF_CONVOY_HDR_REKICK_MAX_SECS). 0 on a calloc'd manager == "was open".
    uint8_t  convoyHdrWasGated;
    // ---- F1: memoized resident block FLOOR ---------------------------------
    // _BRPeerManagerBlockFloor is an O(chainLen) prevBlock descent. The
    // getcfilters start-height clamp (F1, in
    // _BRPeerManagerRequestCFiltersWithStopHashLocked) needs the floor once per
    // SEND, and the residual driver sends up to CF_REREQ_BATCH_PER_TICK (64)
    // ranges per tick — 64 full descents under the NON-recursive manager->lock
    // would re-introduce exactly the under-the-lock walk cost the Pass A/B/C
    // restructure was built to remove (the raised-floor ANR class). So the floor
    // is memoized against a key that CHANGES on every mutation of the chain view
    // that could move it: the `blocks` set identity + cardinality, and lastBlock's
    // identity + height. Every mutator of manager->blocks either adds or removes
    // (so cardinality moves) and every prune (_BRPeerManagerClearMemory) runs only
    // from the _peerRelayedBlock branch that has just moved lastBlock, and
    // _BRPeerManagerClearMemory additionally invalidates explicitly. The key does NOT
    // see a same-hash REPLACE: swapping a checkpoint stub (prevBlock 0) for its real
    // header keeps the count, the set and the tip, yet connects the chain downward
    // and lowers the floor (CF-LEDGER-GAPS). So both replace sites -- the "we already
    // have the block" branch of _peerRelayedBlockOnce and
    // _BRPeerManagerInstallSavedBlock -- drop the memo on every replace, not only when
    // the displaced block was the tip. Rule: a memo derived from the block chain is
    // invalidated whenever a block it was derived from is replaced. floorMemoValid == 0
    // on a calloc'd manager, so the first read always walks. Guarded by manager->lock
    // like the rest of these.
    // Lock-hold profiler state (see MGR_LOCK/MGR_UNLOCK). manager->lock is initialized with NULL
    // attributes, i.e. NON-RECURSIVE, so exactly one holder exists at a time and a single
    // timestamp cannot be clobbered by nesting.
    double      lockHeldSinceMs;
    const char *lockHolderFn;
    int         lockHolderLine;

    uint8_t  floorMemoValid;
    BRSet   *floorMemoBlocks;
    size_t   floorMemoBlockCount;
    BRMerkleBlock *floorMemoTip;
    uint32_t floorMemoTipHeight;
    uint32_t floorMemoFloor;
    // Lock-free mirrors of the scalar status values the Android UI polls for the
    // sync overlay. Written by the sync/worker threads WHERE THEY ALREADY HOLD
    // manager->lock (via _BRPeerManagerRefreshCachedStatus); read by the JNI status
    // accessors WITHOUT manager->lock. This stops a heavy compact-filter sync
    // (worker holding manager->lock ~continuously) from starving the UI thread into
    // a 10s ANR at the PIN screen. Relaxed ordering: values are monotonic-ish and a
    // one-cycle lag is harmless for a progress overlay.
    _Atomic uint32_t cachedLastHeight;
    _Atomic uint32_t cachedLastTimestamp;
    _Atomic uint32_t cachedEstimatedHeight;
    _Atomic uint32_t cachedSyncStartHeight;
    _Atomic uint32_t cachedCFTip;
    _Atomic int      cachedPeerCount;            // connecting or handshaken (BRPeerManagerPeerCount)
    _Atomic int      cachedHandshakedPeerCount;  // handshaken only (BRPeerManagerHandshakedPeerCount)
    uint32_t         lastSpanClampLog;   // rate-limits the retention-span-clamp WARN

    // TOTAL heights this manager has actually written off, accumulated across every
    // surfacing event. Lives on the MANAGER, not the ledger, and that placement is the
    // whole point: three paths re-Init the ledger mid-session (the cfheaders floor snap
    // :3220, the CF chain re-anchor :6088, and the arming clamp :6514), and
    // BRCFScanLedgerInit memsets the ledger and resets `start` to the NEW floor. Because
    // BRPeerManagerAbandonedCount reports `abandonedBelow - start`, it therefore reads
    // ZERO immediately after the single largest abandonment event in the system — the
    // floor snap abandons a band and then reports none of it. A ledger-resident counter
    // would be wiped by the same memset. This one survives, and is zeroed only by the
    // calloc of a genuinely new manager (fresh wallet / wipe / rescan), which is exactly
    // when the count SHOULD restart.
    size_t           cfAbandonedHeightsTotal;

    // Highest cfFloor at which a FULL descent found nothing to free. Blocks are only
    // ever appended at the TIP, so the resident bottom never grows downward, and a
    // block can only BECOME prunable when cfFloor RISES above it. So if we already
    // walked the whole chain at floor F and freed nothing, any later call with
    // cfFloor <= F cannot free anything either and the walk can be skipped outright.
    // 0 = no such observation (always walk). Reset whenever a walk DOES free.
    uint32_t         clearMemNoopFloor;

    // cfFloor at which the last FULL descent actually ran. The no-op memo above cannot
    // help once CF_RETENTION_SPAN_MAX binds -- the floor then rises by 1 per block-add,
    // so `cfFloor <= clearMemNoopFloor` is false forever AND each freed block resets the
    // memo. This defers the next descent until the floor has moved CLEAR_MEM_PRUNE_STRIDE,
    // turning O(resident)-per-block into O(resident)/STRIDE. 0 = never descended yet.
    uint32_t         lastPruneFloor;

    // Convoy header-hold bookkeeping (CF_CONVOY_HOLD_MAX_SECS).
    //
    // KEYED ON (addr, port), NOT ON THE BRPeer POINTER. An earlier version of this held a
    // raw BRPeer* "identity token, never dereferenced" and argued a stale pointer could only
    // FAIL the equality test and so only shorten a hold. That is wrong in the direction that
    // matters: peers are individually calloc'd (BRPeer.c:1506) and freed (BRPeer.c:2190) at
    // the same size class, and _peerDisconnected never cleared this field, so the very next
    // BRPeerNew commonly gets the dead peer's chunk back. The NEW peer then compares EQUAL to
    // the dead one, inherits its already-expired hold clock, is never refreshed, and self-kills
    // 20 s after election -- silently restoring the exact churn this cap exists to stop.
    // (addr, port) cannot alias that way: a different remote node has a different key, and the
    // SAME node reconnecting inheriting its clock is correct — a node must not escape the cap
    // by reconnecting.
    UInt128          convoyHoldAddr;
    uint16_t         convoyHoldPort;
    time_t           convoyHoldSince;

#ifdef CF_PRUNE_INSTRUMENT
    // Host-KAT only (never defined in a production build): counts what the amortisation
    // is supposed to reduce, so the gate can assert on WORK rather than on wall clock.
    uint64_t         pruneDescents;   // full descents entered
    uint64_t         pruneSetGets;    // BRSetGet calls inside the descent loop
#endif

#ifdef CF_RECV_DIAG
    // ---- RECEIVE-PATH ACCOUNTING (diagnostic build only) ---------------------
    // Stage 0 proved the NETWORK is not the problem: a bare socket gets 1000/1000
    // filters from these same peers in 0.2-1.3s, while the wallet credits ~30% of
    // what it asks for. So the loss is between recv() and MarkEvaluated. The
    // existing [CF-ARR] diag is WINDOWED on the pin, so it cannot see the bulk.
    // These are unconditional. INVARIANT: recvTotal == sum(every exit below).
    // Any drift means an exit path exists that this accounting does not know about.
    uint32_t cfRecvTotal;      // entered _peerRelayedCFilter
    uint32_t cfExitNoChain;    // no compactFilterChain / filter-type mismatch  (SILENT before this)
    uint32_t cfExitUnknownBuf; // block unknown, raw bytes buffered for later drain
    uint32_t cfExitUnknownDrop;// block unknown, buffer REFUSED the bytes (lost)
    uint32_t cfExitVerifyFail; // filter hash != cfheader chain
    uint32_t cfExitParseFail;  // GCS parse failed
    uint32_t cfExitEvaluated;  // reached MarkEvaluated (the only good outcome)

    // ---- TIMING (CF_RECV_DIAG): where does the wall clock actually go? -------
    // The network hands us 1000 filters in 0.2s (measured, bare socket) but the
    // wallet processes ~28/s. This splits that gap three ways so the fix is aimed
    // at the real constraint rather than at the network:
    //   lockWait  - blocked on manager->lock (contention with KeepAlive/block-add)
    //   evalNanos - inside the GCS build+match against the wallet element set
    //   gapNanos  - wall clock BETWEEN arrivals (idle => we are network-bound)
    uint64_t cfLockWaitNanos;
    uint64_t cfEvalNanos;
    uint64_t cfGapNanos;
    uint64_t cfLastArrivalNanos;
    uint32_t cfTimedSamples;
#endif
    _Atomic int      cachedHasDownloadPeer;
    _Atomic int      cachedSyncMode;
    // Distinct peers that failed the cfheaders continuity check since the last
    // successful append, and each one's claimed prevFilterHeader (parallel
    // array, same index). Task 5 (cfcheckpt-active-rejection): the multi-peer
    // re-anchor decision no longer trusts raw disagreement count alone — it
    // requires a plurality of these stored prevFilterHeader values to AGREE
    // (see the quorum decision in _peerRelayedCFHeaders). Sized on the
    // always-defined CF_DISAGREED_CAP, not on CF_CONTINUITY_REANCHOR_FLOOR
    // (which is undefined under -DCF_QUORUM_UNFIXED — see BRPeerManager.h).
    UInt128  cfDisagreedPeers[CF_DISAGREED_CAP];
    uint16_t cfDisagreedPorts[CF_DISAGREED_CAP];   // a peer is its address AND port (two nodes may share an IP)
    UInt256  cfDisagreedPrev[CF_DISAGREED_CAP];
    uint8_t  cfDisagreedCount;
    uint8_t  cfReanchorCount;            // continuity-triggered re-anchors in the current run of failures
    uint8_t  cfCleanAppendsSinceReanchor;// clean appends onto an existing chain since the last re-anchor
                                         // (CF_REANCHOR_REFUND_CLEAN_APPENDS restores the budget)
    // Second-source corroboration of the filter-header chain (observe-only).
    // Every filter peer is asked for its cfcheckpt on connect; the answer is
    // compared with OUR chain at each 1000-multiple above the top compiled
    // checkpoint. Nothing here feeds a decision — no re-anchor, no ban, no
    // watchdog input — the two counters are read by the bridge for logcat /
    // Network Info only. Atomic so the getters are lock-free mirrors like
    // cachedCFTip; written only under manager->lock. Not persisted (0 at start).
    _Atomic uint32_t cfCorroboratedThrough;  // highest 1000-multiple above the compiled table a
                                             // peer OTHER than the cfheaders source confirmed
    _Atomic uint32_t cfCheckptDisagreeCount; // cfcheckpt replies that disagreed with our chain
    // G5-QUORUM voters: the non-source peers (address and port) whose cfcheckpt reply or single-height probe answer,
    // in their CURRENT connection, compared at least one height above the compiled table. Each entry also holds that
    // peer's current dispute, if any (4.1.3 G5): its first mismatch with our chain, as (height, its value). Dispute
    // and reply share one entry, so every vote is inside the denominator by construction and one capacity and one
    // eviction rule govern both. A later agreeing answer withdraws the dispute; a reconnect forgets the entry; a
    // rebuild clears the table. Under manager->lock.
    UInt128  cfCkRepPeers[CF_CKPT_PEER_CAP];
    uint16_t cfCkRepPorts[CF_CKPT_PEER_CAP];
    uint8_t  cfCkRepDisputes[CF_CKPT_PEER_CAP];     // 1: this entry holds a dispute
    uint32_t cfCkRepDisHeights[CF_CKPT_PEER_CAP];
    UInt256  cfCkRepDisValues[CF_CKPT_PEER_CAP];
    uint8_t  cfCkRepCount;
    // G5-QUORUM: per-peer re-check cursor -- the highest 1000-multiple each filter peer has been asked to cover that
    // our chain could also compare when we asked. A peer is asked again only when that bound would rise, so at most
    // once per 1000-multiple crossed. Cleared on a rebuild. Under manager->lock.
    UInt128  cfCkAskPeers[CF_CKPT_PEER_CAP];
    uint16_t cfCkAskPorts[CF_CKPT_PEER_CAP];
    uint32_t cfCkAskThrough[CF_CKPT_PEER_CAP];
    uint32_t cfCkAskSeen[CF_CKPT_PEER_CAP];    // highest block height this peer has relayed to us since it connected
    // G5-QUORUM: the one single-height re-check probe outstanding per peer -- the stop block (zero: none) and its
    // height. A cfheaders reply from that peer with exactly this stop and one hash is the probe's answer and never a
    // sync batch.
    UInt256  cfCkProbeStop[CF_CKPT_PEER_CAP];
    uint32_t cfCkProbeHeight[CF_CKPT_PEER_CAP];
    uint8_t  cfCkAskCount;
    // G5-QUORUM: diverged cfheaders rounds above the compiled table during which the lone connected filter peer was
    // refused a re-anchor for want of a second, agreeing peer. Saturating.
    uint32_t cfLoneStallCount;
    // G5-QUORUM: 1 while the cfheaders driver is held back after a refused lone-peer round (the backoff); released
    // by a new filter peer's connect or a clean append.
    uint8_t  cfLoneStallHeld;

    // ── Abandoned-band backfill (2026-08-21) ──────────────────────────────
    // Re-fetching the block headers under an abandoned band so the band can be
    // retired, instead of the only cure being a full rebuild from wallet birth.
    //
    // Why a tracked tip rather than a walk: contiguity builds UPWARD from a block
    // checkpoint (getheaders returns C+1, C+2, …) but BRMerkleBlock only links
    // BACKWARD via prevBlock, so the top of a partially-rebuilt run cannot be
    // found by walking. It has to be remembered as it grows.
    //
    // Deliberately NOT persisted: the ledger's abandonedBelow is the durable state,
    // and a restart simply re-derives the starting locator from the checkpoint table.
    // Losing this costs one re-walk, never correctness.
    UInt256  cfBackfillTipHash;         // last header accepted into the backfill run
    uint32_t cfBackfillTipHeight;       // its height; 0 = run not started
    uint32_t cfBackfillTarget;          // the abandonedBelow value this run is chasing
    uint32_t cfBackfillQuietBelow;      // highest target the current backfill chased: a late reply below it is
                                        // backfill, not a fork. Zeroed on every run reset, ledger re-Init/restore
                                        // and rescan, so a real fork below an old target logs again.
    // When only ONE filter peer is connected the K-distinct-disagreers threshold
    // can never be met (the active probe reaches no other filter peer), so
    // cfDisagreedCount wedges at 1/K forever and cfheaders never advance. Count
    // CONSECUTIVE diverged rounds instead; at CF_SINGLE_PEER_REANCHOR_ROUNDS force
    // a (still CF_CONTINUITY_REANCHOR_MAX-bounded) re-anchor.
    uint8_t  cfSingleDisagreeRounds;
    // Session-scoped re-dial penalty (churn fix, see PEER_PENALTY_* above).
    // penaltyCount only ever grows and is CLAMPED to PEER_PENALTY_MAX by every reader
    // (both BRPeerPenaltyContains call sites pass `min(penaltyCount, PEER_PENALTY_MAX)`;
    // that helper does no bounds checking of its own). Entries age out via its
    // until-vs-now check. Once full, inserts evict by EXPIRY, not insertion order --
    // see _penalizeFor. Zero-initialized by BRPeerManagerNewEx's calloc.
    UInt128  penaltyAddr[PEER_PENALTY_MAX];
    uint16_t penaltyPort[PEER_PENALTY_MAX];
    time_t   penaltyUntil[PEER_PENALTY_MAX];
    size_t   penaltyCount;
    // Pinned own-node: a user-paired node kept as a reserved, never-churn-evicted
    // CF peer. pinnedPort == 0 means no pin. pinnedExclusive: dial ONLY this node.
    // Zero-initialized by BRPeerManagerNewEx's calloc (matching the penalty arrays).
    UInt128  pinnedAddr;
    uint16_t pinnedPort;
    int      pinnedExclusive;
    // Only the pinned node may be dialled, said on its own (BRPeerManagerSetPinnedOnly): it outlives the
    // pin, so with no pin nobody is dialled. calloc's 0 is off, and nothing else sets it.
    int      pinnedOnly;
    // The network's canon addresses (BRPeerCanonAddrs), parsed once in BRPeerManagerNewEx from
    // params: the candidate list's protected peers are these on params->standardPort, plus the pin
    // (BRPeerListCap.h).
    UInt128  listCanon[BR_PEER_CANON_MAX_COUNT];
    size_t   listCanonCount;
    // Per-peer "answered cfheaders/cfilter this session" set (positive CF-served
    // signal; mirrors cfDisagreedPeers). Ring buffer, calloc-zeroed.
    UInt128  cfServedAddr[16];
    uint16_t cfServedPort[16];
    size_t   cfServedCount;
    // OWNNODE-LIVE: per served entry, one clock per request class (CF_SERVED_HDR / CF_SERVED_FLT),
    // so "served" means serving now. See BRCFServedClock (BRPeerCFStatus.h).
    BRCFServedClock cfServedClock[16][2];
    pthread_mutex_t lock;
};

// ---- LOCK-HOLD PROFILER ------------------------------------------------------------------
//
// manager->lock serializes the entire peer manager. While it is held, every peer thread, the
// keepalive, and the CF scan driver are stopped. A hold measured in SECONDS is therefore never
// acceptable, and one measured in MINUTES is an outage.
//
// Measured on a Note 8, 2026-08-05: the lock was held CONTINUOUSLY FOR 43 MINUTES while a single
// thread burned 915 seconds of user CPU and 93 of the process's 103 threads sat in futex behind
// it. ASan was silent throughout, so it is not corruption — it is an algorithmic hold. Two
// suspects (_BRPeerManagerClearMemory, _BRPeerManagerBlockFloor) were instrumented individually
// first and BOTH came back clean, which is why this now wraps the lock itself: guessing at
// candidate functions one at a time is exactly the treadmill this is meant to end.
//
// Not behind a debug flag, and not sampled. Cost is one gettimeofday per acquire/release against
// a threshold healthy code never approaches, and the whole reason that hold went unexplained for
// two days is that nothing measured it.
//
// SAFE BECAUSE THE LOCK IS NON-RECURSIVE (pthread_mutex_init(..., NULL) at BRPeerManagerNew): one
// holder at a time, so the single timestamp cannot be clobbered by nesting.
#ifndef CF_SLOW_PHASE_MS
#define CF_SLOW_PHASE_MS 2000.0
#endif

// Its OWN log channel, deliberately NOT CF_RETENTION_WLOG. The host KATs hijack that macro to
// count warnings and assert the count — cf_scan_ledger_drive_kat does
// check(g_wlogCount == wlogBefore, "no ABANDONED warn-log on the clean retain path"). Routing
// profiler output through it made a timing-dependent line increment a counter the ledger tests
// treat as semantic, and that KAT went red. A diagnostic must never share a channel whose
// silence other tests assert.
#ifndef CF_SLOW_WLOG
#if defined(__ANDROID__)
#define CF_SLOW_WLOG(...) __android_log_print(ANDROID_LOG_WARN, "bread", __VA_ARGS__)
#elif defined(TARGET_OS_MAC) && defined(__OBJC__)
#define CF_SLOW_WLOG(...) NSLog(__VA_ARGS__)
#else
#define CF_SLOW_WLOG(...) do { fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } while (0)
#endif
#endif

static inline double _cfNowMs(void)
{
    struct timeval _tv;
    gettimeofday(&_tv, NULL);
    return (double)_tv.tv_sec * 1000.0 + (double)_tv.tv_usec / 1000.0;
}

// Holder identity lives in FILE-STATIC ATOMICS, not in the manager struct, for one reason: the
// whole point is to read it from a thread that is BLOCKED and cannot take the lock — and, since
// the guard that normally protects g_peerManager is exactly the thing that is stuck, it must also
// be readable WITHOUT touching the manager pointer at all. A global cannot dangle.
//
// Non-recursive lock + one manager in practice, so a single slot is accurate. Reads are racy by
// construction; that is fine for a diagnostic, and the function pointer is always a __func__
// string literal in static storage, so it is never a dangling read.
static _Atomic double       g_lockHeldSinceMs = 0.0;
static const char * _Atomic g_lockHolderFn    = NULL;
static _Atomic int          g_lockHolderLine  = 0;

// Milliseconds the peer-manager lock has been held right now, 0 if free. Takes NO lock.
double BRPeerManagerLockHeldMs(const char **outFn, int *outLine)
{
    double since = atomic_load_explicit(&g_lockHeldSinceMs, memory_order_relaxed);
    if (outFn)   *outFn   = atomic_load_explicit(&g_lockHolderFn, memory_order_relaxed);
    if (outLine) *outLine = atomic_load_explicit(&g_lockHolderLine, memory_order_relaxed);
    if (since <= 0.0) return 0.0;
    return _cfNowMs() - since;
}

// WAIT time, not hold time. MGR_UNLOCK below reports how long a holder KEPT the lock, and
// during the 2026-08-07 restore it never once fired — yet eight peer threads sat inside
// `headers` dispatch for up to 699s. Both facts are consistent only if the time is spent
// WAITING to acquire, which nothing measured. pthread mutexes are not fair: with 8 threads
// each acquiring ~2000 times per headers message, a barging waiter can starve for minutes
// while every individual hold stays microseconds. This distinguishes "someone holds it too
// long" (hold log) from "too many acquisitions, unfairly scheduled" (this log) — which point
// at completely different fixes, so guessing between them is not acceptable.
#define MGR_LOCK(m)                                                                          \
    do {                                                                                     \
        double _waitStart = _cfNowMs();                                                       \
        pthread_mutex_lock(&(m)->lock);                                                      \
        double _waited = _cfNowMs() - _waitStart;                                            \
        if (_waited >= CF_SLOW_PHASE_MS) {                                                   \
            CF_SLOW_WLOG("[CF-SLOW] manager->lock WAITED %.1fs to acquire at %s:%d "          \
                         "(holder on entry %s:%d) — long WAIT with short HOLDS is lock "      \
                         "starvation, not a slow critical section",                           \
                         _waited / 1000.0, __func__, __LINE__,                                \
                         (m)->lockHolderFn ? (m)->lockHolderFn : "?", (m)->lockHolderLine);   \
        }                                                                                     \
        atomic_store_explicit(&g_lockHeldSinceMs, _cfNowMs(), memory_order_relaxed);         \
        atomic_store_explicit(&g_lockHolderFn, __func__, memory_order_relaxed);              \
        atomic_store_explicit(&g_lockHolderLine, __LINE__, memory_order_relaxed);            \
        (m)->lockHeldSinceMs = _cfNowMs();                                                   \
        (m)->lockHolderFn    = __func__;                                                     \
        (m)->lockHolderLine  = __LINE__;                                                     \
    } while (0)

#define MGR_UNLOCK(m)                                                                        \
    do {                                                                                     \
        double      _held = _cfNowMs() - (m)->lockHeldSinceMs;                               \
        const char *_fn   = (m)->lockHolderFn;                                               \
        int         _ln   = (m)->lockHolderLine;                                             \
        (m)->lockHeldSinceMs = 0.0;                                                          \
        atomic_store_explicit(&g_lockHeldSinceMs, 0.0, memory_order_relaxed);                \
        pthread_mutex_unlock(&(m)->lock);                                                    \
        if (_held >= CF_SLOW_PHASE_MS) {                                                     \
            CF_SLOW_WLOG("[CF-SLOW] manager->lock held %.1fs — acquired at %s:%d, released "  \
                         "at %s:%d", _held / 1000.0, _fn ? _fn : "?", _ln, __func__,          \
                         __LINE__);                                                          \
        }                                                                                    \
    } while (0)

// Phase timer for a specific span INSIDE a critical section, when knowing which lock holder is
// slow is not enough and the sub-phase matters.
#define CF_PHASE_START(v) double v = _cfNowMs()
#define CF_PHASE_END(v, name, fmt, ...)                                                      \
    do {                                                                                     \
        double _el = _cfNowMs() - (v);                                                       \
        if (_el >= CF_SLOW_PHASE_MS) {                                                       \
            CF_SLOW_WLOG("[CF-SLOW] %s took %.1fs — " fmt, (name), _el / 1000.0, __VA_ARGS__); \
        }                                                                                    \
    } while (0)

// Snapshot the scalar status values the Android UI polls into the lock-free atomic
// mirrors. MUST be called with manager->lock held (so lastBlock / compactFilterChain
// / connectedPeers are valid to read). Cheap: a few scalar reads plus one short walk
// of connectedPeers. Called from the worker/sync paths that already hold the lock so
// the JNI status accessors can read the mirrors WITHOUT the lock and never block
// behind a heavy compact-filter sync (which is what ANR'd the PIN screen).
static void _BRPeerManagerRefreshCachedStatus(BRPeerManager *manager)
{
    if (manager->lastBlock) {
        atomic_store_explicit(&manager->cachedLastHeight, manager->lastBlock->height, memory_order_relaxed);
        atomic_store_explicit(&manager->cachedLastTimestamp, manager->lastBlock->timestamp, memory_order_relaxed);
    }
    atomic_store_explicit(&manager->cachedEstimatedHeight, manager->estimatedHeight, memory_order_relaxed);
    atomic_store_explicit(&manager->cachedSyncStartHeight, manager->syncStartHeight, memory_order_relaxed);
    atomic_store_explicit(&manager->cachedHasDownloadPeer, manager->downloadPeer ? 1 : 0, memory_order_relaxed);
    atomic_store_explicit(&manager->cachedSyncMode, (int)manager->syncMode, memory_order_relaxed);

    uint32_t cfTip = manager->compactFilterChain
                     ? BRCompactFilterChainNextHeight(manager->compactFilterChain) : 0;
    atomic_store_explicit(&manager->cachedCFTip, cfTip, memory_order_relaxed);

    // Two counts, because they answer two questions (PEER-COUNT-HANDSHAKED). `pc` is every peer
    // that is not disconnected, so it includes one that is still dialling or mid-handshake: "is
    // anything in flight?", which is what a recovery decision needs (a manager with a dial in
    // flight is not dead, and must not be torn down as if it were). `hc` is the peers whose
    // version/verack handshake has completed: "how many peers can this wallet talk to?", which is
    // the number a screen shows. Showing `pc` told the user "N peers" while N sockets were dialling.
    // (connectedPeers, despite its name, holds a peer from the moment it is dialled.)
    int pc = 0, hc = 0;
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeerStatus st = BRPeerConnectStatus(manager->connectedPeers[i - 1]);
        if (st != BRPeerStatusDisconnected) pc++;
#ifdef PEER_COUNT_HANDSHAKED_UNFIXED   // host-KAT comparison arm: a connecting peer counts as handshaken
        if (st != BRPeerStatusDisconnected) hc++;
#else
        if (st == BRPeerStatusConnected) hc++;
#endif
    }
    atomic_store_explicit(&manager->cachedPeerCount, pc, memory_order_relaxed);
    atomic_store_explicit(&manager->cachedHandshakedPeerCount, hc, memory_order_relaxed);
}

void BRPeerManagerSetStartBlock(BRPeerManager* manager, BRMerkleBlock* start) {
    if (!manager || !start) return;
    manager->startSyncFrom = start;
}

// The misbehaving penalty, closing the peer with the given ledger tag (BR_DISC_TAG_MISBEHAVIN unless a more
// specific rule applies, e.g. BR_DISC_TAG_HEADER_POW). The penalty itself does not depend on the tag.
static void _BRPeerManagerPeerMisbehavinTagged(BRPeerManager *manager, BRPeer *peer, BRPeerDisconnectTag tag)
{
    for (size_t i = array_count(manager->peers); i > 0; i--) {
        if (BRPeerEq(&manager->peers[i - 1], peer)) array_rm(manager->peers, i - 1);
    }

    if (++manager->misbehavinCount >= 10) { // clear out stored peers so we get a fresh list from DNS for next connect
        manager->misbehavinCount = 0;
        array_clear(manager->peers);
    }

    BRPeerDisconnectTagged(peer, tag);
}

static void _BRPeerManagerPeerMisbehavin(BRPeerManager *manager, BRPeer *peer)
{
    _BRPeerManagerPeerMisbehavinTagged(manager, peer, BR_DISC_TAG_MISBEHAVIN);
}

static void _BRPeerManagerSyncStopped(BRPeerManager *manager)
{
    manager->syncStartHeight = 0;

    if (manager->downloadPeer) {
        // don't cancel timeout if there's a pending tx publish callback
        for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
            if (manager->publishedTx[i - 1].callback != NULL) return;
        }
    
        BRPeerScheduleDisconnect(manager->downloadPeer, -1); // cancel sync timeout
    }
}

// Adds transaction to list of tx to be published, along with any unconfirmed inputs.
//
// Returns 1 if `tx` was taken into the list — the manager owns it from then on — and 0 if an
// equal transaction was already pending, in which case the CALLER still owns the copy it passed.
//
// A duplicate is not simply a no-op. If the pending entry carries no callback (it was added as a
// parent input, or its original publisher has already been answered) it adopts the fresh one, so
// a re-published send stays trackable through getPublishResult instead of reporting -1 for the
// rest of the process's life. This matters more now than it used to: a peer timeout no longer
// clears the entry, so the 90-second stranded-send sweep re-publishing a still-pending send is
// the normal path rather than a corner case.
//
// Each new entry records who owns its object (see BRPublishedTx). `owned` is 1 when the object is
// the publish list's to release and 0 when it is a record the wallet owns. The parent-input walk
// below, and _peerRelayedTx, add wallet records straight from BRWalletTransactionForHash and pass
// owned = 0; a caller handing a transaction over for broadcast passes owned = 1 through the wrapper.
//
// Ownership is decided exactly, at add time: a caller may hand over the very object it registered
// with the wallet (the classic register-then-publish shape), and that object is the wallet's, so
// owned = 1 is kept only when the wallet's record for the hash is a DIFFERENT object. After this,
// owned == 1 means precisely "a distinct object the list must release", and every drop site
// releases by ownership alone (_BRPeerManagerDropEntry).
//
// A duplicate only adopts the fresh callback and keeps the existing entry's owner: an entry's
// owner never changes when its callback does, so a wallet-owned entry stays the wallet's alone
// to release.
//
// Returns PUBLISH_ADD_TAKEN when a new entry took the object; PUBLISH_ADD_DUPLICATE when an
// equal entry already existed (the caller keeps the object it passed; a fresh callback was adopted
// if the entry had none); PUBLISH_ADD_PENDING when an equal entry exists whose own callback is
// still pending, so the fresh callback was NOT adopted — the caller answers it (EALREADY).
#define PUBLISH_ADD_TAKEN      1
#define PUBLISH_ADD_DUPLICATE  0
#define PUBLISH_ADD_PENDING  (-1)
static int _BRPeerManagerAddTxToPublishListOwned(BRPeerManager *manager, BRTransaction *tx, void *info,
                                                 void (*callback)(void *, int), int owned)
{
    if (tx && tx->blockHeight == TX_UNCONFIRMED) {
        for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
            // Decided by the cached hash, never by reading the listed object.
            if (! UInt256Eq(manager->publishedTxHashes[i - 1], tx->txHash)) continue;
#ifndef PUBLISH_SURVIVOR_UNFIXED
            if (callback && manager->publishedTx[i - 1].callback == NULL) {
                manager->publishedTx[i - 1].info = info;
                manager->publishedTx[i - 1].callback = callback;
            }
            else if (callback) return PUBLISH_ADD_PENDING;
#endif
            return PUBLISH_ADD_DUPLICATE;
        }

#if ! defined(PUBLISH_OWNED_AT_ADD_UNFIXED) && ! defined(PUBLISH_OWNED_FOLLOWS_UNFIXED)
        // Ownership follows the object: an object the wallet already holds as its record is the
        // wallet's, whatever the caller believed.
        if (owned) owned = (BRWalletTransactionForHash(manager->wallet, tx->txHash) != tx);
#endif
        array_add(manager->publishedTx, ((BRPublishedTx) { tx, info, callback, owned }));
        array_add(manager->publishedTxHashes, tx->txHash);

        for (size_t i = 0; i < tx->inCount; i++) {
            // A parent input is read from the wallet, so the wallet owns it: owned = 0.
            _BRPeerManagerAddTxToPublishListOwned(manager,
                BRWalletTransactionForHash(manager->wallet, tx->inputs[i].txHash), NULL, NULL, 0);
        }
        return PUBLISH_ADD_TAKEN;
    }

    return PUBLISH_ADD_DUPLICATE;
}

// The object handed here is one a caller relinquishes for broadcast, so the publish list owns it
// (unless the wallet already holds that very object — see above). Wallet records re-added from
// inside the manager call ...Owned(.., 0) directly instead.
static int _BRPeerManagerAddTxToPublishList(BRPeerManager *manager, BRTransaction *tx, void *info,
                                            void (*callback)(void *, int))
{
    return _BRPeerManagerAddTxToPublishListOwned(manager, tx, info, callback, 1);
}

// Caller holds manager->lock. Queues a verdict for delivery by the next _BRPeerManagerFlushAnswers.
static void _BRPeerManagerQueueAnswer(BRPeerManager *manager, void *info, void (*callback)(void *, int),
                                      int error)
{
    if (! callback) return;
    array_add(manager->pendingAnswers, ((BRPublishAnswer) { info, callback, error }));
}

// Caller holds manager->lock. THE one place an entry leaves the publish list. Its callback, if
// still pending, is answered exactly once with `error` (queued; delivered after the unlock), and
// its object is released iff the list owns it. The entry's object is never read here: the cached
// hash decides everything, so an entry whose wallet record is already gone is safe to drop.
//
//   error 0          the transaction confirmed (the truthful verdict)
//   EINVAL           the wallet judged it invalid when a peer asked for it
//   ENOTCONN/ETIMEDOUT  a disconnect cancelled it; ENOTCONN also at manager teardown
//   ECANCELED        the wallet itself removed the transaction
static void _BRPeerManagerDropEntry(BRPeerManager *manager, size_t idx, int error)
{
    BRPublishedTx e = manager->publishedTx[idx];
    int release;

#ifdef PUBLISH_LIST_OWNERSHIP_UNFIXED
    // Comparison arm only: the shape before ownership was recorded per entry — a cancellation
    // released every entry's object; confirmation and an invalid request released whenever the
    // wallet held no equal hash.
    release = (error == 0 || error == EINVAL) ?
              ! BRWalletTransactionForHash(manager->wallet, manager->publishedTxHashes[idx]) :
              (error == ECANCELED) ? 0 : 1;
#else
    release = e.owned;
#endif
#ifdef PUBLISH_ANSWER_ONCE_UNFIXED
    // Comparison arm only: the shape where confirmation and a wallet-side removal dropped the
    // entry without answering its callback.
    if (error == 0 || error == ECANCELED) e.callback = NULL;
#endif
    _BRPeerManagerQueueAnswer(manager, e.info, e.callback, error);
    array_rm(manager->publishedTx, idx);
    array_rm(manager->publishedTxHashes, idx);
    if (release) BRTransactionFree(e.tx);
}

// Delivers every queued verdict. Called by each function that may have dropped or answered an
// entry, AFTER it has released manager->lock — a callback fired under the lock would deadlock a
// consumer that re-enters the manager from it. Cheap when nothing is queued.
static void _BRPeerManagerFlushAnswers(BRPeerManager *manager)
{
    BRPublishAnswer *answers;

    MGR_LOCK(manager);
    if (array_count(manager->pendingAnswers) == 0) { MGR_UNLOCK(manager); return; }
    answers = manager->pendingAnswers;
    array_new(manager->pendingAnswers, 4);
    MGR_UNLOCK(manager);

    for (size_t i = 0; i < array_count(answers); i++) answers[i].callback(answers[i].info, answers[i].error);
    array_free(answers);
}

// Caller holds manager->lock. Answers the entry for txHash — once — without dropping it: the entry
// stays under the existing rules (confirmation, cancellation, removal, teardown find it already
// answered and drop it without a second answer). Returns 1 if a pending callback was taken.
static int _BRPeerManagerAnswerEntry(BRPeerManager *manager, UInt256 txHash, int error)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (! UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) continue;
        if (manager->publishedTx[i - 1].callback == NULL) return 0;
        _BRPeerManagerQueueAnswer(manager, manager->publishedTx[i - 1].info, manager->publishedTx[i - 1].callback,
                                  error);
        manager->publishedTx[i - 1].info = NULL;
        manager->publishedTx[i - 1].callback = NULL;
        return 1;
    }
    return 0;
}

// Caller holds manager->lock. Records, for every entry, whether the wallet holds a record of its hash
// right now. Taken immediately before a wallet-side removal, so the purge below can tell a record the
// removal released from a hash the wallet never held. held[] has array_count(publishedTx) slots.
static void _BRPeerManagerSnapshotHeld(BRPeerManager *manager, int held[])
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        held[i - 1] = BRWalletTransactionForHash(manager->wallet, manager->publishedTxHashes[i - 1]) != NULL;
    }
}

// Caller holds manager->lock, and the wallet has just removed one or more transactions; held[] is the
// snapshot _BRPeerManagerSnapshotHeld took right before. Drops every entry whose hash the wallet held
// before the removal and does not hold now — the removed transaction and every dependant the wallet
// released with it — answering a pending publish with ECANCELED once. The object is released iff the
// list owns it: a wallet-owned entry's object was the wallet's to release (and it has), and the
// list's own distinct copy of a send the wallet just discarded has no purpose left and nothing else
// holds it. Decided by the cached hash: the entry's object may already be released, so it is never
// read here. An entry for a hash the wallet never held is untouched.
static void _BRPeerManagerPurgeReleasedRecords(BRPeerManager *manager, const int held[])
{
#ifndef PUBLISH_REMOVE_PURGE_UNFIXED
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
#ifdef PUBLISH_REMOVE_OWNED_SKIP_UNFIXED
        // Comparison arm only: the shape that kept every entry the list owned — which is every
        // publish the wallet's own bridge makes — so a removed send stayed listed and pending.
        if (manager->publishedTx[i - 1].owned) continue;
#endif
        if (! held[i - 1]) continue;
        if (BRWalletTransactionForHash(manager->wallet, manager->publishedTxHashes[i - 1])) continue;
        _BRPeerManagerDropEntry(manager, i - 1, ECANCELED);
    }
#else
    (void)manager; (void)held;
#endif
}

// Caller holds manager->lock. Registering a listed object into the wallet makes the wallet that
// object's owner, so the listed entry follows the object to owned = 0: the wallet is its one
// owner and releases it, and the publish list never does. Ownership following the object keeps
// every object released exactly once. A no-op when the wallet did not take tx -- it refused it, or
// its record of the hash is a separate object (the list keeps ownership of its own) -- or when no
// entry points at tx. Whether the wallet took tx is the registration's own answer, `held`
// (REGISTER-RESULT), read under the wallet's lock, not a lookup made after it.
static void _BRPeerManagerOwnershipFollowsObject(BRPeerManager *manager, const BRTransaction *tx,
                                                 BRWalletRegisterOutcome held)
{
    if (! tx || ! BRWalletRegisterOutcomeHeld(held)) return;
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (manager->publishedTx[i - 1].tx == tx) manager->publishedTx[i - 1].owned = 0;
    }
}

static size_t _BRPeerManagerBlockLocators(BRPeerManager *manager, UInt256 locators[], size_t locatorsCount)
{
    // append 10 most recent block hashes, decending, then continue appending, doubling the step back each time,
    // finishing with the genesis block (top, -1, -2, -3, -4, -5, -6, -7, -8, -9, -11, -15, -23, -39, -71, -135, ..., 0)
    BRMerkleBlock *block = manager->lastBlock;
    int32_t step = 1, i = 0, j;
    
    while (block && block->height > 0) {
        if (locators && i < locatorsCount) locators[i] = block->blockHash;
        if (++i >= 10) step *= 2;
        
        for (j = 0; block && j < step; j++) {
            block = BRSetGet(manager->blocks, &block->prevBlock);
        }
    }
    
    if (locators && i < locatorsCount) locators[i] = genesis_block_hash(manager->params);
    return ++i;
}

static void _setApplyFreeBlock(void *info, void *block)
{
    BRMerkleBlockFree(block);
}

// BRSetApply over manager->checkpoints at teardown: release a checkpoint block that neither
// manager->blocks nor manager->orphans holds (by pointer identity). Those two sets free their own
// below; a block only the checkpoint set still holds has no other owner. That is a checkpoint stub
// _BRPeerManagerClearMemory pruned from blocks (it spares the very object checkpoints holds), one a
// same-hash header displaced while its height disagreed, or one an orphan drop spared.
static void _setApplyFreeCheckpointOnly(void *info, void *block)
{
    BRPeerManager *manager = info;

    if (BRSetGet(manager->blocks, block) != block && BRSetGet(manager->orphans, block) != block) {
        BRMerkleBlockFree(block);
    }
}

// Whether the platform said "only the pinned node" (BRPeerManagerSetPinnedOnly). Caller holds manager->lock.
static int _BRPeerManagerPinnedOnly(const BRPeerManager *manager)
{
#ifndef PINNED_ONLY_UNFIXED
    return manager->pinnedOnly;
#else
    (void)manager;   // RED ARM SEAM (own_node_only_kat): the intent is not read, only the pin's own flag
    return 0;
#endif
}

// The one answer to "may this address be dialled": any, unless the wallet is held to the pinned node, by
// the pin's exclusive flag or by the intent; then the pin alone, and nobody when there is none. Caller
// holds manager->lock.
static int _BRPeerManagerMayDial(const BRPeerManager *manager, UInt128 address, uint16_t port)
{
    if (! manager->pinnedExclusive && ! _BRPeerManagerPinnedOnly(manager)) return 1;
    return BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort, address, port);
}

// Is `peer` the user's own node, and the only peer this wallet may use? Caller holds manager->lock.
static int _BRPeerManagerIsOnlyNode(const BRPeerManager *manager, const BRPeer *peer)
{
    return (manager->pinnedExclusive || _BRPeerManagerPinnedOnly(manager)) && manager->pinnedPort != 0 &&
           BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort, peer->address, peer->port);
}

// Moves the list's protected peers (the pin, the canon on the standard port) to its front, so the
// trims that cut from the end never remove one (BRPeerListCap.h). Caller holds manager->lock.
static void _BRPeerManagerProtectedFirst(BRPeerManager *manager) {
#ifndef PEER_LIST_TRIM_UNPROTECTED_RED
	BRPeerListProtectedFirst(manager->peers, array_count(manager->peers), manager->pinnedAddr, manager->pinnedPort,
	                         manager->listCanon, manager->listCanonCount, manager->params->standardPort);
#else
	(void)manager;   // RED ARM SEAM (peer_list_cap_kat): the trims cut whatever sits at the end
#endif
}

// The one add to manager->peers. Returns 1 when the peer went in, 0 when it was already there or
// the list is full and keeps it out. The list never holds more than BR_PEER_LIST_MAX_PEERS: at the
// limit a new peer replaces the oldest peer that is neither pinned nor a canon address on the
// standard port, when that one is older than it (BRPeerListCap.h has the rule). Caller holds
// manager->lock.
static size_t _BRPeerManagerAddPeer(BRPeerManager *manager, BRPeer *peer) {
	size_t add = 1;
	for (size_t i = array_count(manager->peers); i > 0; i--) {
		BRPeer* otherPeer = (BRPeer*) &(manager->peers[i - 1]);
		if (BRPeerEq(otherPeer, peer)) { i = 1; add = 0;}
	}
	if (add == 0) return 0;
#ifdef PEER_LIST_CAP_UNFIXED
	array_add(manager->peers, *peer);       // RED ARM SEAM (peer_list_cap_kat): the add with no limit
#else
	if (array_count(manager->peers) < BR_PEER_LIST_MAX_PEERS) {
		array_add(manager->peers, *peer);
	} else {
		size_t slot = BRPeerListCapSlot(manager->peers, array_count(manager->peers), peer,
		                                manager->pinnedAddr, manager->pinnedPort,
		                                manager->listCanon, manager->listCanonCount, manager->params->standardPort);

		if (slot == BR_PEER_LIST_REFUSE) return 0;
		manager->peers[slot] = *peer;
	}
#endif
	return 1;
}

// Public wrapper around _BRPeerManagerAddPeer for runtime peer injection from
// e.g. a seeder API. The init-time savedPeers blob is consumed once at peer-
// manager creation and never reread, so injecting into that path after the
// fact is a silent no-op — callers seeing "0 peers" while their seeder is
// returning fresh peers want THIS function instead. Holds the manager lock
// because manager->peers may be mutated concurrently by the message handler.
int BRPeerManagerAddPeer(BRPeerManager *manager, UInt128 address, uint16_t port,
                          uint64_t services)
{
    assert(manager != NULL);
    BRPeer peer = (BRPeer){ address, port, services, (uint64_t)time(NULL), 0 };
    MGR_LOCK(manager);
    size_t added = _BRPeerManagerAddPeer(manager, &peer);
    MGR_UNLOCK(manager);
    return (int)added;
}

// Generate the gap+100 look-ahead address window for every script type
// (segwit, legacy, taproot; external+internal) into the wallet's allAddrs.
// allAddrs feeds BOTH the bloom filter and compact filters
// (BRWalletGetFilterElements), so incoming payments up to ~100 indices ahead of
// the highest-used address stay watched. This is bloom-INDEPENDENT: it must run
// in COMPACT_FILTERS_ONLY too (where no bloom filter is ever loaded), otherwise
// the CF match window decays to the bare gap limit as addresses are consumed and
// a look-ahead receive is missed. BRWalletUnusedAddrs is idempotent once the
// window is generated; scriptType-2 no-ops until the BIP86 key is installed.
static void _BRPeerManagerPregenAddrWindow(BRPeerManager *manager)
{
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 1);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 1);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 0);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 0);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 2);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 2);
    // The account trees (script types 3 and 4): their window plus the same kind of cushion, so a
    // use of an account address does not grow the set (and rewind the scan) every time. No-ops for
    // a tree that is not installed.
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 0, 3);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 1, 3);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 0, 4);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 1, 4);
}

// Bloom filter loader + reload cluster (_BRPeerManagerLoadBloomFilter,
// _updateFilterRerequestDone/_updateFilterLoadDone/_updateFilterPingDone,
// _BRPeerManagerUpdateFilter) removed — CF-only mode never loaded a bloom
// filter (the loader early-returned for COMPACT_FILTERS_ONLY), so this was
// already dead weight. The gap+100 look-ahead these functions maintained is
// still generated by _BRPeerManagerPregenAddrWindow above, called directly
// from the CF path (_BRPeerManagerOnFilterCapablePeerConnected) and from
// _peerRelayedTx below.

static void _BRPeerManagerUpdateTx(BRPeerManager *manager, const UInt256 txHashes[], size_t txCount,
                                   uint32_t blockHeight, uint32_t timestamp)
{
    if (blockHeight != TX_UNCONFIRMED) { // remove confirmed tx from publish list and relay counts
        for (size_t i = 0; i < txCount; i++) {
            for (size_t j = array_count(manager->publishedTx); j > 0; j--) {
                // Decided by the cached hash, never by reading the listed object. A confirmed
                // transaction is the truthful verdict 0 for a still-pending publish; the list's own
                // object is released here (ownership is exact, see _BRPeerManagerAddTxToPublishListOwned).
                if (! UInt256Eq(txHashes[i], manager->publishedTxHashes[j - 1])) continue;
                _BRPeerManagerDropEntry(manager, j - 1, 0);
            }
            
            for (size_t j = array_count(manager->txRelays); j > 0; j--) {
                if (! UInt256Eq(txHashes[i], manager->txRelays[j - 1].txHash)) continue;
                array_free(manager->txRelays[j - 1].peers);
                array_rm(manager->txRelays, j - 1);
            }

            _BRTxPeerListDrop(manager->txRejects, txHashes[i]);   // a confirmed transaction was not refused
        }
    }
    
    BRWalletUpdateTransactions(manager->wallet, txHashes, txCount, blockHeight, timestamp);
}

// unconfirmed transactions that aren't in the mempools of any of connected peers have likely dropped off the network
static void _requestUnrelayedTxGetdataDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    int isPublishing;
    size_t count = 0;

    free(info);
    MGR_LOCK(manager);
    if (success) peer->flags |= PEER_FLAG_SYNCED;
    
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        peer = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(peer) == BRPeerStatusConnected) count++;
        if ((peer->flags & PEER_FLAG_SYNCED) != 0) continue;
        count = 0;
        break;
    }

    // don't remove transactions until we're connected to maxConnectCount peers, and all peers have finished
    // relaying their mempools
    if (count >= manager->maxConnectCount) {
        size_t txCount = BRWalletTxUnconfirmedBefore(manager->wallet, NULL, 0, TX_UNCONFIRMED);
        BRTransaction *txs[BR_VLA_LEN((txCount < 10000) ? txCount : 10000)];
        UInt256 hashes[BR_VLA_LEN((txCount < 10000) ? txCount : 10000)];
        
        txCount = BRWalletTxUnconfirmedBefore(manager->wallet, txs, sizeof(txs)/sizeof(*txs), TX_UNCONFIRMED);
        // Walk a snapshot of HASHES, not of pointers: a removal below also releases the record's
        // dependants, which may sit later in this list, so each record is looked up again at its turn
        // and skipped once the wallet no longer holds it.
        for (size_t i = 0; i < txCount; i++) hashes[i] = txs[i]->txHash;

        for (size_t i = 0; i < txCount; i++) {
#ifdef UNRELAYED_SWEEP_RELOOKUP_UNFIXED
            BRTransaction *tx = txs[i];   // comparison arm only: today's walk over pointers a removal may have released
#else
            BRTransaction *tx = BRWalletTransactionForHash(manager->wallet, hashes[i]);
            if (! tx) continue;           // released as a dependant of a record removed above
#endif
            isPublishing = 0;
            
            for (size_t j = array_count(manager->publishedTx); ! isPublishing && j > 0; j--) {
                if (UInt256Eq(manager->publishedTxHashes[j - 1], tx->txHash) &&
                    manager->publishedTx[j - 1].callback != NULL) isPublishing = 1;
            }
            
            if (! isPublishing && _BRTxPeerListCount(manager->txRelays, tx->txHash) == 0 &&
                _BRTxPeerListCount(manager->txRequests, tx->txHash) == 0) {
                // Don't remove unconfirmed transactions while still syncing.
                // Saved transactions are loaded with blockHeight=TX_UNCONFIRMED
                // (BRTransactionSerialize doesn't persist block heights). The
                // sync will re-confirm them, but this cleanup fires first and
                // deletes them because no peer relays old confirmed txs.
                // Only clean up after we've reached the chain tip.
                if (manager->lastBlock->height >= manager->estimatedHeight) {
                    // Even at chain tip, don't remove transactions the wallet
                    // has a stake in. Historical sends loaded from saved_txs
                    // sit here with blockHeight=TX_UNCONFIRMED and no peer
                    // still relaying them (they're old confirmed txs, long
                    // since out of every mempool), but they're part of the
                    // wallet's ledger — we spent our own UTXOs producing them
                    // or received coins in them. Removing them here is what
                    // caused users to see their sends flash into history on
                    // app launch and then vanish the moment the sync hit tip.
                    //
                    // A token output the wallet owns is a stake as well. A
                    // DigiDollar output is zero-value by protocol (its amount is
                    // in the "DD" OP_RETURN) and a DigiAsset carrier can be, so
                    // the DGB sums alone score such a receive zero. The record is
                    // also what the app's confirmation reconcile promotes to
                    // release the credit held back while it is pending.
#if defined(UNCONF_CREDIT_UNFIXED) || defined(TIPSWEEP_TOKEN_STAKE_UNFIXED)   /* both comparison arms predate row 32 */
                    int stake = BRWalletAmountSentByTx(manager->wallet, tx) != 0 ||
                                BRWalletAmountReceivedFromTx(manager->wallet, tx) != 0;
#else
                    // A plain receive is no stake on its own (4.1.2 row 32, dhikariski11 1a14c897): saved
                    // records keep their heights now (saved_transactions_deserialize.h), so what reaches
                    // this point really is unconfirmed, and a foreign unconfirmed receive no peer relays
                    // or requests -- with every connected peer's mempool heard -- was credited at 0-conf
                    // and kept forever, a payment that never happened. It goes; an honest one that
                    // confirms comes back with its block (the compact-filter match). A send keeps its
                    // stake (the wallet spent its own coins), and so does an owned token output (below).
                    int stake = BRWalletAmountSentByTx(manager->wallet, tx) != 0;
#endif
                    // (the comparison arm, -DTIPSWEEP_TOKEN_STAKE_UNFIXED, counts the DGB sums alone)
#ifndef TIPSWEEP_TOKEN_STAKE_UNFIXED
                    if (! stake) stake = BRWalletTxHasOwnedTokenOutput(manager->wallet, tx);
#endif
#ifndef UNCONF_DEPENDANT_UNFIXED
                    // A receive the wallet's own held send spends is that send's stake too (review R5): removing
                    // it releases the send as its dependant, and the send's other coins became selectable while
                    // it may still sit in the network's mempools. Its dependants are unconfirmed, so in this list.
                    for (size_t k = 0; ! stake && k < txCount; k++) {
                        BRTransaction *d = BRWalletTransactionForHash(manager->wallet, hashes[k]);

                        if (! d || UInt256Eq(d->txHash, tx->txHash) || BRWalletAmountSentByTx(manager->wallet, d) == 0)
                            continue;
                        for (size_t j = 0; j < d->inCount; j++) {
                            if (UInt256Eq(d->inputs[j].txHash, tx->txHash)) { stake = 1; break; }
                        }
                    }
#endif
                    if (! stake) {
                        // The wallet releases a record: no entry may go on naming it.
                        size_t listed = array_count(manager->publishedTx);
                        int held[listed > 0 ? listed : 1];
                        _BRPeerManagerSnapshotHeld(manager, held);
                        BRWalletRemoveTransaction(manager->wallet, tx->txHash);
                        _BRPeerManagerPurgeReleasedRecords(manager, held);
                    }
                }
            }
            else if (! isPublishing && _BRTxPeerListCount(manager->txRelays, tx->txHash) < manager->maxConnectCount){
                // set timestamp 0 to mark as unverified
                _BRPeerManagerUpdateTx(manager, &tx->txHash, 1, TX_UNCONFIRMED, 0);
            }
        }
    }

    MGR_UNLOCK(manager);
    _BRPeerManagerFlushAnswers(manager);
}

// caller must hold manager->lock. True while txHash is in the publish list. Decided by the cached
// hash, never by reading a listed object.
static int _BRPeerManagerPublishListed(BRPeerManager *manager, UInt256 txHash)
{
    for (size_t i = array_count(manager->publishedTxHashes); i > 0; i--) {
        if (UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) return 1;
    }
    return 0;
}

// caller must hold manager->lock. True while txHash is in its stem phase.
static int _BRPeerManagerIsStemming(BRPeerManager *manager, UInt256 txHash)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (manager->publishedTx[i - 1].stemming && UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) return 1;
    }
    return 0;
}

// caller must hold manager->lock. True while txHash is a stem this wallet is holding back from peer:
// in its stem phase, and peer is not the stem peer it was handed to.
static int _BRPeerManagerStemHidesFrom(BRPeerManager *manager, UInt256 txHash, const BRPeer *peer)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        const BRPublishedTx *p = &manager->publishedTx[i - 1];
        if (! p->stemming || ! UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) continue;
        return ! (UInt128Eq(p->stemAddress, peer->address) && p->stemPort == peer->port);
    }
    return 0;
}

static void _BRPeerManagerRequestUnrelayedTx(BRPeerManager *manager, BRPeer *peer)
{
    BRPeerCallbackInfo *info;
    size_t hashCount = 0, txCount = BRWalletTxUnconfirmedBefore(manager->wallet, NULL, 0, TX_UNCONFIRMED);
#ifndef UNRELAYED_TX_STACK_UNFIXED
    // On the heap: the count is however many unconfirmed records the wallet holds, which a peer can raise, and a
    // stack table that size can run past the peer thread's stack (4.1.3 G2)
    BRTransaction **tx = calloc(BR_VLA_LEN(txCount), sizeof(*tx));
    UInt256 *txHashes = calloc(BR_VLA_LEN(txCount), sizeof(*txHashes));

    assert(tx != NULL && txHashes != NULL);
#else
    BRTransaction *tx[BR_VLA_LEN(txCount)];
    UInt256 txHashes[BR_VLA_LEN(txCount)];
#endif
    
    txCount = BRWalletTxUnconfirmedBefore(manager->wallet, tx, txCount, TX_UNCONFIRMED);
    
    for (size_t i = 0; i < txCount; i++) {
        if (_BRPeerManagerStemHidesFrom(manager, tx[i]->txHash, peer)) continue;  // asking reveals it
        if (! _BRTxPeerListHasPeer(manager->txRelays, tx[i]->txHash, peer) &&
            ! _BRTxPeerListHasPeer(manager->txRequests, tx[i]->txHash, peer)) {
            txHashes[hashCount++] = tx[i]->txHash;
            _BRTxPeerListAddPeer(&manager->txRequests, tx[i]->txHash, peer);
        }
    }

    if (hashCount > 0) {
        BRPeerSendGetdata(peer, txHashes, hashCount, NULL, 0);
    
        if ((peer->flags & PEER_FLAG_SYNCED) == 0) {
            info = calloc(1, sizeof(*info));
            assert(info != NULL);
            info->peer = peer;
            info->manager = manager;
            BRPeerSendPing(peer, info, _requestUnrelayedTxGetdataDone);
        }
    }
    else peer->flags |= PEER_FLAG_SYNCED;
#ifndef UNRELAYED_TX_STACK_UNFIXED
    free(txHashes);
    free(tx);
#endif
}

static void _BRPeerManagerPublishPendingTx(BRPeerManager *manager, BRPeer *peer)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (manager->publishedTx[i - 1].callback == NULL) continue;
        BRPeerScheduleDisconnectTagged(peer, PROTOCOL_TIMEOUT, BR_DISC_TAG_PUBLISH); // schedule publish timeout
        break;
    }
    
    size_t count = array_count(manager->publishedTxHashes), n = 0;
    UInt256 hashes[count > 0 ? count : 1];

    for (size_t i = 0; i < count; i++) {
        if (_BRPeerManagerStemHidesFrom(manager, manager->publishedTxHashes[i], peer)) continue;
        hashes[n++] = manager->publishedTxHashes[i];
    }
    BRPeerSendInv(peer, hashes, n);
}

static void _postSyncDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    int syncFinished = 0;
    
    free(info);
    
    if (success) {
        peer_log(peer, "post-sync peer ready");
        MGR_LOCK(manager);
        if (manager->syncStartHeight > 0) {
            peer_log(peer, "sync succeeded");
            syncFinished = 1;
            _BRPeerManagerSyncStopped(manager);
        }

        _BRPeerManagerRequestUnrelayedTx(manager, peer);
        BRPeerSendGetaddr(peer); // request a list of other bitcoin peers
        MGR_UNLOCK(manager);
        if (manager->txStatusUpdate) manager->txStatusUpdate(manager->info);
        if (syncFinished && manager->syncStopped) manager->syncStopped(manager->info, 0);
    }
    else peer_log(peer, "post-sync peer probe failed");
}

static void _BRPeerManagerLoadMempools(BRPeerManager *manager)
{
    // after syncing, request mempools from connected peers. Formerly gated on
    // whether each peer's bloom filter was already fresh enough (fpRate check) to
    // skip a pre-mempool filter-reload ping; with bloom gone there is nothing to
    // wait on, so every peer goes straight to the same publish+mempool path the
    // "fresh filter" branch already used.
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *peer = manager->connectedPeers[i - 1];
        BRPeerCallbackInfo *info;

        if (BRPeerConnectStatus(peer) != BRPeerStatusConnected) continue;
        info = calloc(1, sizeof(*info));
        assert(info != NULL);
        info->peer = peer;
        info->manager = manager;

        _BRPeerManagerPublishPendingTx(manager, peer);
        if (BRPeerShouldRequestMempool(
                peer->services, manager->syncMode == BR_SYNC_MODE_COMPACT_FILTERS_ONLY)) {
            BRPeerSendMempool(peer, manager->publishedTxHashes,
                              array_count(manager->publishedTxHashes), info, _postSyncDone);
        }
        else {
            BRPeerSendPing(peer, info, _postSyncDone);
        }
    }
}

// returns a UINT128_ZERO terminated array of addresses for hostname that must be freed, or NULL if lookup failed
static UInt128 *_addressLookup(const char *hostname)
{
    struct addrinfo *servinfo, *p;
    UInt128 *addrList = NULL;
    size_t count = 0, i = 0;
    
    if (getaddrinfo(hostname, NULL, NULL, &servinfo) == 0) {
        for (p = servinfo; p != NULL; p = p->ai_next) count++;
        if (count > 0) addrList = calloc(count + 1, sizeof(*addrList));
        assert(addrList != NULL || count == 0);
        
        for (p = servinfo; p != NULL; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                addrList[i].u16[5] = 0xffff;
                addrList[i].u32[3] = ((struct sockaddr_in *)p->ai_addr)->sin_addr.s_addr;
                i++;
            }
            else if (p->ai_family == AF_INET6) {
                addrList[i++] = *(UInt128 *)&((struct sockaddr_in6 *)p->ai_addr)->sin6_addr;
            }
        }
        
        freeaddrinfo(servinfo);
    }
    
    return addrList;
}

// Deferred-free plumbing (defined next to BRPeerManagerFree, used by every thread-exit path).
static int  _BRPeerManagerDeferredFreeDue(BRPeerManager *manager);
static void _BRPeerManagerFreeNow(BRPeerManager *manager);

static void *_findPeersThreadRoutine(void *arg)
{
    BRPeerManager *manager = ((BRFindPeersInfo *)arg)->manager;
    uint64_t services = ((BRFindPeersInfo *)arg)->services;
    UInt128 *addrList, *addr;
    time_t now = time(NULL), age;
    int freeNow;
    
    pthread_cleanup_push(manager->threadCleanup, manager->info);
    addrList = _addressLookup(((BRFindPeersInfo *)arg)->hostname);
    free(arg);
    MGR_LOCK(manager);
    
    for (addr = addrList; addr && ! UInt128IsZero(*addr); addr++) {
        age = 24*60*60 + BRRand(2*24*60*60); // add between 1 and 3 days
		BRPeer peer = {*addr, manager->params->standardPort, services, now - age, 0};
		_BRPeerManagerAddPeer(manager,&peer);
    }

    manager->dnsThreadCount--;
    freeNow = _BRPeerManagerDeferredFreeDue(manager);
    MGR_UNLOCK(manager);
    if (addrList) free(addrList);
    pthread_cleanup_pop(1); // runs the callback captured at push time; does not touch manager
    if (freeNow) _BRPeerManagerFreeNow(manager); // last thread out of a parked manager
    return NULL;
}

// DNS peer discovery
static void _BRPeerManagerFindPeers(BRPeerManager *manager)
{
    uint64_t services = SERVICES_NODE_NETWORK | SERVICES_NODE_COMPACT_FILTERS | manager->params->services;
    time_t now = time(NULL);
    struct timespec ts;
    pthread_t thread;
    pthread_attr_t attr;
    BRFindPeersInfo *info;
    
    if (! UInt128IsZero(manager->fixedPeer.address)) {
        array_set_count(manager->peers, 1);
        manager->peers[0] = manager->fixedPeer;
        manager->peers[0].services = services;
        manager->peers[0].timestamp = now;
    }
#ifndef PROXY_DISCOVERY_LOOKUP_UNFIXED
#ifndef TOR_REQUIRED_LOOKUP_UNFIXED
    else if (BRPeerHasSocksProxy() || BRPeerTorRequired()) {
#else
    else if (BRPeerHasSocksProxy()) {
#endif
        // Peer connections go through a SOCKS proxy (Tor), so discovery makes no local name
        // lookup: resolving the seed names would go to the device's resolver beside the proxy.
        // The same holds while Tor is required and its proxy is not wired yet: every dial then
        // waits for it, and a lookup made meanwhile would still leave by the device's resolver
        // (4.1.3 G4).
        // The peers already held (the seeder list fetched through the proxy, the compiled-in
        // priority peers, saved peers) are left as they are, ordered as below.
        qsort(manager->peers, array_count(manager->peers), sizeof(*manager->peers), _peerTimestampCompare);
    }
#endif
    else {
        // Resolve EVERY DNS seed on a detached worker thread, index 0 included. Seed[0] used to
        // be resolved SYNCHRONOUSLY here (getaddrinfo) while holding manager->lock, so a slow or
        // timing-out DNS lookup pinned the lock for seconds. During reconnect in the middle of a
        // heavy compact-filter rescan that starved the UI thread into an ANR on weaker devices
        // (Note 8 / API 28). Threading seed[0] too keeps all blocking DNS off the lock; the wait
        // loop below still gates the connect on peers arriving, but it RELEASES the lock while it
        // sleeps, so the UI thread can always acquire the lock between iterations.
        for (size_t i = 0; manager->params->dnsSeeds[i]; i++) {
            info = calloc(1, sizeof(BRFindPeersInfo));
            assert(info != NULL);
            info->manager = manager;
            info->hostname = manager->params->dnsSeeds[i];
            info->services = services;
            if (pthread_attr_init(&attr) == 0 && pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0 &&
                pthread_create(&thread, &attr, _findPeersThreadRoutine, info) == 0) manager->dnsThreadCount++;
        }

        ts.tv_sec = 0;
        ts.tv_nsec = 1;

        do {
            MGR_UNLOCK(manager);
            nanosleep(&ts, NULL); // pthread_yield() isn't POSIX standard :(
            MGR_LOCK(manager);
        } while (manager->dnsThreadCount > 0 && array_count(manager->peers) < PEER_MAX_CONNECTIONS);
    
        qsort(manager->peers, array_count(manager->peers), sizeof(*manager->peers), _peerTimestampCompare);
    }
}

// Forward declarations — BIP 158 hooks used by _peerConnected and
// _peerRelayedCFHeaders. Definitions live near BRPeerManagerSetCallbacks
// alongside the rest of the compact-filter helpers.
static void _BRPeerManagerOnFilterCapablePeerConnected(BRPeerManager *manager, void *peerCbInfo, BRPeer *peer);
static void _BRPeerManagerInstallSavedBlock(BRPeerManager *manager, BRMerkleBlock *block);
static size_t _BRPeerManagerRequestCFiltersLocked(BRPeerManager *manager,
                                                  uint32_t startHeight, uint32_t stopHeight,
                                                  BRPeer *preferred);
// Task 3: pre-resolved-hash sibling of the above. The residual batch resolves
// every range's stop hash in ONE descent (Pass B) and hands the result straight
// through here (Pass C) so this never re-walks manager->blocks. Same send/return
// contract as the resolving wrapper, minus the _BRPeerManagerBlockHashAtHeight
// walk. Forward-declared so BRPeerManagerKeepAlive (above the definition) can
// call it.
static size_t _BRPeerManagerRequestCFiltersWithStopHashLocked(BRPeerManager *manager,
                                                             uint32_t startHeight, uint32_t stopHeight,
                                                             UInt256 stopHash, BRPeer *preferred);
static BRPeer *_BRPeerManagerAnyFilterCapablePeer(BRPeerManager *manager);
// isConvoyAdvance: 1 == this is a routine CONVOY ADVANCE toward the tip (the
// clean-append continuation / the block-extend kick) and may be suppressed by
// the paced-convoy gate; 0 == this is a SYNC-START or RECOVERY send (filter-peer
// connect, floor re-anchor) that must ALWAYS go out -- gating one of those
// deadlocks the convoy from the other side. See the per-call-site table in the
// definition below.
static void _BRPeerManagerRequestNextCFHeaders(BRPeerManager *manager, BRPeer *peer, int isConvoyAdvance);
static void _BRPeerManagerCFFollowReorgLocked(BRPeerManager *manager, uint32_t forkNext, BRPeer *peer);
#ifndef CF_GAP_RESCAN_UNFIXED
static void _BRPeerManagerCFRescanAfterGrowthLocked(BRPeerManager *manager, uint32_t height, BRPeer *peer);
#endif
static size_t _BRPeerManagerTrimCFChainLocked(BRPeerManager *manager);
static int _BRPeerManagerReanchorAtFloorLocked(BRPeerManager *manager, int force);
static void _BRPeerManagerReanchorDisagreedLocked(BRPeerManager *manager, uint8_t hosts);
static int _BRPeerManagerIsOnlyNode(const BRPeerManager *manager, const BRPeer *peer);
static void _cfHeadersAskForgetLocked(BRPeerManager *manager, const BRPeer *peer);
static void _cfRewindUnbackedLocked(BRPeerManager *manager, uint32_t window);
// Defined near BRPeerManagerRequestCompactFilters; forward-declared so the Phase 2
// buffered-drain trampolines (_cfBufEval, above BRPeerManagerKeepAlive) and
// BRPeerManagerKeepAlive's residual re-request driver can both use it.
static int _BRPeerManagerPeerCanServeFilters(BRPeer *p);
static uint32_t _BRPeerManagerBlockFloor(BRPeerManager *manager);
#ifdef CF_KAT_COUNT_MAINCHAIN_WALK
// Host-KAT-only: counts prevBlock steps taken by the "is block in main chain?" descent in
// _peerRelayedBlock, so a gate can assert the walk is SKIPPED when its answer is unused.
// A gate on wall-clock could not distinguish a skipped walk from a fast machine.
unsigned long _cfMainChainWalkSteps = 0;
#endif
#ifdef CF_KAT_COUNT_FLOOR_WALKS
// Host-KAT-only: counts actual _BRPeerManagerBlockFloor descents so the KAT can
// assert the F1 clamp costs ONE walk per tick, not one per send. Never defined in
// any production build (and never read by production code).
static unsigned long _cfBlockFloorWalks = 0;
#endif
static int _BRPeerManagerConnectedFilterPeerCount(BRPeerManager *manager); // defined below; used by the cfheaders stall-drop floor guard

// An address's network group: an IPv4 address's /16, any other address's /32 -- the grouping DigiByte
// Core uses to keep its connections diverse, so that addresses one operator holds count once. The one
// copy of the rule: reject quorums (_BRPeerNetGroup) and the G5-QUORUM host counts both use it.
static int _cfConvoyScanArmed(BRPeerManager *manager); // defined below
static uint64_t _BRAddressNetGroup(UInt128 address)
{
    const UInt128 *a = &address;

    if (a->u64[0] == 0 && a->u16[4] == 0 && a->u16[5] == 0xffff) {   // IPv4-mapped
        return (4ULL << 32) | ((uint64_t)a->u8[12] << 8) | a->u8[13];
    }

    return (6ULL << 32) | ((uint64_t)a->u8[0] << 24) | ((uint64_t)a->u8[1] << 16) |
           ((uint64_t)a->u8[2] << 8) | a->u8[3];
}
static void _cfCkNotePeerHeightLocked(BRPeerManager *manager, BRPeer *peer, uint32_t height); // G5-QUORUM, defined below

// CF-WINDOW-RESCAN: the host `group` agrees with our filter-header chain at `through`, and so with all of it up to
// there. Caller holds manager->lock.
static void _cfBackNoteGroupLocked(BRPeerManager *manager, uint64_t group, uint32_t through)
{
    int i = (manager->cfBackThrough[1] < manager->cfBackThrough[0]) ? 1 : 0;   // the lower of the two

    if (manager->cfBackThrough[0] > 0 && manager->cfBackGroup[0] == group) i = 0;
    else if (manager->cfBackThrough[1] > 0 && manager->cfBackGroup[1] == group) i = 1;
    if (through <= manager->cfBackThrough[i]) return;
    manager->cfBackGroup[i] = group;
    manager->cfBackThrough[i] = through;
}

// The same for `peer`. The user's own node, when it is the only peer allowed, counts as two hosts: the user trusts it
// and there is never a second (0 is no peer's group, _BRAddressNetGroup).
static void _cfBackNoteLocked(BRPeerManager *manager, const BRPeer *peer, uint32_t through)
{
    _cfBackNoteGroupLocked(manager, _BRAddressNetGroup(peer->address), through);
    if (_BRPeerManagerIsOnlyNode(manager, peer)) _cfBackNoteGroupLocked(manager, 0, through);
}

// The chain now ends at `through` (0: it was replaced, nobody vouches for the new one). Caller holds manager->lock.
static void _cfBackCutLocked(BRPeerManager *manager, uint32_t through)
{
    for (int i = 0; i < 2; i++) if (manager->cfBackThrough[i] > through) manager->cfBackThrough[i] = through;
}

// The lowest height a rebuild of the filter-header chain must scan again: the first one in the chain that neither a
// compiled pin the chain matches nor a second host stands behind. Never below what this ledger scans, nor inside a band
// already surfaced. 0 when there is no chain or no scan. Caller holds manager->lock.
static uint32_t _cfUnbackedFromLocked(BRPeerManager *manager)
{
    const BRCompactFilterChain *chain = manager->compactFilterChain;
    if (! chain || ! _cfConvoyScanArmed(manager)) return 0;

    uint32_t from = BRCompactFilterChainStartHeight(chain), next = BRCompactFilterChainNextHeight(chain);
    uint32_t second = manager->cfBackThrough[0] < manager->cfBackThrough[1] ? manager->cfBackThrough[0]
                                                                           : manager->cfBackThrough[1];
    if (second + 1 > from) from = second + 1;
    if (manager->params->standardPort == BRMainNetParams.standardPort && next > 0) {
        const BRCFCheckpoint *cp = BRCFHighestCheckpointAtOrBelow(next - 1);
        while (cp && cp->height >= from) {
            if (UInt256Eq(BRCompactFilterChainHeader(chain, cp->height), cp->filterHeader)) { from = cp->height + 1; break; }
            cp = BRCFHighestCheckpointAtOrBelow(cp->height - 1);
        }
    }
    if (from < BRCFScanLedgerStartHeight(&manager->cfLedger)) from = BRCFScanLedgerStartHeight(&manager->cfLedger);
    if (from < BRCFScanLedgerAbandonedBelow(&manager->cfLedger)) from = BRCFScanLedgerAbandonedBelow(&manager->cfLedger);
    return from;
}
static void _BRPeerManagerCFCheckptRecheckLocked(BRPeerManager *manager); // G5-QUORUM, defined below
static int _cfCkTakeProbeAnswerLocked(BRPeerManager *manager, BRPeer *peer, uint8_t filterType, UInt256 stopHash,
                                      UInt256 prevFilterHeader, const UInt256 *filterHashes, size_t count); // G5-QUORUM
static void _BRPeerManagerProbeOtherFilterPeersForCFHeaders(BRPeerManager *manager, BRPeer *current,
                                                            uint8_t filterType, uint32_t startHeight,
                                                            uint32_t stopHeight, UInt256 stopHash);

// ---- PACED-CONVOY FETCH: the two window predicates -------------------------
// (spec 2026-07-28-paced-convoy-fetch-design.md, Part A)
//
// Both windows are keyed on the CF SCAN frontier -- BRCFScanLedgerLowestNeededHeight,
// NOT raw scannedThrough: after an abandonment `abandonedBelow` jumps WITHOUT
// _cfLedgerAdvance running, so LowestNeededHeight is current where scannedThrough
// lags, and a gate keyed on the lagging value would stay shut after the valve
// deliberately re-opened the convoy.
//
// LOCKING (load-bearing): manager->lock is a NON-recursive mutex
// (pthread_mutex_init(..., NULL)). Every caller of these -- the KeepAlive tick,
// _peerRelayedBlock, _peerRelayedBlockInv, _BRPeerManagerRequestNextCFHeaders --
// ALREADY HOLDS it. So these read manager->cfLedger DIRECTLY via the lock-free
// ledger-level BRCFScanLedgerLowestNeededHeight and must NEVER call the public
// BRPeerManagerLowestNeededHeight accessor, which takes manager->lock itself and
// would self-deadlock. Caller must hold manager->lock.

// ARMING GUARD (wedge-class; do not remove). The convoy only paces a LIVE
// compact-filter scan. Until the scan is armed, manager->cfLedger is still the
// calloc'd zero state -- scannedThrough == 0 makes LowestNeededHeight == 1,
// which against a mainnet checkpoint tip scores BOTH windows as permanently full
// and would suppress the very block-header sync that has to run FIRST (and that
// EnableAutoCompactFilterFetch needs a tip from before it can even pick a floor):
// a permanent sync wedge on every fresh start. syncMode likewise defaults to
// BR_SYNC_MODE_BLOOM_ONLY (== 0) on a calloc'd manager, and there is no CF scan
// to pace in that mode at all. Every path that arms the scan
// (BRPeerManagerEnableAutoCompactFilterFetch, the cfheaders floor snap, the
// floor re-anchor) sets autoFetchCFiltersEnabled and BRCFScanLedgerInits the
// ledger at a real floor together under this same lock, so this one flag is a
// sound proxy for "the ledger holds a real scan frontier". Caller holds the lock.
static int _cfConvoyScanArmed(BRPeerManager *manager)
{
    return (manager->syncMode != BR_SYNC_MODE_BLOOM_ONLY && manager->autoFetchCFiltersEnabled) ? 1 : 0;
}

// W_hdr: does the BLOCK-HEADER frontier already lead the scan frontier by a full
// window? Underflow-guarded -- the scan frontier can legitimately sit ABOVE
// lastBlock->height (e.g. an abandonment watermark past a not-yet-synced tip),
// and an unsigned wrap there would read as "permanently full" and wedge sync.
static int _cfConvoyHdrGated(BRPeerManager *manager)
{
    if (! _cfConvoyScanArmed(manager)) return 0;
    if (! manager->lastBlock) return 0;
    uint32_t scanFrontier = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
    uint32_t hdrFrontier  = manager->lastBlock->height;
    if (hdrFrontier <= scanFrontier) return 0;
    return (hdrFrontier - scanFrontier) >= CF_CONVOY_WINDOW ? 1 : 0;
}

// W_cfh: does the CFHEADER frontier already lead the scan frontier by a full
// window?
//
// NULL-CHAIN CARVE-OUT (spec blocker B-3, do not "simplify" away):
// compactFilterChain is created LAZILY on the first cfheaders RESPONSE, so on a
// fresh restore it is NULL and BRCompactFilterChainNextHeight(NULL) == 0. The
// naive `NextHeight - 1` would therefore underflow to 0xFFFFFFFF, score the
// window as permanently FULL, and suppress the very FIRST cfheaders request --
// which is the only thing that would ever create the chain. That deadlocks every
// fresh deep restore forever. A NULL chain (and a genesis-anchored empty chain,
// NextHeight == 0) is an OPEN gate.
static int _cfConvoyCfhGated(BRPeerManager *manager)
{
    if (! _cfConvoyScanArmed(manager)) return 0;   // see _cfConvoyScanArmed (wedge-class guard)
    uint32_t scanFrontier = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
#ifndef CONVOY_NULLCHAIN_NAIVE
    if (! manager->compactFilterChain) return 0;   // carve-out: no chain yet -> gate OPEN
#endif
    uint32_t next = BRCompactFilterChainNextHeight(manager->compactFilterChain);
#ifndef CONVOY_NULLCHAIN_NAIVE
    if (next == 0) return 0;                       // carve-out: nothing appended -> gate OPEN
#endif
    uint32_t cfhFrontier = next - 1;
    if (cfhFrontier <= scanFrontier) return 0;
    return (cfhFrontier - scanFrontier) >= CF_CONVOY_WINDOW ? 1 : 0;
}

// The SUPPRESSION sites go through these macros so the host KAT can build the
// pre-fix shape (-DCONVOY_UNGATED) for its red-before-green gate while the
// predicates above stay live as pure measurement -- what that build proves red
// is the GATE, not the arithmetic. -DCONVOY_UNGATED is never defined in any
// production build.
#ifdef CONVOY_UNGATED
#define CF_CONVOY_HDR_GATED(m) (0)
#define CF_CONVOY_CFH_GATED(m) (0)
#else
#define CF_CONVOY_HDR_GATED(m) _cfConvoyHdrGated(m)
#define CF_CONVOY_CFH_GATED(m) _cfConvoyCfhGated(m)
#endif

// A reconnect or download-peer election is another header continuation, not a
// recovery escape hatch. When the CF scan is armed and the header window is
// full, KeepAlive will restart getheaders after the scan frontier advances.
static int _cfConvoyCanStartHeaderRequest(BRPeerManager *manager)
{
    return (manager->syncMode != BR_SYNC_MODE_COMPACT_FILTERS_ONLY ||
            ! CF_CONVOY_HDR_GATED(manager)) ? 1 : 0;
}

// B1.3 getheaders re-kick RATE LIMIT (see CF_CONVOY_HDR_REKICK_BASE_SECS in
// BRPeerManager.h for the full cost argument in both directions). A zero stamp
// means "never re-kicked" == immediately due. Routed through a macro for the same
// reason as the gate above: -DCONVOY_HDR_REKICK_UNTHROTTLED builds the pre-fix
// shape (re-kick on EVERY frozen tick) with the backoff bookkeeping still live,
// so what the host KAT proves red is the THROTTLE, not the arithmetic. Never
// defined in any production build.
#ifdef CONVOY_HDR_REKICK_UNTHROTTLED
#define CF_CONVOY_HDR_REKICK_DUE(m, backoff) (1)
#else
#define CF_CONVOY_HDR_REKICK_DUE(m, backoff) \
    ((m)->convoyLastHdrKickAt == 0 || \
     (time(NULL) - (m)->convoyLastHdrKickAt) >= (time_t)(backoff))
#endif

// ...and the GATED->open episode reset (see convoyHdrWasGated). Same -D idiom:
// -DCONVOY_HDR_REKICK_STALE_ACROSS_GATE builds the pre-fix shape (the backoff
// survives a gated period and a reopen waits it out) with the convoyHdrWasGated
// tracking still live, so what the host KAT proves red is the RESET, not the
// transition detection. Never defined in any production build.
#ifdef CONVOY_HDR_REKICK_STALE_ACROSS_GATE
#define CF_CONVOY_HDR_REKICK_GATE_RESET 0
#else
#define CF_CONVOY_HDR_REKICK_GATE_RESET 1
#endif

// Recompute the header window ONCE and stamp the verdict onto every connected
// peer, so BRPeer.c's CF-only header continuation (_BRPeerAcceptHeadersMessage,
// which runs on each peer's read thread with no access to the opaque manager)
// can read it lock-free. Called on every block-add and every KeepAlive tick;
// deliberately no locking on the peer side -- see BRPeerSetConvoyHdrGated.
// Caller must hold manager->lock.
// True while any published tx still owns a callback. BRPeer's `disconnectTime` is ONE
// field (BRPeer.c:207) shared by the SYNC deadline and the tx-PUBLISH deadline (armed at
// _BRPeerManagerPublishTx), so anything that moves it must not silently swallow a publish
// timeout. _BRPeerManagerSyncStopped open-codes this same loop; kept separate here rather
// than refactoring that one, to keep this change's blast radius to the new call site.
static int _BRPeerManagerHasPendingPublish(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (manager->publishedTx[i - 1].callback != NULL) return 1;
    }
    return 0;
}

static void _BRPeerManagerPushConvoyHdrGate(BRPeerManager *manager)
{
    int gated = CF_CONVOY_HDR_GATED(manager);
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeerSetConvoyHdrGated(manager->connectedPeers[i - 1], gated);
    }

#ifndef CONVOY_HOLD_SELFKILL_UNFIXED
    // ---- THE CONVOY MUST NOT KILL THE PEER IT JUST SILENCED --------------------
    //
    // MEASURED (Note 8, 2026-08-02, deep restore): the gate shuts here at :2056, and
    // BRPeer.c:649 then deliberately sends no continuation -- but :2076 re-armed a
    // 20 s PROTOCOL_TIMEOUT on the SAME relayed blocks, and that deadline is ABSOLUTE
    // (BRPeer.c:1403 compares it against wall clock; inbound traffic only refreshes
    // lastRecvTime at :1402). So 20 s after we choose silence, our own download peer
    // is disconnected with ETIMEDOUT -> downloadPeer = NULL (:1319) -> reconnect ->
    // handshake -> election -> ANOTHER un-paced full-locator getheaders -> another
    // 20,000 headers. connectFailureCount is reset at :2078 so MAX_CONNECT_FAILURES
    // never trips. That loop is where C ~ 3.55 comes from: 16 elections / 33
    // handshakes, and it is the gate manufacturing the very chains it exists to stop.
    //
    // The deadline means "we ASKED and got nothing". While the gate holds we did not
    // ask, so the peer is not late -- it is obeying us. REFRESH the deadline rather
    // than cancelling it:
    //   * refresh, not cancel, so it stays ARMED -- if the hold lifts and the peer
    //     then goes genuinely silent, it still fires within PROTOCOL_TIMEOUT. A
    //     cancel here would leave only the 90 s inbound-idle reaper (:4302), which a
    //     live-but-unhelpful peer defeats by sending pings.
    //   * this runs on every block-add AND both ends of the ~10 s KeepAlive tick
    //     (the three _BRPeerManagerPushConvoyHdrGate call sites) vs a 20 s deadline.
    //     NOTE there are NO block-adds during a hold, so the KeepAlive sites are the
    //     ones that carry it. If the heartbeat itself stops (KeepAlive starved),
    //     behaviour degrades to exactly TODAY'S -- never to a new wedge.
    //   * guarded on pending publish: refreshing would otherwise postpone a tx
    //     publish timeout indefinitely, and unlike the per-block re-arm in
    //     _peerRelayedBlock (which only fires while blocks are arriving) a hold can
    //     last a long time.
    //
    // HONEST SCOPE, from review: while `gated` holds, the ~10 s refresh against a 20 s
    // deadline means this deadline can never fire. So DURING a hold this is operationally
    // a cancel, and the two guards below are what keep it from being the unbounded cancel
    // that an earlier design was refuted for:
    //
    //   (1) AGREE WITH THE IDLE REAPER, don't race it. KeepAlive pushes the gate, then
    //       runs the 90 s inbound-idle reaper (BRPeerScheduleDisconnect(p, 0)), then
    //       pushes the gate AGAIN at the end of the tick. disconnectTime is one
    //       last-write-wins double, so an unconditional refresh in that second push
    //       REVERTS the reaper's verdict for the download peer -- and the peer's read
    //       thread only samples the field about once a second (1 s SO_RCVTIMEO), so the
    //       reap would survive only by winning a millisecond-wide race. Testing the same
    //       lastRecvTime predicate the reaper uses makes the two agree by construction.
    //   (2) BOUND THE HOLD. `gated` is a pure function of the SCAN frontier, so a frozen
    //       frontier is a permanent hold, and an indefinitely refreshed deadline makes a
    //       ping-answering-but-useless download peer immortal (idle reaper defeated by
    //       pings, socket open so no read-loop reap, stalled-filter drop only targets the
    //       cfheaders peer). CF_CONVOY_HOLD_MAX_SECS lets exactly one real timeout through
    //       per cap period. Wall clock always advances, so unlike a frontier-keyed brake
    //       this can never latch shut.
    if (! gated || ! manager->downloadPeer) {
        manager->convoyHoldAddr = UINT128_ZERO;
        manager->convoyHoldPort = 0;
        manager->convoyHoldSince = 0;
    }
    // START THE CLOCK on `convoyHoldSince == 0`, not on the (addr, port) key. The key's
    // cleared state is (0, 0), which a peer whose port is genuinely 0 compares EQUAL to --
    // so keying the restart on identity alone left the clock at 0, and the refresh's own
    // `convoyHoldSince != 0` test then failed forever: the hold never engaged at all. A
    // wall-clock second is never legitimately 0, so it is the safe sentinel.
    else if (manager->convoyHoldSince == 0 ||
             manager->convoyHoldPort != manager->downloadPeer->port ||
             ! UInt128Eq(manager->convoyHoldAddr, manager->downloadPeer->address)) {
        manager->convoyHoldAddr  = manager->downloadPeer->address;
        manager->convoyHoldPort  = manager->downloadPeer->port;
        manager->convoyHoldSince = time(NULL);
    }

    if (gated && manager->downloadPeer &&
        BRPeerConnectStatus(manager->downloadPeer) == BRPeerStatusConnected &&
        ! _BRPeerManagerHasPendingPublish(manager)) {
        struct timeval htv;
        gettimeofday(&htv, NULL);
        double hnow = htv.tv_sec + (double)htv.tv_usec/1000000;

        if (hnow - BRPeerLastRecvTime(manager->downloadPeer) <= PEER_INBOUND_IDLE_LIMIT &&
            manager->convoyHoldSince != 0 &&
            (time(NULL) - manager->convoyHoldSince) <= CF_CONVOY_HOLD_MAX_SECS) {
            BRPeerScheduleDisconnectTagged(manager->downloadPeer, PROTOCOL_TIMEOUT, BR_DISC_TAG_SYNC);
        }
    }
#endif
}

// Ring-buffer insert/refresh for the churn-fix penalty set (see PEER_PENALTY_*
// above). If (addr, port) is already on the list its window is refreshed;
// otherwise it's inserted at penaltyCount % PEER_PENALTY_MAX (oldest entry
// evicted once the buffer wraps). Caller holds manager->lock.
static void _penalizeFor(BRPeerManager *manager, UInt128 addr, uint16_t port, time_t now, time_t secs)
{
    for (size_t i = 0; i < manager->penaltyCount && i < PEER_PENALTY_MAX; i++) {
        if (manager->penaltyPort[i] == port && UInt128Eq(manager->penaltyAddr[i], addr)) {
            // Never SHORTEN an existing penalty: a 10-minute "node isn't synced" ban must
            // not be downgraded to a 30-second redial cooldown by a later clean disconnect.
            if (now + secs > manager->penaltyUntil[i]) manager->penaltyUntil[i] = now + secs;
            return;
        }
    }

    // Not full yet: append.
    if (manager->penaltyCount < PEER_PENALTY_MAX) {
        size_t idx = manager->penaltyCount;
        manager->penaltyAddr[idx] = addr;
        manager->penaltyPort[idx] = port;
        manager->penaltyUntil[idx] = now + secs;
        manager->penaltyCount++;
        return;
    }

#ifndef PENALTY_EVICT_UNFIXED   // host-KAT red arm keeps the old oldest-insert ring
    // FULL: evict by EXPIRY, never by insertion order.
    //
    // The old policy was `idx = penaltyCount % PEER_PENALTY_MAX` — overwrite the oldest
    // INSERT. That silently discarded whatever happened to be oldest, including a live
    // 10-minute "doesn't support SPV mode" ban, in favour of an unrelated 30-second
    // redial cooldown. The evicted peer became instantly re-dialable, reconnected, was
    // rejected again, and re-penalised — evicting someone else in turn. Measured: 41
    // distinct peers, 3,520 disconnects in ~1 minute, every connection slot consumed.
    //
    // Prefer an ALREADY-EXPIRED slot (free real estate). Otherwise take the soonest to
    // expire, and only if the newcomer actually outlives it — a 30s cooldown must never
    // be able to displace a ban with minutes left to run. If it cannot, we simply drop
    // the new penalty: failing to cool down one peer for 30s is strictly less harmful
    // than un-banning a node we already know is unusable.
    size_t victim = 0;
    for (size_t i = 1; i < PEER_PENALTY_MAX; i++) {
        if (manager->penaltyUntil[i] < manager->penaltyUntil[victim]) victim = i;
    }
    if (manager->penaltyUntil[victim] > now && manager->penaltyUntil[victim] >= now + secs) return;
#else
    size_t victim = manager->penaltyCount % PEER_PENALTY_MAX;
#endif

    manager->penaltyAddr[victim] = addr;
    manager->penaltyPort[victim] = port;
    manager->penaltyUntil[victim] = now + secs;
    manager->penaltyCount++;
}

static void _penalize(BRPeerManager *manager, UInt128 addr, uint16_t port, time_t now)
{
    _penalizeFor(manager, addr, port, now, PEER_PENALTY_SECONDS);
}

// Record that `peer` answered a compact-filter request (positive served signal).
// Ring buffer of the last 16 distinct filter-serving peers; feeds the pinned
// own-node CF status accessor (SERVING vs CONNECTED_NOT_SERVING). Caller holds
// manager->lock (both call sites — _peerRelayedCFHeaders/_peerRelayedCFilter —
// already hold it); this must NOT lock (no double-lock). BRPeer stores addr/port
// as plain fields (no BRPeerAddress accessor exists), matching _penalize above.
// `kind` is the class of the answer (CF_SERVED_HDR / CF_SERVED_FLT): it stops that class's clock
// (OWNNODE-LIVE), and only that one.
enum { CF_SERVED_HDR = 0, CF_SERVED_FLT = 1 };

static long _cfServedIndex(const BRPeerManager *manager, UInt128 a, uint16_t p)
{
    size_t n = manager->cfServedCount < 16 ? manager->cfServedCount : 16;
    for (size_t i = 0; i < n; i++)
        if (UInt128Eq(manager->cfServedAddr[i], a) && manager->cfServedPort[i] == p) return (long)i;
    return -1;
}

static void _recordCFServed(BRPeerManager *manager, BRPeer *peer, int kind)
{
    UInt128 a = peer->address; uint16_t p = peer->port;
    long at = _cfServedIndex(manager, a, p);
    if (at >= 0) { BRCFServedClockAnswer(&manager->cfServedClock[at][kind]); return; }
    size_t idx = manager->cfServedCount % 16;
    manager->cfServedAddr[idx] = a; manager->cfServedPort[idx] = p;
    memset(manager->cfServedClock[idx], 0, sizeof(manager->cfServedClock[idx]));   // a reused slot starts clean
    manager->cfServedCount++;
}

// OWNNODE-LIVE: a getcfheaders/getcfilters of class `kind` went to `peer`. Starts (or advances) that
// class's clock for a peer that has served; a peer that never served already reads not-serving, so it
// has no clock. Only the sync requests whose answers credit the peer are timed (the cfheaders driver
// and the one getcfilters sender): a probe whose answer is judged elsewhere never stops a clock, so
// timing it would darken a healthy node. Caller holds manager->lock; must NOT lock.
static void _cfServedNoteSend(BRPeerManager *manager, const BRPeer *peer, int kind)
{
    long at = _cfServedIndex(manager, peer->address, peer->port);
    if (at >= 0) BRCFServedClockSend(&manager->cfServedClock[at][kind], (int64_t)time(NULL));
}

// OWNNODE-LIVE: `peer` answered a request of class `kind` with an answer the wallet cannot use
// because of its own state (a reorg, a re-anchored, trimmed or full chain, a header race). The node
// did answer, so that class's clock stops; the served ring is NOT joined (credit stays with
// _recordCFServed, for answers the wallet could use). Caller holds manager->lock; must NOT lock.
static void _cfServedNoteAnswered(BRPeerManager *manager, const BRPeer *peer, int kind)
{
    long at = _cfServedIndex(manager, peer->address, peer->port);
    if (at >= 0) BRCFServedClockAnswer(&manager->cfServedClock[at][kind]);
}

// OWNNODE-LIVE: `peer` connected or disconnected. A request sent on the old socket is never
// answered, so both clocks restart; served-ring membership is kept. Caller holds manager->lock.
static void _cfServedResetClocks(BRPeerManager *manager, const BRPeer *peer)
{
    long at = _cfServedIndex(manager, peer->address, peer->port);
    if (at >= 0) memset(manager->cfServedClock[at], 0, sizeof(manager->cfServedClock[at]));
}

// Has (a, p) answered a cfheaders/cfilter this session? Read-only; caller holds
// manager->lock (only called from the locked status accessor). Must NOT lock.
static int _cfServedContains(const BRPeerManager *manager, UInt128 a, uint16_t p)
{
    return _cfServedIndex(manager, a, p) >= 0;
}

// Download-peer election reuses and may reassign _peerConnected's local `peer`.
// Compact-filter callbacks belong to the peer whose handshake invoked this call:
// replies are parsed on that peer's BRPeerContext. Registering them on the elected
// download peer leaves the actual responder with NULL callbacks, so valid cfheaders
// are parsed and then silently discarded forever.
static BRPeer *_BRPeerManagerCompactFilterCallbackPeer(BRPeerCallbackInfo *info, BRPeer *electedPeer)
{
#ifdef CF_CALLBACK_ELECTION_UNFIXED
    return electedPeer;
#else
    return info->peer;
#endif
}

static void _BRPeerManagerRecomputeEstimatedHeight(BRPeerManager *manager); // defined with the download-peer helpers below

static void _peerConnected(void *info)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRPeerCallbackInfo *peerInfo;
    time_t now = time(NULL);
    
    MGR_LOCK(manager);
    if (peer->timestamp > now + 2*60*60 || peer->timestamp < now - 2*60*60) peer->timestamp = now; // sanity check
    _cfServedResetClocks(manager, peer);   // OWNNODE-LIVE: nothing is outstanding on a new socket

    // Keep a newly connected peer in the same pacing state as the existing
    // set. Otherwise its BRPeer-side 20,000-header continuation starts ungated
    // until the next block or KeepAlive tick refreshes the pushed verdict.
    BRPeerSetConvoyHdrGated(peer, CF_CONVOY_HDR_GATED(manager));
    
    // Second line behind the dial gate: a dial that was already under way when "only the pinned node" was
    // turned on ends here, before it can become the download peer.
    if (_BRPeerManagerPinnedOnly(manager) && ! _BRPeerManagerMayDial(manager, peer->address, peer->port)) {
        peer_log(peer, "only the pinned node is allowed");
        BRPeerDisconnectTagged(peer, BR_DISC_TAG_PINNED_ONLY);
    }
    // TODO: XXX does this work with 0.11 pruned nodes?
    else if ((peer->services & manager->params->services) != manager->params->services) {
        peer_log(peer, "unsupported node type");
        BRPeerDisconnectTagged(peer, BR_DISC_TAG_UNUSABLE_PEER);
    }
    else if ((peer->services & SERVICES_NODE_NETWORK) != SERVICES_NODE_NETWORK) {
        peer_log(peer, "node doesn't carry full blocks");
        BRPeerDisconnectTagged(peer, BR_DISC_TAG_UNUSABLE_PEER);
    }
    else if (BRPeerLastBlock(peer) + 10 < manager->lastBlock->height) {
        peer_log(peer, "node isn't synced");
        // Churn fix: remember this (addr, port) for PEER_PENALTY_SECONDS so
        // the filter-first dial loop (BRPeerManagerConnect) doesn't
        // immediately re-dial the same still-behind peer on the very next
        // connect pass. See BRPeerPenalty.h. Never penalize the pinned own-node:
        // a transient reject must not park the user's paired node (Step 6 re-dials
        // it next Connect; a genuinely dead socket is still reaped by _peerDisconnected).
        if (! BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort, peer->address, peer->port))
            _penalize(manager, peer->address, peer->port, now);
        BRPeerDisconnectTagged(peer, BR_DISC_TAG_NOT_SYNCED);
    }
    else if (BRPeerVersion(peer) >= 70011 &&
             ! BRPeerServicesAllowedForSyncMode(peer->services, manager->syncMode)) {
        // Bloom OR (compact filters while not in bloom-only mode). Generalizes the
        // former testnet-only compact-filter exception to mainnet so CF-only nodes
        // (bloom off by default on modern Core) are SPV-usable on the filter path.
        // NOTE: this also means testnet no longer keeps CF peers under BLOOM_ONLY —
        // intentional and unreachable, since the app always forces testnet to
        // COMPACT_FILTERS_ONLY. Gossip retention (BRPeerManager.c:1086-1096) is left
        // testnet-only here; its mainnet generalization ships with oracle-bootstrap.
        peer_log(peer, "node doesn't support SPV mode");
        // Penalize so every dial pass skips this bloom-off node for PEER_PENALTY_SECONDS instead of
        // re-dialing it (mirrors the "node isn't synced" penalty): the filter-first pass and the
        // shotgun fallback both check the penalty set (PEER-PENALTY-SHOTGUN; the shotgun exempts
        // only the pinned own-node and the fixed peer, and stops honouring a filter peer's ban in
        // its last PEER_REDIAL_COOLDOWN_SECONDS, see _BRPeerManagerShotgunPenalized).
        // Exempt the pinned own-node (see the "node isn't synced" branch above).
        if (! BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort, peer->address, peer->port))
            _penalize(manager, peer->address, peer->port, now);
        BRPeerDisconnectTagged(peer, BR_DISC_TAG_UNUSABLE_PEER);
    }
    else if (manager->downloadPeer && // check if we should stick with the existing download peer
             (BRPeerLastBlock(manager->downloadPeer) >= BRPeerLastBlock(peer) ||
              manager->lastBlock->height >= BRPeerLastBlock(peer))) {
        if (manager->lastBlock->height >= BRPeerLastBlock(peer)) { // already synced: request this peer's mempool too
            manager->connectFailureCount = 0; // also reset connect failure count if we're already synced
            _BRPeerManagerPublishPendingTx(manager, peer);
            peerInfo = calloc(1, sizeof(*peerInfo));
            assert(peerInfo != NULL);
            peerInfo->peer = peer;
            peerInfo->manager = manager;
            if (BRPeerShouldRequestMempool(
                    peer->services, manager->syncMode == BR_SYNC_MODE_COMPACT_FILTERS_ONLY)) {
                BRPeerSendMempool(peer, manager->publishedTxHashes,
                                  array_count(manager->publishedTxHashes), peerInfo, _postSyncDone);
            }
            else {
                BRPeerSendPing(peer, peerInfo, _postSyncDone);
            }
        }
#ifndef ESTIMATED_HEIGHT_QUORUM_UNFIXED
        // One more sample: a peer that arrives after the target was set can move it down as well as up.
        _BRPeerManagerRecomputeEstimatedHeight(manager);
#endif
    }
    else { // select the peer with the lowest ping time to download the chain from if we're behind
        // A single higher report buys only the download-peer role (bounded by the PROTOCOL_TIMEOUT
        // sync timeout below and by the promotion in _peerDisconnected), never the sync target: that
        // is the connected peers' agreed height, see _BRPeerManagerRecomputeEstimatedHeight.
        for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeer *p = manager->connectedPeers[i - 1];
            
            if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
            if ((BRPeerPingTime(p) < BRPeerPingTime(peer) && BRPeerLastBlock(p) >= BRPeerLastBlock(peer)) ||
                BRPeerLastBlock(p) > BRPeerLastBlock(peer)) peer = p;
        }
        
        if (manager->downloadPeer) BRPeerDisconnectTagged(manager->downloadPeer, BR_DISC_TAG_DOWNLOAD_SWAP);
        manager->downloadPeer = peer;
        manager->isConnected = 1;
#ifdef ESTIMATED_HEIGHT_QUORUM_UNFIXED
        manager->estimatedHeight = BRPeerLastBlock(peer);   // comparison arm: one peer's report is the target
#else
        _BRPeerManagerRecomputeEstimatedHeight(manager);
#endif
        BRPeerSetCurrentBlockHeight(peer, manager->lastBlock->height);
        _BRPeerManagerPublishPendingTx(manager, peer);
            
        if (manager->lastBlock->height < BRPeerLastBlock(peer)) { // start blockchain sync
            UInt256 locators[BR_VLA_LEN(_BRPeerManagerBlockLocators(manager, NULL, 0))];
            size_t count = _BRPeerManagerBlockLocators(manager, locators, sizeof(locators)/sizeof(*locators));
            
            if (! _cfConvoyCanStartHeaderRequest(manager)) {
                peer_log(peer, "paced convoy: holding new download-peer header request (header frontier a full window ahead of the CF scan)");
            }
            else {
                BRPeerScheduleDisconnectTagged(peer, PROTOCOL_TIMEOUT, BR_DISC_TAG_SYNC); // schedule sync timeout

                // request just block headers up to a week before earliestKeyTime, and then merkleblocks after that
                // we do not reset connect failure count yet incase this request times out
                if (manager->syncMode != BR_SYNC_MODE_COMPACT_FILTERS_ONLY &&
                    manager->lastBlock->timestamp + 7*24*60*60 >= manager->earliestKeyTime) {
                    BRPeerSendGetblocks(peer, locators, count, UINT256_ZERO);
                }
                else BRPeerSendGetheaders(peer, locators, count, UINT256_ZERO); // compact-only always pulls plain headers
            }
        }
        else { // we're already synced
            manager->connectFailureCount = 0; // reset connect failure count
            _BRPeerManagerLoadMempools(manager);
        }
    }

    // If we didn't bounce the peer above and BIP 158 sync is enabled, register
    // the compact-filter callbacks and kick off the cfheaders fetch loop. The
    // peer's info pointer was already set by BRPeerSetCallbacks at connect, so
    // BRPeerSetCompactFilterCallbacks shares that same info struct.
    BRPeer *filterPeer = _BRPeerManagerCompactFilterCallbackPeer((BRPeerCallbackInfo *)info, peer);
    if (BRPeerConnectStatus(filterPeer) == BRPeerStatusConnected) {
        _BRPeerManagerOnFilterCapablePeerConnected(manager, info, filterPeer);
    }

    // Refresh peer-count/downloadPeer mirrors so the connect-phase overlay shows the
    // live peer count before the first block arrives.
    _BRPeerManagerRefreshCachedStatus(manager);
    MGR_UNLOCK(manager);
}

/* ---------- DISCONNECT LEDGER emission (BRPeer.h) ----------
 *
 * A close is "short-lived" below this many seconds. Eviction off a saturated node lands
 * here (Core evicts shortly after the handshake when it has no free inbound slot); a peer
 * we used for a while and then timed out does not. The split is what separates "we cannot
 * GET a slot" from "we cannot HOLD one".
 */
#define CLOSE_LEDGER_SHORT_SECS   30.0
/* Emit the running histogram every Nth close. Cheap, self-contained, and makes an overnight
 * capture readable without parsing every per-close line. */
#define CLOSE_LEDGER_SUMMARY_EVERY 10

// Formats the histogram into buf. Call with manager->lock held.
static void _BRPeerManagerFormatCloseLedger(BRPeerManager *manager, char *buf, size_t bufLen)
{
    size_t off = 0;
    int n;

    n = snprintf(buf, bufLen, "closes=%u shortLived(<%.0fs)=%u |",
                 manager->closeTotal, CLOSE_LEDGER_SHORT_SECS, (unsigned)manager->closeShortLived);
    if (n > 0 && (size_t)n < bufLen) off = (size_t)n; else return;

    for (int c = 1; c < BR_CLOSE_CAUSE_COUNT; c++) {
        if (manager->closeCounts[c] == 0) continue;
        n = snprintf(buf + off, bufLen - off, " %s=%u",
                     BRPeerCloseCauseName((BRPeerCloseCause)c), manager->closeCounts[c]);
        if (n <= 0 || (size_t)n >= bufLen - off) return;
        off += (size_t)n;
    }

    n = snprintf(buf + off, bufLen - off, " | tags:");
    if (n <= 0 || (size_t)n >= bufLen - off) return;
    off += (size_t)n;

    for (int t = 1; t < BR_DISC_TAG_COUNT; t++) {
        if (manager->closeTagCounts[t] == 0) continue;
        n = snprintf(buf + off, bufLen - off, " %s=%u",
                     BRPeerDisconnectTagName((BRPeerDisconnectTag)t), manager->closeTagCounts[t]);
        if (n <= 0 || (size_t)n >= bufLen - off) return;
        off += (size_t)n;
    }
}

// How many OTHER peers could still carry a pending publish.
//
// BRPeerManagerPublishTx announces a send to every connected peer at once, but BRPublishedTx
// records no peer — so there is no way to ask "was THIS publish sent to the peer that just
// died?". This is the question that can be answered, and it is the one that decides the send's
// fate anyway: a publish is dead only when nothing is left to carry it.
//
// Completing the handshake is required in BOTH directions, and for the same reason: a peer that
// never got a verack was never sent a publish inv. It cannot cancel a publish (the v4.0.47 fix
// just below) and it cannot keep one alive either — counting it would leave a genuinely dead
// send pending forever instead of reporting its failure.
static size_t _BRPeerManagerLivePublishPeerCount(BRPeerManager *manager, const BRPeer *excluding)
{
    size_t live = 0;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (p == excluding) continue;                                 // the one being torn down
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (! BRPeerCompletedHandshake(p)) continue;                  // never sent the inv
        live++;
    }

    return live;
}

// caller must hold manager->lock. The connected, handshaken peer (other than `gone`) to download the
// chain from: the same rule _peerConnected uses — the highest reported chain, then the lowest ping.
static BRPeer *_BRPeerManagerNextDownloadPeer(BRPeerManager *manager, const BRPeer *gone)
{
    BRPeer *best = NULL;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (p == gone || BRPeerConnectStatus(p) != BRPeerStatusConnected || ! BRPeerCompletedHandshake(p)) continue;
        if (_BRPeerManagerPinnedOnly(manager) && ! _BRPeerManagerMayDial(manager, p->address, p->port)) continue; // closing
        if (! best || BRPeerLastBlock(p) > BRPeerLastBlock(best) ||
            (BRPeerLastBlock(p) == BRPeerLastBlock(best) && BRPeerPingTime(p) < BRPeerPingTime(best))) best = p;
    }

    return best;
}

// caller must hold manager->lock. Sets manager->estimatedHeight to the height the connected,
// handshaken peers AGREE on (the same peer filter _BRPeerManagerNextDownloadPeer uses): the lower
// median of their reported heights, bounded above by how far the chain can plausibly have grown
// since lastBlock (ESTIMATED_HEIGHT_GROWTH_FLOOR blocks at least, else 2 x elapsed seconds /
// ESTIMATED_HEIGHT_BLOCK_SECS), and never below lastBlock->height, which BRPeerManagerEstimatedBlockHeight
// already guarantees to its readers. Called on every change of the peer set and once per KeepAlive tick,
// so the estimate moves DOWN as well as up: one peer's report is one sample, not the target, and it stops
// counting the moment that peer leaves. With one peer (a fixed or pinned node) the sample is its report,
// bounded the same way; an honest report always fits the bound, so single-peer sync completes as before.
// Nothing to sample (no handshaken peer left) keeps the current value: the next peer event recomputes.
//
// Completion is `block->height == estimatedHeight` in _peerRelayedBlock and fires only on a relayed
// block. When a recompute moves the estimate DOWN onto the height already held while a sync is in
// progress, no future block can equal it (the next one is +1, and the high-water line there raises the
// estimate with it), so the completion action runs here: the same _BRPeerManagerLoadMempools call, in
// the same locking state, that the two equality sites make. Any other move leaves completion to those
// sites exactly as before, and an unchanged value never repeats it.
static void _BRPeerManagerRecomputeEstimatedHeight(BRPeerManager *manager)
{
    size_t total = array_count(manager->connectedPeers), n = 0;
    uint32_t claims[total > 0 ? total : 1];
    uint32_t tip, median, cap, agreed, prev = manager->estimatedHeight;
    time_t now = time(NULL);
    uint64_t growth = 0;

    if (! manager->lastBlock) return;
    tip = manager->lastBlock->height;

    for (size_t i = 0; i < total; i++) { // insertion sort, n is at most the connection count
        BRPeer *p = manager->connectedPeers[i];
        uint32_t c;
        size_t j;

        if (BRPeerConnectStatus(p) != BRPeerStatusConnected || ! BRPeerCompletedHandshake(p)) continue;
        c = BRPeerLastBlock(p);
        for (j = n; j > 0 && claims[j - 1] > c; j--) claims[j] = claims[j - 1];
        claims[j] = c;
        n++;
    }

    if (n == 0) return;
    median = claims[(n - 1)/2]; // lower median: with two samples the lower one, with one that one

    if (now > (time_t)manager->lastBlock->timestamp) {
        growth = 2*(uint64_t)(now - (time_t)manager->lastBlock->timestamp)/ESTIMATED_HEIGHT_BLOCK_SECS;
    }
    if (growth < ESTIMATED_HEIGHT_GROWTH_FLOOR) growth = ESTIMATED_HEIGHT_GROWTH_FLOOR;
    cap = (growth < (uint64_t)(UINT32_MAX - tip)) ? tip + (uint32_t)growth : UINT32_MAX;
    agreed = (median < cap) ? median : cap;
    if (agreed < tip) agreed = tip;

    manager->estimatedHeight = agreed;
    _peer_log("estimated height: agreed=%"PRIu32" from %zu peer(s), median=%"PRIu32" cap=%"PRIu32"\n",
              agreed, n, median, cap);

    if (manager->syncStartHeight > 0 && agreed == tip && prev > agreed) {
        _peer_log("estimated height: agreed height is the held tip, chain download is complete\n");
        _BRPeerManagerLoadMempools(manager);
    }
}

// caller must hold manager->lock. Make an already-connected peer the download peer: what
// _peerConnected does for a newly selected one, minus the mempool request it already had.
static void _BRPeerManagerAdoptDownloadPeer(BRPeerManager *manager, BRPeer *peer)
{
    manager->downloadPeer = peer;
    manager->isConnected = 1;
#ifdef ESTIMATED_HEIGHT_QUORUM_UNFIXED
    manager->estimatedHeight = BRPeerLastBlock(peer);   // comparison arm: the promoted peer's report is the target
#else
    _BRPeerManagerRecomputeEstimatedHeight(manager);    // the promoted peer's report is one sample, not the answer
#endif
    BRPeerSetCurrentBlockHeight(peer, manager->lastBlock->height);
    peer_log(peer, "download peer dropped: continuing with this connected peer");
    _BRPeerManagerPublishPendingTx(manager, peer);

    if (manager->lastBlock->height < BRPeerLastBlock(peer) && _cfConvoyCanStartHeaderRequest(manager)) {
        UInt256 locators[BR_VLA_LEN(_BRPeerManagerBlockLocators(manager, NULL, 0))];
        size_t count = _BRPeerManagerBlockLocators(manager, locators, sizeof(locators)/sizeof(*locators));

        BRPeerScheduleDisconnectTagged(peer, PROTOCOL_TIMEOUT, BR_DISC_TAG_SYNC); // schedule sync timeout
        BRPeerSendGetheaders(peer, locators, count, UINT256_ZERO);
    }
}

static void _peerDisconnected(void *info, int error)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRTxPeerList *peerList;
    int willSave = 0, willReconnect = 0, txError = 0;

    //free(info);
    MGR_LOCK(manager);

#ifndef PEER_LATE_CALLBACK_UNFIXED
    // A callback queued on this peer after its thread's own drain. The peer thread answers its
    // pongs and mempool request with success 0 as it exits, but a sender that saw the peer still
    // connected under manager->lock (BRPeerManagerPublishTx, the stem and fluff paths,
    // _peerConnected) can queue one more between that drain and this call, and BRPeerFree below
    // would drop it unanswered: its context (a BRPeerCallbackInfo) is never freed and the work it
    // stands for never happens. Every manager-side sender holds manager->lock, so a count of zero
    // read under the lock stays zero through BRPeerFree. The callbacks take the lock themselves
    // and may queue another (_publishTxInvDone -> _BRPeerManagerRequestUnrelayedTx), hence the
    // loop. The peer is still listed while they run, as it is during the thread's drain.
    while (BRPeerPendingCallbackCount(peer) > 0) {
        MGR_UNLOCK(manager);
        BRPeerCancelPendingCallbacks(peer);
        MGR_LOCK(manager);
    }
#endif
    _cfServedResetClocks(manager, peer);   // OWNNODE-LIVE: requests on a closed socket are never answered
    // CF-UNSOLICITED: nor is what it was asked. Here, not at the next connect: a new connection can be asked before its
    // connect callback gets the lock, and that request must stand.
    _cfHeadersAskForgetLocked(manager, peer);

    /* ---- DISCONNECT LEDGER: record this close before any teardown touches the peer ----
     * peer is BRPeerFree'd at the bottom of this function, so everything must be read here.
     * The download-peer flag matters most: a close on the download peer stalls the sync,
     * while a close on a spare costs nothing — mixing them hides the signal. */
    {
        BRPeerCloseCause    cause = BRPeerCloseCauseOf(peer);
        BRPeerDisconnectTag tag   = BRPeerDisconnectTagOf(peer);
        double              life  = BRPeerConnectedSecs(peer);
        int                 isDl  = (peer == manager->downloadPeer);

        if ((size_t)cause < BR_CLOSE_CAUSE_COUNT) manager->closeCounts[cause]++;
        if ((size_t)tag < BR_DISC_TAG_COUNT)      manager->closeTagCounts[tag]++;
        manager->closeTotal++;
        if (life > 0 && life < CLOSE_LEDGER_SHORT_SECS) manager->closeShortLived++;

        /* lastRecvAgo must be differenced against a FRACTIONAL clock. time(NULL) floors to
         * whole seconds while lastRecvTime is a gettimeofday double, so the subtraction
         * printed values up to a second negative — nonsense for an "age", and it would
         * misjudge exactly the sub-second window that separates "went quiet then closed"
         * from "closed mid-traffic". */
        struct timeval ltv;
        gettimeofday(&ltv, NULL);
        double lnow = ltv.tv_sec + (double)ltv.tv_usec/1000000;
        double lastRecv = BRPeerLastRecvTime(peer);

        peer_log(peer, "[PEER-LEDGER] close cause=%s tag=%s dl=%d err=%d life=%.1fs "
                       "in=%llub/%umsg out=%llub/%umsg handshake=%d lastRecvAgo=%.1fs",
                 BRPeerCloseCauseName(cause), BRPeerDisconnectTagName(tag), isDl, error, life,
                 (unsigned long long)BRPeerBytesIn(peer), BRPeerMsgsIn(peer),
                 (unsigned long long)BRPeerBytesOut(peer), BRPeerMsgsOut(peer),
                 BRPeerCompletedHandshake(peer),
                 (lastRecv > 0) ? (lnow - lastRecv) : -1.0);

        if (manager->closeTotal % CLOSE_LEDGER_SUMMARY_EVERY == 0) {
            char summary[512];
            _BRPeerManagerFormatCloseLedger(manager, summary, sizeof(summary));
            peer_log(peer, "[PEER-LEDGER] %s", summary);
        }
    }

    if (error == EPROTO) { // if it's protocol error, the peer isn't following standard policy
        _BRPeerManagerPeerMisbehavin(manager, peer);
    }
    else if (error) { // timeout or some non-protocol related network error
        for (size_t i = array_count(manager->peers); i > 0; i--) {
            if (BRPeerEq(&manager->peers[i - 1], peer)) array_rm(manager->peers, i - 1);
        }
        
        manager->connectFailureCount++;
        
        // if it's a timeout and there's pending tx publish callbacks, the tx publish timed out
        //
        // The upstream "BUG: XXX what if it's a connect timeout and not a publish timeout?"
        // that used to sit here was real, and it cost a live user their DigiAsset sends.
        // Measured 2026-08-23 on an S25 Ultra:
        //
        //   04:55:47.678  64.20.49.248  sending inv          <- tx published to a HEALTHY peer
        //   04:55:49.685  192.42.116.14 disconnected
        //                   cause=CONNECT_FAIL err=110 life=0.0s handshake=0 in=0b/0msg
        //   04:55:49.685  192.42.116.14 transaction canceled: Connection timed out
        //   04:55:51.855  64.20.49.248  got getdata with 1 item(s)   <- 2s TOO LATE, tx freed
        //
        // An unrelated address that never even completed a handshake failed to dial, and its
        // connect timeout cancelled a publish sitting on a different, working peer — which
        // then asked for the transaction and found it gone. That is the whole "my send needs
        // an app restart to go through" report: the wallet dials constantly, so a failed dial
        // inside the publish window is common, and rebroadcastStrandedSends only runs at sync
        // start, so a restart was the only thing that re-sent it.
        //
        // A peer that never handshook was never sent an inv, so its timeout says nothing
        // about any publish. Requiring BRPeerCompletedHandshake() keeps the genuine
        // publish-timeout case (a peer we really did publish to, going quiet) while removing
        // the connect-failure case entirely.
        //
        // What v4.0.47 left behind was the same defect with a narrower trigger: a peer we
        // genuinely DID publish to, going quiet, still cancelled every OTHER peer's copy of the
        // send, because publishedTx has no peer attribution to narrow it with. So ask the
        // question that can be answered — is anything left that could carry this? Cancelling
        // early frees a transaction a live peer is about to request; cancelling late costs one
        // 90-second sweep, and Kotlin reads the publish as pending (-1) meanwhile, never as
        // success. That asymmetry is why this errs toward leaving the send alive.
        if (error == ETIMEDOUT && BRPeerCompletedHandshake(peer) &&
            (peer != manager->downloadPeer || manager->syncStartHeight == 0 ||
             array_count(manager->connectedPeers) == 1)) {
#ifdef PUBLISH_SURVIVOR_UNFIXED
            size_t survivors = 0;   // red arm: the pre-fix contract — any timeout cancels
#else
            size_t survivors = _BRPeerManagerLivePublishPeerCount(manager, peer);
#endif

            if (survivors == 0) txError = ETIMEDOUT;
            else peer_log(peer, "publish timeout, but %zu live peer(s) still hold the inv — "
                          "NOT cancelling %zu pending publish(es)", survivors,
                          array_count(manager->publishedTx));
        }
        else if (error == ETIMEDOUT) {
            peer_log(peer, "connect timeout on a peer that never handshook — NOT cancelling "
                     "%zu pending publish(es)", array_count(manager->publishedTx));
        }
    }
    
    // REDIAL COOLDOWN — every disconnect, clean or not. Only the `error` branch above
    // removes a peer from the pool, so a clean disconnect (error == 0) left it instantly
    // re-dialable. _penalizeFor never shortens an existing entry, so this cannot downgrade
    // a 10-minute "not synced" ban.
    _penalizeFor(manager, peer->address, peer->port, time(NULL), PEER_REDIAL_COOLDOWN_SECONDS);

    // The peer leaves every relay record; the records stay (see _BRTxPeerListHasRecord).
    for (size_t i = array_count(manager->txRelays); i > 0; i--) {
        peerList = &manager->txRelays[i - 1];

        for (size_t j = array_count(peerList->peers); j > 0; j--) {
            if (BRPeerEq(&peerList->peers[j - 1], peer)) array_rm(peerList->peers, j - 1);
        }
    }

    if (peer == manager->downloadPeer) { // download peer disconnected
        manager->isConnected = 0;
        manager->downloadPeer = NULL;
        if (manager->connectFailureCount > MAX_CONNECT_FAILURES) manager->connectFailureCount = MAX_CONNECT_FAILURES;

        // B237: another peer that is still connected takes over. Only a NEWLY connecting peer used
        // to be promoted, and nothing dials while the pool is full, so with connectFailureCount at
        // its cap (ordinary churn gets it there) the branch below declared the sync failed and
        // every send was refused with ENOTCONN while other peers stayed connected.
        BRPeer *next = _BRPeerManagerNextDownloadPeer(manager, peer);
        if (next) _BRPeerManagerAdoptDownloadPeer(manager, next);
    }

    if (! manager->isConnected && manager->connectFailureCount == MAX_CONNECT_FAILURES) {
        _BRPeerManagerSyncStopped(manager);
        
        // clear out stored peers so we get a fresh list from DNS on next connect attempt
        array_clear(manager->peers);
        txError = ENOTCONN; // trigger any pending tx publish callbacks
        willSave = 1;
        peer_log(peer, "sync failed");
    }
    else if (manager->connectFailureCount < MAX_CONNECT_FAILURES) willReconnect = 1;
    
    if (txError) {
        for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
            if (manager->publishedTx[i - 1].callback == NULL) continue;
            peer_log(peer, "transaction canceled: %s", strerror(txError));
            // Answered once with txError after the unlock below; the object is released only if
            // the publish list owns it — a wallet-owned entry is dropped, never released.
            _BRPeerManagerDropEntry(manager, i - 1, txError);
        }
    }
    
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        if (manager->connectedPeers[i - 1] != peer) continue;
        array_rm(manager->connectedPeers, i - 1);
        break;
    }

    // Clear this disconnected peer off any outstanding CF-scan heights that targeted
    // it, so Phase 2's re-request driver picks a fresh peer. Cheap bookkeeping; a
    // no-op for Phase-1 reads. manager->lock is held here.
    BRCFScanLedgerReArmPeer(&manager->cfLedger, peer->address, peer->port);

    BRPeerFree(peer);
#ifndef ESTIMATED_HEIGHT_QUORUM_UNFIXED
    _BRPeerManagerRecomputeEstimatedHeight(manager); // the sample changed: the target follows the peers still here
#endif
    // Peer left connectedPeers (and possibly was the downloadPeer) — refresh the
    // mirrors so the overlay's peer count reflects the drop without taking the lock.
    _BRPeerManagerRefreshCachedStatus(manager);
    MGR_UNLOCK(manager);

    _BRPeerManagerFlushAnswers(manager);   // the cancelled publishes, answered outside the lock

    if (willSave && manager->savePeers) manager->savePeers(manager->info, 1, NULL, 0);
    if (willSave && manager->syncStopped) manager->syncStopped(manager->info, error);
    if (willReconnect) BRPeerManagerConnect(manager); // try connecting to another peer
    if (manager->txStatusUpdate) manager->txStatusUpdate(manager->info);
}

static void _peerRelayedPeers(void *info, const BRPeer peers[], size_t peersCount)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    time_t now = time(NULL);

    MGR_LOCK(manager);
    peer_log(peer, "relayed %zu peer(s)", peersCount);

    // Retain any peer usable for the current sync mode: compact-filter (0x40) peers
    // whenever we're not in legacy BLOOM_ONLY, and bloom peers otherwise. Same policy
    // the connect accept gate uses (BRPeerServicesAllowedForSyncMode). Previously the
    // 0x40 exception was hardcoded to testnet only, so on MAINNET every gossiped
    // BIP157/158 node (modern DigiByte Core ships bloom OFF) was discarded — the
    // CF-only pool couldn't self-heal from churn and collapsed onto the injected
    // seeder set, stranding the wallet on a single filter peer.
    for (size_t i = 0; i < peersCount; i++) {
        if (BRPeerServicesAllowedForSyncMode(peers[i].services, manager->syncMode)) {
            _BRPeerManagerAddPeer(manager, (BRPeer *)&peers[i]);
        }
    }
    qsort(manager->peers, array_count(manager->peers), sizeof(*manager->peers), _peerTimestampCompare);
    _BRPeerManagerProtectedFirst(manager);   // neither trim below removes the pin or a canon peer

    // limit total to BR_PEER_LIST_MAX_PEERS (the add already holds it; a list given to BRPeerManagerNew is trimmed there)
    if (array_count(manager->peers) > BR_PEER_LIST_MAX_PEERS) array_set_count(manager->peers, BR_PEER_LIST_MAX_PEERS);
    peersCount = array_count(manager->peers);
    
    // remove peers more than 3 hours old, or until there are only 1000 left (the protected peers sit at the
    // front, and there are far fewer than 1000 of them)
    while (peersCount > 1000 && manager->peers[peersCount - 1].timestamp + 3*60*60 < now) peersCount--;
    array_set_count(manager->peers, peersCount);
    
    BRPeer save[BR_VLA_LEN(peersCount)];

    for (size_t i = 0; i < peersCount; i++) save[i] = manager->peers[i];
    MGR_UNLOCK(manager);
    
    // peer relaying is complete when we receive <1000
    if (peersCount > 1 && peersCount < 1000 &&
        manager->savePeers) manager->savePeers(manager->info, 1, save, peersCount);
}

static int _BRPeerManagerFindSolicitedBlockLocked(BRPeerManager *manager, UInt256 blockHash, uint32_t height);
static UInt256 _BRPeerManagerMainHashAtHeightLocked(BRPeerManager *manager, uint32_t height);
static int _BRPeerManagerConfirmableLocked(BRPeerManager *manager, const BRMerkleBlock *b, uint32_t tipHeight);

// INT-2026-10-09-D. A transaction counts as trusted (registered without a signature check) only when the block
// that delivered it is the manager's own main-chain block it asked for. Three things must hold, all against the
// manager's own state, not the peer's:
//   - the block is resident here;
//   - it is on the main chain: the block the chain ending at lastBlock holds at its height (the answer of the walk
//     down from lastBlock that _peerRelayedBlockTxns uses, read through the index; a walk that runs off the
//     resident set proves nothing, so it counts as not on the main chain);
//   - the manager asked for it: it is in the solicitation table at that height;
//   - its header is one the wallet can vouch for (_BRPeerManagerConfirmableLocked): a block that cannot yet confirm
//     a transaction cannot vouch for one either.
// The peer layer has already checked that this peer was asked for the block and that its tx list hashes to the
// block's own header. That proves the list belongs to that header, not that the header is on the main chain.
// Anything that fails here goes through the checked path, which still registers a tx that pays the wallet or
// validly signs its coins. Caller holds manager->lock.
static int _BRPeerManagerDeliveryIsTrustedLocked(BRPeerManager *manager, UInt256 blockHash)
{
    if (UInt256IsZero(blockHash)) return 0;

    BRMerkleBlock *b = BRSetGet(manager->blocks, &blockHash);

    if (! b || b->height == BLOCK_UNKNOWN_HEIGHT) return 0;                              // not resident
    if (_BRPeerManagerFindSolicitedBlockLocked(manager, blockHash, b->height) < 0) return 0; // not asked for
    if (! manager->lastBlock || ! _BRPeerManagerConfirmableLocked(manager, b, manager->lastBlock->height)) return 0;
    return UInt256Eq(_BRPeerManagerMainHashAtHeightLocked(manager, b->height), blockHash);  // on the main chain
}

static void _peerRelayedTx(void *info, BRTransaction *tx)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    void *txInfo = NULL;
    void (*txCallback)(void *, int) = NULL;
    int isWalletTx = 0, hasPendingCallbacks = 0;
    size_t relayCount = 0;
    
    MGR_LOCK(manager);
    peer_log(peer, "relayed tx: %s", BR_LOG_TX(tx->txHash));
#ifndef CF_GAP_RESCAN_UNFIXED
    // The address-set size before this tx is registered: a registration that extends a chain
    // while a requested block is being handed over invalidates the filters already judged at
    // and above that block (see _BRPeerManagerCFRescanAfterGrowthLocked).
    size_t addrCountBefore = 0;
    if (manager->wallet) BRWalletAddrSetKey(manager->wallet, NULL, &addrCountBefore);
#endif
    
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) { // see if tx is in list of published tx
        if (UInt256Eq(manager->publishedTxHashes[i - 1], tx->txHash)) {
            txInfo = manager->publishedTx[i - 1].info;
            txCallback = manager->publishedTx[i - 1].callback;
            manager->publishedTx[i - 1].info = NULL;
            manager->publishedTx[i - 1].callback = NULL;
            relayCount = _BRTxPeerListAddPeer(&manager->txRelays, tx->txHash, peer);
        }
        else if (manager->publishedTx[i - 1].callback != NULL) hasPendingCallbacks = 1;
    }

    // cancel tx publish timeout if no publish callbacks are pending, and syncing is done or this is not downloadPeer
    if (! hasPendingCallbacks && (manager->syncStartHeight == 0 || peer != manager->downloadPeer)) {
        BRPeerScheduleDisconnect(peer, -1); // cancel publish tx timeout
    }

    if (manager->syncStartHeight == 0 || BRWalletContainsTransaction(manager->wallet, tx)) {
#ifdef INT_2026_10_09_D_UNFIXED
        // Comparison arm only (int_2026_10_09_d_kat); never defined in a production build. The earlier shape:
        // any tx a peer hands over from a block it delivered is trusted, whatever block that is.
        int trusted = BRPeerIsDeliveringBlockTxs(peer);
#else
        // A tx the peer is handing over from a block it delivered is the block's and needs no signature check
        // only when that block is the manager's own main-chain block it asked for (see
        // _BRPeerManagerDeliveryIsTrustedLocked). Any other tx, relayed or delivered, takes the checked path.
        // The trust question matters only for a tx the wallet would hold, so the walk runs only for those.
        int trusted = BRPeerIsDeliveringBlockTxs(peer) && BRWalletContainsTransaction(manager->wallet, tx) &&
                      _BRPeerManagerDeliveryIsTrustedLocked(manager, BRPeerDeliveringBlockHash(peer));
#endif
        BRWalletRegisterOutcome held = BR_WALLET_REGISTER_REFUSED;
        isWalletTx = BRWalletRegisterTransactionOutcome(manager->wallet, tx, trusted ? BR_WALLET_REGISTER_TRUSTED
                                                                                     : BR_WALLET_REGISTER_CHECKED, &held);
#ifdef PUBLISH_RELAY_OBJECT_UNFIXED
        // Comparison arm only: the shape that left the parsed object unreleased whenever the
        // wallet already held a record of its hash.
        if (isWalletTx) tx = BRWalletTransactionForHash(manager->wallet, tx->txHash);
#else
        // This function owns the parsed object it was handed. The wallet takes it only when it
        // held no record of the hash; when the wallet's record is a different object (it already
        // held the hash — a peer echoing one of this wallet's own sends, or a block delivering
        // it), the parsed object has no owner left and is released here. Nothing else holds it:
        // the relay and request lists hold hashes. Whether the wallet took it is the registration's
        // own answer (REGISTER-RESULT), not a later lookup: a lookup after the wallet's lock is
        // released can miss an object the wallet took and has since released (a double release) or
        // find one it never took.
        UInt256 txHash = tx->txHash;
        if (! BRWalletRegisterOutcomeHeld(held)) { BRTransactionFree(tx); tx = NULL; }
        if (isWalletTx) tx = BRWalletTransactionForHash(manager->wallet, txHash);
#endif
    }
    else {
        BRTransactionFree(tx);
        tx = NULL;
    }
    
    if (tx && isWalletTx) {
        // reschedule sync timeout
        if (manager->syncStartHeight > 0 && peer == manager->downloadPeer) {
            BRPeerScheduleDisconnectTagged(peer, PROTOCOL_TIMEOUT, BR_DISC_TAG_SYNC);
        }
        
        if (BRWalletAmountSentByTx(manager->wallet, tx) > 0 && BRWalletTransactionIsValid(manager->wallet, tx)) {
            // tx is the wallet's registered record (reassigned from BRWalletTransactionForHash
            // above), so the wallet owns it: owned = 0.
#ifdef PUBLISH_OWNED_FOLLOWS_UNFIXED
            _BRPeerManagerAddTxToPublishListOwned(manager, tx, NULL, NULL, 1); // add valid send tx to mempool
#else
            _BRPeerManagerAddTxToPublishListOwned(manager, tx, NULL, NULL, 0); // add valid send tx to mempool
#endif
        }

        // keep track of how many peers have or relay a tx, this indicates how likely the tx is to confirm
        // (we only need to track this after syncing is complete)
        if (manager->syncStartHeight == 0) relayCount = _BRTxPeerListAddPeer(&manager->txRelays, tx->txHash, peer);
        
        _BRTxPeerListRemovePeer(manager->txRequests, tx->txHash, peer);
        
        // The transaction likely consumed one or more wallet addresses. Extend the
        // taproot (P2TR / BIP86) gap so the next taproot window stays watched.
        // Taproot outputs are matched via BIP158 (BRWalletGetFilterElements reading
        // allAddrs), not a bloom filter, so there is no hash160 recheck here — the
        // pregen alone advances the watched window. Legacy/segwit gap extension is
        // covered by _BRPeerManagerPregenAddrWindow on filter-capable peer connect
        // (the former bloom-filter recheck-and-reset for those types is gone along
        // with the bloom filter it rebuilt).
        if (manager->wallet) {
            BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL, 0, 2);
            BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL, 1, 2);
        }

#ifndef CF_GAP_RESCAN_UNFIXED
        if (manager->wallet && BRPeerIsDeliveringBlockTxs(peer)) {
            size_t addrCountAfter = 0;
            BRWalletAddrSetKey(manager->wallet, NULL, &addrCountAfter);
            if (addrCountAfter > addrCountBefore) {
                UInt256 deliveringHash = BRPeerDeliveringBlockHash(peer);
                BRMerkleBlock *db = UInt256IsZero(deliveringHash) ? NULL : BRSetGet(manager->blocks, &deliveringHash);
                if (db && db->height != BLOCK_UNKNOWN_HEIGHT)
                    _BRPeerManagerCFRescanAfterGrowthLocked(manager, db->height, peer);
            }
        }
#endif
    }
    
    // set timestamp when tx is verified
    if (tx && relayCount >= manager->maxConnectCount && tx->blockHeight == TX_UNCONFIRMED && tx->timestamp == 0) {
        _BRPeerManagerUpdateTx(manager, &tx->txHash, 1, TX_UNCONFIRMED, (uint32_t)time(NULL));
    }

    MGR_UNLOCK(manager);
    if (txCallback) txCallback(txInfo, 0);
    _BRPeerManagerFlushAnswers(manager);
}

static void _peerHasTx(void *info, UInt256 txHash)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRTransaction *tx;
    void *txInfo = NULL;
    void (*txCallback)(void *, int) = NULL;
    int isWalletTx = 0, hasPendingCallbacks = 0, listedObject = 0;
    size_t relayCount = 0;
    
    MGR_LOCK(manager);
    tx = BRWalletTransactionForHash(manager->wallet, txHash);
    peer_log(peer, "has tx: %s", BR_LOG_TX(txHash));

    for (size_t i = array_count(manager->publishedTx); i > 0; i--) { // see if tx is in list of published tx
        if (UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) {
            if (! tx) { tx = manager->publishedTx[i - 1].tx; listedObject = (tx != NULL); }
            txInfo = manager->publishedTx[i - 1].info;
            txCallback = manager->publishedTx[i - 1].callback;
            manager->publishedTx[i - 1].info = NULL;
            manager->publishedTx[i - 1].callback = NULL;
            relayCount = _BRTxPeerListAddPeer(&manager->txRelays, txHash, peer);
        }
        else if (manager->publishedTx[i - 1].callback != NULL) hasPendingCallbacks = 1;
    }
    
    // cancel tx publish timeout if no publish callbacks are pending, and syncing is done or this is not downloadPeer
    if (! hasPendingCallbacks && (manager->syncStartHeight == 0 || peer != manager->downloadPeer)) {
        BRPeerScheduleDisconnect(peer, -1); // cancel publish tx timeout
    }

    if (tx) {
        // tx is the wallet's own record or a tx this wallet published (signed itself)
        BRTransaction *registered = tx;
        BRWalletRegisterOutcome held = BR_WALLET_REGISTER_REFUSED;
        // The send gate (G3, BRSendGate.h). A LISTED object the wallet holds no record of is a send of this
        // wallet entering it here, so it registers as an own send and the gate may refuse it. The wallet's OWN
        // record keeps the trusted mode: it can be a record kept as "not mine" that now touches the wallet's
        // addresses (a transaction from another device), and this call is what moves it into the wallet's
        // transactions. Such transactions are not held back by the gate; they close it.
#if defined(SEND_GATE_RED_HASTX_RECORD)
        BRWalletRegisterCheck mode = BR_WALLET_REGISTER_OWN_SEND;      // comparison arm only (send_gate_kat)
        (void)listedObject;
#elif defined(SEND_GATE_RED_HASTX_LISTED)
        BRWalletRegisterCheck mode = BR_WALLET_REGISTER_TRUSTED;       // comparison arm only (send_gate_kat)
        (void)listedObject;
#else
        BRWalletRegisterCheck mode = listedObject ? BR_WALLET_REGISTER_OWN_SEND : BR_WALLET_REGISTER_TRUSTED;
#endif
        isWalletTx = BRWalletRegisterTransactionOutcome(manager->wallet, tx, mode, &held);
        if (isWalletTx) tx = BRWalletTransactionForHash(manager->wallet, tx->txHash);
        // If the wallet took a listed object here, the entry follows it to the wallet's ownership.
#ifndef PUBLISH_OWNED_FOLLOWS_UNFIXED
        _BRPeerManagerOwnershipFollowsObject(manager, registered, held);
#else
        (void)registered;
#endif

        // reschedule sync timeout
        if (manager->syncStartHeight > 0 && peer == manager->downloadPeer && isWalletTx) {
            BRPeerScheduleDisconnectTagged(peer, PROTOCOL_TIMEOUT, BR_DISC_TAG_SYNC);
        }
        
        // keep track of how many peers have or relay a tx, this indicates how likely the tx is to confirm
        // (we only need to track this after syncing is complete)
        if (manager->syncStartHeight == 0) relayCount = _BRTxPeerListAddPeer(&manager->txRelays, txHash, peer);

        // set timestamp when tx is verified
        if (relayCount >= manager->maxConnectCount && tx && tx->blockHeight == TX_UNCONFIRMED && tx->timestamp == 0) {
            _BRPeerManagerUpdateTx(manager, &txHash, 1, TX_UNCONFIRMED, (uint32_t)time(NULL));
        }

        _BRTxPeerListRemovePeer(manager->txRequests, txHash, peer);
    }

    MGR_UNLOCK(manager);
    if (txCallback) txCallback(txInfo, 0);
    _BRPeerManagerFlushAnswers(manager);
}

static void _peerRejectedTx(void *info, UInt256 txHash, uint8_t code)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRTransaction *tx, *t;
    int wasRelaying;

    MGR_LOCK(manager);
    peer_log(peer, "rejected tx: %s", BR_LOG_TX(txHash));
    // Copies (4.1.2 row 5, K2): the manager lock does not hold the wallet's records -- a JNI remove frees
    // them under the wallet lock alone -- so this and the parent below are read from copies taken under it.
#ifdef WALLET_TX_WALK_UNFIXED
    tx = BRWalletTransactionForHash(manager->wallet, txHash);
#else
    tx = BRWalletCopyTransactionForHash(manager->wallet, txHash);
#endif
    BRTransaction *const held = tx;
    _BRTxPeerListRemovePeer(manager->txRequests, txHash, peer);
    wasRelaying = _BRTxPeerListRemovePeer(manager->txRelays, txHash, peer);   // a rejecting peer is not relaying it

#ifndef PUBLISH_REJECT_UNFIXED
    // A rejection that every honest node would give for these bytes (invalid, non-standard, dust)
    // resolves a pending publish of this transaction with EINVAL — once, and only while no OTHER
    // peer has relayed it back: if the network already has it, one peer's rejection is that peer's
    // opinion and the publish stays pending. Policy rejections (already spent, fee) and unknown
    // codes never resolve it. The entry stays; nothing is released here.
    if ((code == REJECT_INVALID || code == REJECT_NONSTANDARD || code == REJECT_DUST) &&
        _BRTxPeerListCount(manager->txRelays, txHash) == 0) {
        _BRPeerManagerAnswerEntry(manager, txHash, EINVAL);
    }
#endif

    // Who rejected it, for BRPeerManagerTxRefusedByNetwork. Only for a transaction this wallet holds
    // or publishes, and at most TX_REJECTS_PER_TX_MAX peers each, so a peer naming arbitrary hashes
    // cannot grow the record.
    if ((code == REJECT_INVALID || code == REJECT_NONSTANDARD || code == REJECT_DUST) &&
        (tx || _BRPeerManagerPublishListed(manager, txHash)) &&
        _BRTxPeerListCount(manager->txRejects, txHash) < TX_REJECTS_PER_TX_MAX) {
        _BRTxPeerListAddPeer(&manager->txRejects, txHash, peer);
    }

    if (tx) {
        if (wasRelaying && tx->blockHeight == TX_UNCONFIRMED) {
            // set timestamp 0 to mark tx as unverified
            _BRPeerManagerUpdateTx(manager, &txHash, 1, TX_UNCONFIRMED, 0);
        }

        // if we get rejected for any reason other than double-spend, the peer is likely misconfigured
        if (code != REJECT_SPENT && BRWalletAmountSentByTx(manager->wallet, tx) > 0) {
            for (size_t i = 0; i < tx->inCount; i++) { // check that all inputs are confirmed before dropping peer
#ifdef WALLET_TX_WALK_UNFIXED
                t = BRWalletTransactionForHash(manager->wallet, tx->inputs[i].txHash);
                int unconfirmed = t && t->blockHeight == TX_UNCONFIRMED;
#else
                t = BRWalletCopyTransactionForHash(manager->wallet, tx->inputs[i].txHash);
                int unconfirmed = t && t->blockHeight == TX_UNCONFIRMED;
                if (t) BRTransactionFree(t);
#endif
                if (! unconfirmed) continue;
                tx = NULL;
                break;
            }
            
            if (tx) _BRPeerManagerPeerMisbehavin(manager, peer);
        }
    }
#ifndef WALLET_TX_WALK_UNFIXED
    if (held) BRTransactionFree(held);
#else
    (void)held;
#endif

    MGR_UNLOCK(manager);
    _BRPeerManagerFlushAnswers(manager);
    if (manager->txStatusUpdate) manager->txStatusUpdate(manager->info);
}

// Warn-level, operator-visible log for a CF-scan ABANDONMENT (the B2 valve in
// BRPeerManagerKeepAlive). peer_log needs a peer and debug_log is silent in
// release; this call site has no peer and the event MUST be visible at WARN level
// (a real, countable loss — "N blocks abandoned, rescan/reconcile to recover"),
// so it routes straight to the platform logger at WARN (tag "bread", matching
// peer_log). The host KATs pre-#define CF_RETENTION_WLOG to capture the line and
// assert it fired (or, on every must-NOT-abandon path, assert it did NOT), so the
// production definition is #ifndef-guarded.
#ifndef CF_RETENTION_WLOG
#if defined(__ANDROID__)
#define CF_RETENTION_WLOG(...) __android_log_print(ANDROID_LOG_WARN, "bread", __VA_ARGS__)
#elif defined(TARGET_OS_MAC) && defined(__OBJC__)
#define CF_RETENTION_WLOG(...) NSLog(__VA_ARGS__)
#else
#define CF_RETENTION_WLOG(...) printf(__VA_ARGS__)
#endif
#endif

// A filter can be evaluated only while its block header is resident. If the scan
// frontier falls below the resident header floor, or a proven-unservable hole pins
// it, the band must be written off — but NEVER silently. This is the single funnel
// that does it: raise abandonedBelow, accumulate the honest running total, and WARN
// with the byte-stable "[CF-SCAN] ABANDONED %u height(s) [%u..%u]" prefix operators
// and the host KATs key on.
//
// WHY IT MUST ABANDON, not merely log (fix-wave C2/I3). The lab reduced this to a
// bare "RECOVERY REQUIRED" log line and left the ledger untouched. abandonedBelow
// then had NO writer in any production path, so `CfAbandonmentStore` was never
// populated, the "Scan for missing transactions" banner was unreachable, and the
// pinning hole held BRCFScanLedgerLowestNeededHeight — and therefore both convoy
// windows — forever, with the wallet showing "Syncing" and no recovery affordance.
// Refusing to skip is only honest if the refusal is VISIBLE and BOUNDED; a hole
// that no retry can ever serve has to become a surfaced, recoverable band.
//
// `lo` is the low edge observed BEFORE the floor moved. Caller MUST hold
// manager->lock, so this uses the lock-free BRCFScanLedger* API only.
static void _BRPeerManagerSurfaceUnscannableLocked(BRPeerManager *manager, uint32_t lo,
                                                   uint32_t floor, const char *why)
{
#ifdef CF_SURFACE_LOG_ONLY_UNFIXED
    // RED-before-green shape ONLY (never in a production build): the lab's log-only
    // funnel. The band is announced but nothing raises abandonedBelow, so the hole
    // keeps pinning the frontier and no recovery affordance can ever appear.
    (void)manager;
    if (lo > 0 && floor > lo) {
        CF_RETENTION_WLOG("[CF-SCAN] RECOVERY REQUIRED [%u..%u] — resident block headers do not cover "
                          "the scan frontier (%s). Refusing to skip; rebuild headers from wallet birth.\n",
                          lo, floor - 1, why ? why : "");
    }
    return;
#else
    uint32_t cnt = 0;
    BRCFScanLedgerAbandonUnscannableBelow(&manager->cfLedger, lo, floor, &cnt);
    // Determinism, same shape as the B2 valve: cnt>0 <=> abandonedBelow advanced
    // <=> this WARN. "abandonedBelow == 0" therefore stays a verified log fact.
    if (cnt > 0) {
#ifndef ABANDON_TOTAL_UNFIXED
        // Accumulate BEFORE the WARN so the logged running total includes this event.
        // `cnt` is the only trustworthy figure here: it is what the ledger actually
        // dropped, computed inside AbandonUnscannableBelow. Anything derived from
        // (abandonedBelow - start) is destroyed by the next ledger re-Init.
        manager->cfAbandonedHeightsTotal += (size_t)cnt;
#endif
        // The CAUSE comes from `why` — do NOT re-assert one in the format string.
        // `floor` is the new watermark, so it is labelled as exactly that. The
        // "ABANDONED %u height(s) [%u..%u]" prefix is deliberately byte-identical —
        // that is what operators and the host KATs key on. `totalAbandoned` is
        // APPENDED, never spliced into the prefix.
        // The band is [floor - cnt .. floor - 1]: the ledger moves `lo` up past heights
        // already surfaced or already scanned, so the caller's `lo` may sit below it.
        CF_RETENTION_WLOG("[CF-SCAN] ABANDONED %u height(s) [%u..%u] — unscannable this session (%s); "
                          "abandonedBelow=%u totalAbandoned=%zu. Surfaced for recovery "
                          "(rescan or 'Scan for missing transactions').\n",
                          cnt, floor - cnt, floor - 1, why ? why : "", floor,
                          manager->cfAbandonedHeightsTotal);
    }
#endif
}

// Re-initialise the scan ledger at `start` WITHOUT losing a surfaced band (CF-LEDGER-GAPS b).
//
// BRCFScanLedgerInit memsets the ledger, abandonedBelow included. Several sites surface a band
// and re-Init the ledger in the same locked section (KeepAlive C1 then the cfheaders floor snap,
// the corroborated rebuild, a floor re-anchor after an earlier surfacing). The app polls
// abandonedBelow under this same lock, so a band zeroed before the unlock was never seen: no
// record, no banner, and the skipped heights read as scanned. Rule: a recorded band survives any
// re-Init until a rescan clears it. A re-Init AT or ABOVE the band keeps it as the watermark
// (abandonedBelow <= start, the state the reorg rebuild already carries). A re-Init BELOW it
// makes those heights requestable again, which is the rescan, so nothing is carried.
// A re-Init strictly INSIDE the band (old scannedThrough + 1 < start < band) re-opens only the
// part at and above `start`; the part below it, [scannedThrough + 1 .. start - 1], was never
// scanned and stays recorded: abandonedBelow = start. Only a start at or below the band's bottom
// (the old scannedThrough + 1) is a rescan of the whole band.
//
// Every mid-session re-Init in this file goes through here. Caller must hold manager->lock.
static void _BRPeerManagerReinitCFLedgerLocked(BRPeerManager *manager, uint32_t start)
{
    uint32_t band = manager->cfLedger.abandonedBelow;
    uint32_t frontier = manager->cfLedger.scannedThrough + 1;
    BRCFScanLedgerInit(&manager->cfLedger, start);
    // A new scan state: forget what earlier backfill runs chased, so a real fork below an old
    // target logs again (see cfBackfillQuietBelow).
    manager->cfBackfillQuietBelow = 0;
    // The reorg suite's own red arm restores the shape before ANY carry, so it disables this too.
#if !defined(CF_BAND_KEPT_UNFIXED) && !defined(CF_REORG_BAND_KEPT_UNFIXED)
    if (band > 0 && band <= start) manager->cfLedger.abandonedBelow = band;
#ifndef CF_BAND_INSIDE_UNFIXED
    else if (band > start && frontier < start) manager->cfLedger.abandonedBelow = start;
#endif
#else
    (void)band;
#endif
    (void)frontier;
}

// Retire as much of an abandoned band as the RESIDENT block headers can currently
// support, and return how many heights were retired (0 if none).
//
// This is the enforcement half of BRCFScanLedgerRetireAbandonedTo's contract. The ledger
// deliberately cannot see the block set, so it cannot check whether the headers for the
// range are back; this can. _BRPeerManagerBlockFloor is exactly the right question — it
// returns the lowest height still reachable by walking prevBlock links from lastBlock,
// i.e. the deepest height for which a getcfilters stop hash can still be resolved.
//
// Retiring only down to that floor is what makes the operation safe to call at ANY time,
// including before any header backfill has run: with no extra headers it simply retires
// nothing. A backfill then lowers the block floor, and calling this again retires further.
// Header-first, floor-second, enforced here rather than trusted.
//
// Caller must hold manager->lock.
static uint32_t _BRPeerManagerRetireAbandonedToResidentLocked(BRPeerManager *manager)
{
    uint32_t abandoned = BRCFScanLedgerAbandonedBelow(&manager->cfLedger);
    if (abandoned == 0) return 0;                      // nothing abandoned

    uint32_t floor = _BRPeerManagerBlockFloor(manager);
    if (floor == 0 || floor >= abandoned) return 0;    // no headers below the floor to help
#ifndef CF_RETIRE_FLOOR_CLAMP_UNFIXED
    // CF-ABANDONED-AT-START. Invariant: a band is retired only down to a height whose header is
    // resident AND that the ledger can scan. The ledger never scans below its start, and
    // BRCFScanLedgerRetireAbandonedTo refuses a floor under it; passing a resident floor that sits
    // below the start (a backfill locator checkpoint under the start) was refused on every tick,
    // and the backfill re-sent getheaders for ever. Clamp to the start: every header in
    // [floor .. tip] is resident (the floor is the walk's bottom), so [start .. abandoned-1] is,
    // and those heights become requestable again, to be scanned, not assumed. The band then sits
    // at abandonedBelow == start, which the backfill step idles on.
    uint32_t ledgerStart = BRCFScanLedgerStartHeight(&manager->cfLedger);
    if (floor < ledgerStart) floor = ledgerStart;
    if (floor >= abandoned) return 0;                  // nothing between the start and the band
#endif

    uint32_t retired = BRCFScanLedgerRetireAbandonedTo(&manager->cfLedger, floor);
    if (retired > 0) {
        CF_RETENTION_WLOG("[CF-SCAN] RETIRED %u abandoned height(s) — headers are resident "
                     "down to %u, so those heights are requestable again (abandonedBelow %u -> %u)",
                     retired, floor, abandoned, floor);
    }
    return retired;
}

// Public entry point: same as above but takes the lock itself.
uint32_t BRPeerManagerRetireAbandonedBand(BRPeerManager *manager)
{
    if (!manager) return 0;
    MGR_LOCK(manager);
    uint32_t retired = _BRPeerManagerRetireAbandonedToResidentLocked(manager);
    MGR_UNLOCK(manager);
    return retired;
}

// Note a header admitted into the backfill run, so the next request can use it as a
// locator. Called from the fork branch of _peerRelayedBlock, which is where a header
// below lastBlock lands. Caller must hold manager->lock.
static void _BRPeerManagerNoteBackfillHeaderLocked(BRPeerManager *manager, const BRMerkleBlock *block)
{
    if (!manager->cfBackfillTarget || !block) return;
    // Only headers that extend the run upward are interesting. A peer answering an old
    // request can deliver something below the current tip; ignoring it keeps the locator
    // moving in one direction and stops a stale reply rewinding progress.
    if (block->height <= manager->cfBackfillTipHeight) return;
    if (block->height >= manager->cfBackfillTarget) return;   // past the band, nothing to do
    manager->cfBackfillTipHeight = block->height;
    manager->cfBackfillTipHash   = block->blockHash;
}

// One step of the abandoned-band backfill. Safe to call on any tick: it retires whatever
// the resident headers already allow, then asks one peer for the next stretch.
//
// Stateless with respect to progress — every call re-derives what to do from the ledger
// and the block set, so a missed tick, a dropped peer or a process restart costs nothing
// but time. Returns the number of heights retired by THIS call.
//
// Returns without requesting anything when there is no band, when the whole band is
// already retired, or when no filter peer is available.
uint32_t BRPeerManagerBackfillAbandonedBandStep(BRPeerManager *manager)
{
    if (!manager) return 0;
    MGR_LOCK(manager);

    uint32_t abandoned = BRCFScanLedgerAbandonedBelow(&manager->cfLedger);
    if (abandoned == 0) {                       // nothing to do; forget any stale run
        manager->cfBackfillTarget   = 0;
        manager->cfBackfillTipHeight = 0;
        manager->cfBackfillQuietBelow = 0;      // no band left: a block below the old target is a real fork
        MGR_UNLOCK(manager);
        return 0;
    }

    // Free progress first: headers may already reach further down than when the band was
    // raised (an ordinary re-anchor, a restore, or an earlier step of this backfill).
    uint32_t retired = _BRPeerManagerRetireAbandonedToResidentLocked(manager);
    abandoned = BRCFScanLedgerAbandonedBelow(&manager->cfLedger);
    if (abandoned == 0) {
        manager->cfBackfillTarget = 0;
        manager->cfBackfillTipHeight = 0;
        manager->cfBackfillQuietBelow = 0;
        MGR_UNLOCK(manager);
        return retired;
    }

#ifndef CF_ABANDONED_AT_START_UNFIXED
    // CF-ABANDONED-AT-START. Invariant: the backfill asks for headers only for a band this ledger
    // can retire. A band carried at or below the ledger's start (abandonedBelow <= start: a re-Init
    // at or inside the band kept it, _BRPeerManagerReinitCFLedgerLocked) lies wholly below the
    // start; a ledger never scans below its start, and BRCFScanLedgerRetireAbandonedTo refuses any
    // floor under it, so no header can ever retire it. Only a re-Init below the band (the rescan)
    // clears it, and then abandonedBelow is 0 here. The band stays recorded, untouched: its heights
    // were never scanned. Without this the step sent a getheaders on every tick, for nothing.
    if (abandoned <= BRCFScanLedgerStartHeight(&manager->cfLedger)) {
        manager->cfBackfillTarget    = 0;
        manager->cfBackfillTipHeight = 0;
        manager->cfBackfillQuietBelow = 0;
        MGR_UNLOCK(manager);
        return retired;
    }
#endif

    // (Re)start the run whenever the target moves — a band raised again while a backfill
    // was in flight must not be chased with a locator derived from the old one.
    if (manager->cfBackfillTarget != abandoned) {
        manager->cfBackfillTarget    = abandoned;
        if (abandoned > manager->cfBackfillQuietBelow) manager->cfBackfillQuietBelow = abandoned;
        manager->cfBackfillTipHeight = 0;
    }

    // Locator: the run's own tip once it exists, otherwise the highest BLOCK checkpoint
    // at or below the band. Those checkpoints are inserted into manager->blocks at
    // construction, so one is always available — which is what makes a pruned range
    // reachable at all.
    UInt256 locator = UINT256_ZERO;
    if (manager->cfBackfillTipHeight > 0) {
        locator = manager->cfBackfillTipHash;
    }
    else {
        uint32_t best = 0;
        for (size_t i = 0; i < manager->params->checkpointsCount; i++) {
            uint32_t h = manager->params->checkpoints[i].height;
            if (h < abandoned && h > best) {
                best = h;
                locator = UInt256Reverse(manager->params->checkpoints[i].hash);
            }
        }
        if (best == 0) { MGR_UNLOCK(manager); return retired; }   // no anchor below the band
        manager->cfBackfillTipHeight = best;
        manager->cfBackfillTipHash   = locator;
    }

    // Any connected filter peer will do — this is ordinary header data, not filter data,
    // so it needs no special capability beyond being connected.
    BRPeer *peer = NULL;
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) == BRPeerStatusConnected) { peer = p; break; }
    }
    if (!peer) { MGR_UNLOCK(manager); return retired; }

    UInt256 locators[1] = { locator };
    peer_log(peer, "cf-backfill: requesting headers from %u toward abandoned floor %u "
             "(%u height(s) still condemned)",
             manager->cfBackfillTipHeight, abandoned, abandoned - manager->cfBackfillTipHeight);
    BRPeerSendGetheaders(peer, locators, 1, UINT256_ZERO);

    MGR_UNLOCK(manager);
    return retired;
}

#if CF_LEDGER_DRIVE_REREQUEST
// May the forward cfilter drive issue the NEXT batch this tick? (fix-wave I3)
//
// SELF-RELEASING BACK-PRESSURE, not an all-or-nothing gate. The only thing the
// forward drive must not do is outrun the ledger's in-flight ceiling: once
// `outstanding` reaches CF_OUTSTANDING_LOWWATER, pausing keeps it from growing
// toward CF_OUTSTANDING_MAX, where the oldest holes would start being evicted.
// It releases on its own as the residual driver drains the backlog.
//
// WHY NOT `outstanding == 0 && gaveUp == 0` (the lab's BRCFScanLedgerCanRequestForward).
// That makes ONE unresolved height close the whole forward frontier: the height the
// currently-connected CF subset refuses pins the fetch, the paced convoy then freezes
// the header and cfheader frontiers at scanFrontier + CF_CONVOY_WINDOW, and the wallet
// stalls indefinitely with the UI still reading "Syncing".
//
// It is also unnecessary for the "never silently skip" property the strict gate was
// written for: _cfLedgerAdvance caps scannedThrough at min(outstanding[0], gaveUp[0]) - 1,
// so forward FETCH proceeding can never move the scan frontier across a hole. The
// hole still pins the frontier; what changes is that throughput above it continues,
// so the convoy keeps supplying headers and the hole's own retry keeps getting peers.
static int _cfForwardFetchAllowed(const BRPeerManager *manager)
{
#ifdef CF_FORWARD_GATE_ALL_OR_NOTHING_UNFIXED
    // RED-before-green shape ONLY (never in a production build): the lab's
    // all-or-nothing gate. One unservable height closes the forward frontier.
    return BRCFScanLedgerCanRequestForward(&manager->cfLedger);
#else
    return BRCFScanLedgerOutstandingCount(&manager->cfLedger) < CF_OUTSTANDING_LOWWATER;
#endif
}
#endif // CF_LEDGER_DRIVE_REREQUEST

// NOTE (paced-convoy Task 5): the tip-anchored DEPTH CEILING that used to live
// here (_cfApplyRetentionCeiling, `tip - floorH > CF_RETENTION_MAX_SPAN` →
// abandon the gaveUp prefix) is DELETED — as is the CF_RETENTION_MAX_SPAN
// #define itself, together with the app-layer refusal gate that read it via
// jni_peer.c. It was a depth refusal — "this history
// is too old to keep trying" — and the paced convoy removes depth refusal
// outright: with the header/cfheader frontiers paced to CF_CONVOY_WINDOW of the
// scan frontier, the resident header span is flat at ~2.2 MB at ANY restore
// depth, so depth is no longer a reason to give up on a height.
//
// The abandonment it doubled as is NOT gone — it moved, with a far better
// trigger, to the B2 valve in BRPeerManagerKeepAlive: abandon only what a live,
// connected CF-peer subset has provably been OFFERED and REFUSED across
// CF_CONVOY_REARM_MAX fresh retry cycles. AbandonGaveUpBelow + abandonedBelow +
// the WARN + the determinism guard are all retained there.
//
// The retention FLOOR below (min(cfNext, LowestNeededHeight) - margin) is a
// DIFFERENT mechanism and is untouched: it is what keeps the scan-floor headers
// alive for the buffer-drain and the residual re-request.

// reduce memory usage
// clear the tail that comes after 500 blocks.
// checkpoints will remain in the blocks-Set, until we are ahead of them.
static void _BRPeerManagerClearMemory(BRPeerManager* manager) {
    BRMerkleBlock* blockPtr = manager->lastBlock;
    UInt256 prevHash;
    size_t count = BRSetCount(manager->blocks);
    size_t i = 0;
    CF_PHASE_START(_phaseT0);

    // BIP 158: never prune block headers the compact-filter SCAN (or its
    // residual re-request) still needs. The floor tracks the lowest height the
    // SCAN still needs a header for — NOT the cfHEADER frontier. cfheaders burst
    // to the tip while the cfilter scan lags at a floor cluster; a floor pinned
    // to the cfheader frontier prunes the scan-floor headers out from under the
    // buffer-drain (_cfBufIsReady → BRSetGet NULL) and the residual re-request
    // (stop-hash → ZERO), the permanent on-device wedge. floorH = min(cfNext,
    // lowestNeeded) collapses to the old cfNext-144 in steady state (scan caught
    // up → lowestNeeded == cfNext), so there is no regression; the span is bounded
    // by the PACED CONVOY (CF_CONVOY_WINDOW), not by a depth ceiling — the header
    // frontier can no longer race the scan frontier by more than a window, so the
    // retained span is flat at any restore depth. Zero in BLOOM_ONLY / no-chain so
    // pruning behaves exactly as before.
    uint32_t cfFloor = 0;
    if (manager->syncMode != BR_SYNC_MODE_BLOOM_ONLY) {
        if (manager->compactFilterChain) {
            uint32_t cfNext = BRCompactFilterChainNextHeight(manager->compactFilterChain);
#ifdef RETENTION_UNFIXED
            // PRE-FIX shape — host-KAT red-before-green ONLY (never defined in a
            // production build). The floor tracked the cfHEADER frontier, which
            // races ahead of the cfilter SCAN, so the scan-floor headers got
            // pruned; this is the wedge the retention KAT reproduces (RED here).
            if (cfNext > CLEAR_MEM_CF_RETENTION_MARGIN) cfFloor = cfNext - CLEAR_MEM_CF_RETENTION_MARGIN;
            else if (cfNext > 0) cfFloor = 1;
#else
            uint32_t lowestNeeded = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
            uint32_t floorH = (lowestNeeded < cfNext) ? lowestNeeded : cfNext;   // min(cfNext, lowestNeeded)
            cfFloor = (floorH > CLEAR_MEM_CF_RETENTION_MARGIN) ? floorH - CLEAR_MEM_CF_RETENTION_MARGIN
                    : (floorH > 0 ? 1 : 0);
#endif
        }
        else if (manager->autoFetchCFiltersEnabled && manager->autoFetchCFiltersStart > 0) {
            // Bootstrap: the compact-filter chain is created lazily on the FIRST
            // cfheaders RESPONSE. Until it exists, retain block headers at/above the
            // armed CF birth height so that first getcfheaders request can resolve
            // its stop hash. Without this the tail pruner frees the birth-height
            // block before the first request lands (header sync races ~80 blocks/sec
            // ahead while the birth may be 100k+ blocks below the tip); the stop hash
            // then becomes unresolvable, the driver defers forever, the chain is
            // never created, and pruning is never protected — a permanent "no block
            // hash for height H, deferring" deadlock on a fresh rescan. Once the
            // chain exists the cfNext branch above takes over and the retained span
            // collapses to the normal frontier window.
            uint32_t start = manager->autoFetchCFiltersStart;
#ifdef RETENTION_UNFIXED
            if (start > CLEAR_MEM_CF_RETENTION_MARGIN) cfFloor = start - CLEAR_MEM_CF_RETENTION_MARGIN;
            else cfFloor = 1;
#else
            // The ledger is ALWAYS Init'd(start) together with autoFetchCFiltersStart
            // (every call site sets the two in lockstep), and lowestNeeded only ever
            // grows from `start`, so min(start, lowestNeeded) == start here — this
            // retains at/above the armed birth height exactly as before. No depth
            // ceiling: the convoy bounds the resident span at ANY birth depth.
            uint32_t lowestNeeded = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
            uint32_t floorH = (lowestNeeded < start) ? lowestNeeded : start;   // min(start, lowestNeeded)
            cfFloor = (floorH > CLEAR_MEM_CF_RETENTION_MARGIN) ? floorH - CLEAR_MEM_CF_RETENTION_MARGIN
                    : (floorH > 0 ? 1 : 0);
#endif
        }
    }

#if !defined(JUDGED_CONFIRMATION_HOLD_UNFIXED)
    // A block holding a confirmation that waits for its checkpoint stays resident: the release checks it is still on
    // the chain the checkpoint pins (_BRPeerManagerReleaseHeldLocked). The wait is bounded by the distance to the next
    // checkpoint, well inside the span clamp below.
    for (size_t i = 0; i < manager->confirmHeldCount; i++) {
        uint32_t h = manager->confirmHeld[i].height;
        uint32_t heldFloor = (h > CLEAR_MEM_CF_RETENTION_MARGIN) ? h - CLEAR_MEM_CF_RETENTION_MARGIN : 1;

        if (cfFloor == 0 || heldFloor < cfFloor) cfFloor = heldFloor;
    }
#endif

#ifndef CF_RETENTION_NO_SPAN_CLAMP
    // Make the retained span UNCONDITIONALLY bounded. The floor above is anchored to the
    // SCAN (min(cfNext, lowestNeeded) - margin), which is correct, but its bound is
    // conditional on the convoy keeping the frontiers within a window of that scan. A frozen
    // scan frontier freezes the floor with it, and then every header from there to the tip is
    // retained without limit — measured at 145,894 resident with the pruner freeing nothing.
    //
    // Clamping the FLOOR UP (never down) can only ever retain LESS, so this cannot resurrect
    // the pruning wedge the scan anchor fixed: it only refuses to hold an unbounded span.
    // Heights that fall below the clamped floor become unrequestable and are reported by the
    // existing surfacing path rather than skipped silently.
    if (manager->lastBlock && manager->lastBlock->height > CF_RETENTION_SPAN_MAX) {
        uint32_t spanFloor = manager->lastBlock->height - CF_RETENTION_SPAN_MAX;
        if (cfFloor < spanFloor) {
            // Rate-limited: once the clamp binds it binds on EVERY block-add, and this is a
            // WARN. Log only when the clamped floor has moved materially since the last line,
            // so the condition stays visible without flooding logd (which this project has
            // already had starve out its own diagnostics once).
            if (spanFloor >= manager->lastSpanClampLog + CLEAR_MEM_BLOCKS_COUNT_TRIGGER ||
                manager->lastSpanClampLog == 0) {
                CF_RETENTION_WLOG("[CF-SCAN] retention span clamped: floor %u -> %u (tip %u, cap %u) — "
                                  "the scan frontier is too far behind to retain every header; "
                                  "heights below the new floor are surfaced, not silently skipped",
                                  cfFloor, spanFloor, manager->lastBlock->height,
                                  (unsigned)CF_RETENTION_SPAN_MAX);
                manager->lastSpanClampLog = spanFloor;
            }
            cfFloor = spanFloor;
        }
    }
#endif

    // ---- O(1) NO-OP SHORT-CIRCUIT ------------------------------------------------
    //
    // This runs on EVERY block-add. The descent below skips (continue) every block at
    // or above cfFloor, so when the whole resident chain sits above the floor it walks
    // the entire set and frees NOTHING. Measured on a Note 8, fresh wallet: ~20,800
    // BRSetGet lookups per block, forever, with `[MEMORY]: Blocks reduced from 20586 to
    // 20586` repeating — pure cost, under manager->lock, on the hot path.
    //
    // Sound because prunability is MONOTONE IN cfFloor: blocks are only ever appended
    // at the tip (a reorg replaces the tip, it does not extend the chain downward), so
    // the resident bottom cannot move down, and a block can only become prunable when
    // cfFloor rises above it. Having walked the whole chain at floor F and freed
    // nothing, no floor <= F can free anything.
    //
    // Deliberately does NOT invalidate floorMemoValid: skipping means we did not touch
    // the block set, so the resident floor is unchanged and its memo stays valid.
    if (manager->clearMemNoopFloor != 0 && cfFloor <= manager->clearMemNoopFloor) return;

    // ---- AMORTISE THE DESCENT (the short-circuit above CANNOT cover this) ----------
    //
    // Once CF_RETENTION_SPAN_MAX binds, cfFloor becomes `tip - 150000` and rises by ONE
    // on every block-add. That defeats the memo above twice: `cfFloor <= clearMemNoopFloor`
    // is never true again, and freeing the single block that just dropped below the floor
    // sets clearMemNoopFloor = 0 anyway. Every block-add then pays a FULL O(resident)
    // descent to free ONE block. Measured on device: 77 ms/header, one core pegged, and
    // because the descent holds manager->lock it starves BRPeerManagerKeepAlive -- so the
    // residual re-request driver never runs, outstanding heights are never retried, the
    // scan frontier never advances, and the clamp keeps binding. Self-sustaining wedge.
    //
    // Deferring costs at most CLEAR_MEM_PRUNE_STRIDE extra resident blocks (~459 KB) and
    // is safe in BOTH directions: a lower resident floor makes MORE heights requestable,
    // never fewer. Guarded on cfFloor > 0 so a mode with no CF floor (cfFloor == 0) keeps
    // pruning on the old schedule instead of latching shut -- an unguarded compare would
    // make `0 < lastPruneFloor + STRIDE` true forever and leak the whole chain.
#ifndef PRUNE_STRIDE_UNFIXED   // host-KAT red arm compiles the amortisation OUT
    if (cfFloor > 0 && manager->lastPruneFloor != 0 &&
        cfFloor < manager->lastPruneFloor + CLEAR_MEM_PRUNE_STRIDE) return;
#endif

    // F1: from here on this function CAN raise the resident block floor, so drop the
    // memo. Moved below the short-circuit deliberately: a skipped call touches nothing,
    // and invalidating there would force a full O(chain) floor recompute on the next
    // reader — re-introducing on the read side exactly the per-block walk the
    // short-circuit just removed. (The memo key would catch a change anyway, but a
    // floor cache whose only defence is a derived key is one refactor away from being
    // stale, and a stale-HIGH floor would over-clamp getcfilters.)
    manager->floorMemoValid = 0;

    if (count >= CLEAR_MEM_BLOCKS_COUNT_TRIGGER) {
        // find the tail
        while (blockPtr && i++ <= (CLEAR_MEM_BLOCKS_COUNT_TRIGGER - CLEAR_MEM_BLOCKS_COUNT_TAIL_LEN))
            blockPtr = BRSetGet(manager->blocks, &blockPtr->prevBlock);

        if (blockPtr) {
            prevHash = blockPtr->prevBlock;
#ifdef CF_PRUNE_INSTRUMENT
            manager->pruneDescents++;
#endif

            // clear the tail
            while (blockPtr && !UInt256IsZero(prevHash)) {

                // get the block
                blockPtr = BRSetGet(manager->blocks, &prevHash);
#ifdef CF_PRUNE_INSTRUMENT
                manager->pruneSetGets++;
#endif
                if (!blockPtr) break;

                // get previous hash
                prevHash = blockPtr->prevBlock;

                // BIP 158: keep everything at/above the compact-filter frontier
                // so cfheaders can walk back to it. Heights descend as we walk,
                // so once we drop below cfFloor every remaining block is too —
                // but `continue` (not break) keeps the loop robust to any
                // non-monotonic ordering in the set.
                if (cfFloor > 0 && blockPtr->height >= cfFloor) continue;

                // remove the current block
                if (BRSetRemove(manager->blocks, blockPtr)) {
                    // DO NOT free a block manager->checkpoints also holds. BRPeerManagerNewEx adds
                    // the SAME BRMerkleBlock* to both sets (the BRSetAdd pair after
                    // BRMerkleBlockNew), but only manager->blocks governs its lifetime here.
                    //
                    // The comment above this function records the original assumption --
                    // "checkpoints will remain in the blocks-Set, until we are ahead of them" --
                    // true while pruning trailed the chain tip. It is FALSE under CF-era pruning:
                    // the floor is anchored to the compact-filter SCAN frontier, so once the scan
                    // advances past a checkpoint height that checkpoint block is pruned and freed,
                    // leaving manager->checkpoints holding a dangling pointer. The next relayed
                    // header then calls BRSetGet(manager->checkpoints, block) and _BRBlockHeightEq
                    // dereferences ->height on freed memory.
                    //
                    // ASan on-device 2026-08-06, full stack:
                    //   _peerThreadRoutine -> _BRPeerAcceptMessage -> _BRPeerAcceptHeadersMessage
                    //   -> _peerRelayedBlock -> _BRPeerManagerVerifyBlock (:2114) -> BRSetGet
                    //   -> _BRBlockHeightEq (:227)   heap-use-after-free
                    //
                    // POINTER IDENTITY, not BRSetGet equality: checkpoints is keyed by
                    // _BRBlockHeightEq, so a lookup can return a DIFFERENT block that merely shares
                    // this height. Only the very same object must be spared.
#ifdef CHECKPOINT_ALIAS_UNFIXED
                    // RED ARM ONLY (checkpoint_alias_uaf_kat) — never defined in a production
                    // build. The pre-fix shape: free unconditionally, leaving checkpoints dangling.
                    BRMerkleBlockFree(blockPtr);
#else
                    if (BRSetGet(manager->checkpoints, blockPtr) != blockPtr) {
                        // free the actual memory
                        BRMerkleBlockFree(blockPtr);
                    }
#endif
                } else {
                    // nothing to remove
                    break;
                }
            }

            size_t after = BRSetCount(manager->blocks);

            // We paid for a full descent at this floor. Record it whether or not anything
            // was freed: the cost we are amortising is the WALK, not the freeing. (The
            // clearMemNoopFloor memo below answers a different question -- "can any floor
            // <= F free anything" -- and is reset the moment a walk frees, which is exactly
            // why it cannot bound the clamped regime on its own.)
            manager->lastPruneFloor = cfFloor;

            if (after < count) {
                // Freed something: the floor moved, so any earlier no-op observation is
                // stale and the next call must walk again.
                manager->clearMemNoopFloor = 0;
                debug_log("[MEMORY]: Blocks reduced from %ld to %ld blocks\n", count, after);
            }
            else {
                // Full descent, nothing prunable at this floor. Remember it so the next
                // block-add costs one comparison instead of another full walk.
                manager->clearMemNoopFloor = cfFloor;
            }
        }
    }

    CF_PHASE_END(_phaseT0, "ClearMemory", "resident=%zu cfFloor=%u tip=%u",
                 BRSetCount(manager->blocks), cfFloor,
                 manager->lastBlock ? manager->lastBlock->height : 0);
}

#if DGB_HEADER_DIFF_CHECK >= 1
// The walk to the last block of the header's own algorithm may go this many blocks below the averaging window before
// the history counts as not resident; each step is one lookup. On mainnet every algorithm appears far more often (no
// gap above 30 blocks in the fixture ranges). An algorithm dormant for longer (testnet26 has gaps of thousands) is
// one whose next target the reference client has long since eased to powLimit or near it.
#define DIFF_V4_ALGO_WALK_MAX 1024

// One block of the history V4 reads below a header, walking down from its parent: a resident block that carries header
// fields, or a row of a verified checkpoint difficulty context (BRCheckPointContext; row 0 is the checkpoint's own
// header, row i the block i below it). A checkpoint stub (hash, height, time and target only, zero prevBlock) has no
// algorithm and no ancestors: the walk continues into its context if it has one, and ends there otherwise; so does a
// missing parent, unless the block itself is a checkpoint with a context (its real header replaced the stub).
typedef struct {
    const BRMerkleBlock *b;     // the resident block, or NULL while reading context rows
    size_t ctx, row;            // the context (index into manager->diffContexts) and row, when b is NULL
    uint32_t timestamp, target;
    int algo;                   // as the reference client's CBlockIndex::GetAlgo: an unknown algorithm reads as scrypt
} _BRDiffV4Step;

// the algorithm the reference client's CBlockIndex::GetAlgo gives a block of version `version`: an unknown one reads as
// scrypt
static int _BRPeerManagerResidentAlgo(uint32_t version)
{
    BRMerkleBlock b;

    b.version = version;
    int algo = BRMerkleBlockAlgo(&b);
    return (algo == BLOCK_ALGO_UNKNOWN) ? BLOCK_VERSION_SCRYPT : algo;
}

// the verified context ending at the checkpoint whose block hash is `hash`, or -1
static int _BRPeerManagerDiffV4ContextLocked(BRPeerManager *manager, UInt256 hash)
{
    for (size_t i = 0; i < manager->diffContextCount; i++) {
        if (UInt256Eq(manager->diffContextHashes[i], hash)) return (int)i;
    }

    return -1;
}

// positions *s at context `ctx`, row `row`; 0 if the context has no such row
static int _BRPeerManagerDiffV4ContextStepLocked(BRPeerManager *manager, size_t ctx, size_t row, _BRDiffV4Step *s)
{
    uint8_t hdr[80];

    if (! BRCheckPointContextRow(manager->diffContexts[ctx], row, hdr)) return 0;
    s->b = NULL;
    s->ctx = ctx;
    s->row = row;
    s->algo = _BRPeerManagerResidentAlgo(UInt32GetLE(&hdr[0]));
    s->timestamp = UInt32GetLE(&hdr[68]);
    s->target = UInt32GetLE(&hdr[72]);
    return 1;
}

// positions *s at the resident block `b`; 0 if the history ends there (a stub without a context)
static int _BRPeerManagerDiffV4StepAtLocked(BRPeerManager *manager, const BRMerkleBlock *b, _BRDiffV4Step *s)
{
    if (! b) return 0;

    if (UInt256IsZero(b->prevBlock)) {   // a checkpoint stub: its header is row 0 of its context
        int ctx = _BRPeerManagerDiffV4ContextLocked(manager, b->blockHash);

        return (ctx >= 0) ? _BRPeerManagerDiffV4ContextStepLocked(manager, (size_t)ctx, 0, s) : 0;
    }

    s->b = b;
    s->algo = _BRPeerManagerResidentAlgo(b->version);
    s->timestamp = b->timestamp;
    s->target = b->target;
    return 1;
}

// moves *s one block down; 0 if the history ends
static int _BRPeerManagerDiffV4StepDownLocked(BRPeerManager *manager, _BRDiffV4Step *s)
{
    if (! s->b) return _BRPeerManagerDiffV4ContextStepLocked(manager, s->ctx, s->row + 1, s);

    const BRMerkleBlock *parent = BRSetGet(manager->blocks, &s->b->prevBlock);

    if (parent) return _BRPeerManagerDiffV4StepAtLocked(manager, parent, s);

    // the parent is not resident: if this block is a checkpoint with a context, its parent is row 1
    int ctx = _BRPeerManagerDiffV4ContextLocked(manager, s->b->blockHash);

    return (ctx >= 0) ? _BRPeerManagerDiffV4ContextStepLocked(manager, (size_t)ctx, 1, s) : 0;
}

// The target the reference client's GetNextWorkRequired gives `block` on top of `prev` at a height MultiShield V4
// governs, computed from the resident ancestors (manager->blocks, walked by prevBlock from `prev`) and, below a
// checkpoint the chain starts at, that checkpoint's verified difficulty context.
// Returns 1 and writes *expected, or 0 if the ancestors the computation reads are not in hand: the averaging window
// with both median-time-past spans (NUM_ALGOS*averagingInterval + BR_DIFF_V4_MEDIAN_SPAN blocks ending at `prev`),
// and the last block of the header's algorithm within DIFF_V4_ALGO_WALK_MAX blocks below the window. A partial
// resident chain cannot tell "absent in the reference client" (where it falls back to the algorithm's initial
// target) from "not resident here", so neither is judged.
static int _BRPeerManagerDiffV4ExpectedLocked(BRPeerManager *manager, const BRMerkleBlock *block,
                                              const BRMerkleBlock *prev, uint32_t *expected)
{
    const BRDifficultyV4Params *p = &manager->params->diffV4;
    const uint32_t window = BR_DIFF_V4_NUM_ALGOS*p->averagingInterval;
    uint32_t lastTimes[BR_DIFF_V4_MEDIAN_SPAN], firstTimes[BR_DIFF_V4_MEDIAN_SPAN];
    int algo = BRMerkleBlockAlgo(block);

    // testnet-style rule: a block more than two target spacings after its parent may carry the minimum difficulty
    if (p->allowMinDifficultyBlocks && (int64_t)block->timestamp > (int64_t)prev->timestamp + 2*p->targetSpacing) {
        *expected = BRDifficultyV4PowLimitCompact(p);
        return 1;
    }

    // a header naming no algorithm: the reference client finds no block of it and returns powLimit, whatever the
    // history (its initial target for an algorithm it has no entry for)
    if (algo == BLOCK_ALGO_UNKNOWN) {
        *expected = BRDifficultyV4PowLimitCompact(p);
        return 1;
    }

    _BRDiffV4Step s;
    int have = _BRPeerManagerDiffV4StepAtLocked(manager, prev, &s), havePrevAlgo = 0;
    uint32_t distance = 0, prevAlgoDistance = 0, prevAlgoTarget = 0;

    // one walk down from the parent: the window's timestamps, and the first block of the header's algorithm
    for (distance = 0; have && distance < window + BR_DIFF_V4_MEDIAN_SPAN + DIFF_V4_ALGO_WALK_MAX; distance++) {
        if (distance < BR_DIFF_V4_MEDIAN_SPAN) lastTimes[distance] = s.timestamp;
        if (distance >= window && distance < window + BR_DIFF_V4_MEDIAN_SPAN)
            firstTimes[distance - window] = s.timestamp;

        if (! havePrevAlgo && s.algo == algo) {
            if (! p->allowMinDifficultyBlocks) havePrevAlgo = 1;
            else {
                // the reference client skips a minimum-difficulty block of the algorithm when the rule above is on
                _BRDiffV4Step parent = s;

                if (! _BRPeerManagerDiffV4StepDownLocked(manager, &parent)) break;   // cannot tell whether it is one
                if ((int64_t)s.timestamp <= (int64_t)parent.timestamp + 2*p->targetSpacing) havePrevAlgo = 1;
            }

            if (havePrevAlgo) {
                prevAlgoDistance = distance;
                prevAlgoTarget = s.target;
            }
        }

        if (havePrevAlgo && distance + 1 >= window + BR_DIFF_V4_MEDIAN_SPAN) break;   // everything read is in hand
        have = _BRPeerManagerDiffV4StepDownLocked(manager, &s);
    }

    if (! havePrevAlgo || ! have || distance + 1 < window + BR_DIFF_V4_MEDIAN_SPAN) return 0;
    *expected = BRDifficultyV4Target(p, lastTimes, firstTimes, prevAlgoTarget, prevAlgoDistance);
    return 1;
}

#if DGB_HEADER_DIFF_CHECK >= 2
// INT-2026-10-09-E. 1 if the history under `prev` that _BRPeerManagerDiffV4ExpectedLocked reads stops, within that
// walk's reach, at a parent that is not resident: the resident floor, below which this wallet dropped the headers it
// once held. 0 if it reaches a checkpoint (a stub, or a block whose verified context carries the history on), or runs
// past the reach (a header of an algorithm absent that long cannot be judged for another reason).
static int _BRPeerManagerDiffV4HistoryStopsAtFloorLocked(BRPeerManager *manager, const BRMerkleBlock *prev)
{
    const uint32_t reach = BR_DIFF_V4_NUM_ALGOS*manager->params->diffV4.averagingInterval + BR_DIFF_V4_MEDIAN_SPAN +
                           DIFF_V4_ALGO_WALK_MAX + 1;
    const BRMerkleBlock *b = prev;

    for (uint32_t i = 0; b && i < reach; i++) {
        if (UInt256IsZero(b->prevBlock)) return 0;   // a checkpoint stub: the chain starts at a checkpoint

        const BRMerkleBlock *parent = BRSetGet(manager->blocks, &b->prevBlock);

        if (! parent) return _BRPeerManagerDiffV4ContextLocked(manager, b->blockHash) < 0;   // the floor, unless a context
        b = parent;
    }

    return 0;
}
#endif
#endif

static int _BRPeerManagerVerifyBlock(BRPeerManager *manager, BRMerkleBlock *block, BRMerkleBlock *prev, BRPeer *peer)
{
    uint32_t transitionTime = 0;
    int r = 1, diffMatch = 0;
    
    // check if we hit a difficulty transition, and find previous transition time
    BRMerkleBlock *b = manager->lastBlock;
    UInt256 prevBlock;

    if (! b) {
        peer_log(peer, "missing previous difficulty tansition time, can't verify blockHash: %s",
                 u256hex(block->blockHash));
        r = 0;
    }
    else {
        transitionTime = b->timestamp;
        prevBlock = b->prevBlock;
    }

#if DGB_HEADER_POW_CHECK >= 1
    // verify the header names an algorithm the chain allows at its height (block->height was stamped from prev)
    if (r) {
        int algo = BRMerkleBlockAlgo(block);

        if (! BRChainParamsAlgoAllowed(manager->params, block->height, algo)) {
            peer_log(peer, "algo-by-height v=%08" PRIx32 " h=%" PRIu32 " algo=%s blockHash: %s", block->version,
                     block->height, BRMerkleBlockAlgoName(algo), u256hex(block->blockHash));
#if DGB_HEADER_POW_CHECK >= 2
            r = 0;
#endif
        }
    }
#endif

#if DGB_HEADER_DIFF_CHECK >= 1
    // verify the header carries exactly the target MultiShield V4 computes from its resident ancestors
    // (block->height was stamped from prev; V4 governs from the parent's height up)
    if (r && prev && prev->height != BLOCK_UNKNOWN_HEIGHT &&
        prev->height >= manager->params->diffV4.workComputationHeight) {
        uint32_t expected = 0;

        if (! _BRPeerManagerDiffV4ExpectedLocked(manager, block, prev, &expected)) {
            BRMerkleBlockDiffCountAdd(BR_DIFF_SKIP);
            peer_log(peer, "diff-skip h=%" PRIu32 " algo=%s blockHash: %s (ancestors not resident)", block->height,
                     BRMerkleBlockAlgoName(BRMerkleBlockAlgo(block)), u256hex(block->blockHash));
#if DGB_HEADER_DIFF_CHECK >= 2 && !defined(INT_2026_10_09_E_UNFIXED)
            // INT-2026-10-09-E. At level 2 a header off the main chain that cannot be judged because its history
            // stops at the resident floor is refused, and the peer treated as misbehaving, as for an off-target
            // header. The rest keep the skip:
            //   - a header that extends lastBlock: a chain that starts at a checkpoint without a context has no
            //     history for its first headers, and they are the only way forward;
            //   - a header off the main chain whose history reaches a checkpoint: the chain the wallet took first
            //     there may not be the real one, so the real one must still be able to grow beside it and win;
            //   - a header we already hold: it adds nothing and goes on to the existing-block path.
            // A reorg near the tip is judged (its ancestors are resident), so it never reaches this branch.
            if (! UInt256Eq(block->prevBlock, b->blockHash) && ! BRSetContains(manager->blocks, block) &&
                _BRPeerManagerDiffV4HistoryStopsAtFloorLocked(manager, prev)) {
                peer_log(peer, "diff-unjudged-fork h=%" PRIu32 " algo=%s blockHash: %s (does not extend the tip at "
                         "%" PRIu32 ", history stops at the resident floor; refused)", block->height,
                         BRMerkleBlockAlgoName(BRMerkleBlockAlgo(block)), u256hex(block->blockHash), b->height);
                r = 0;
            }
#endif
        }
        else if (block->target != expected) {
            BRMerkleBlockDiffCountAdd(BR_DIFF_MISMATCH);
            peer_log(peer, "diff-mismatch v=%08" PRIx32 " h=%" PRIu32 " algo=%s bits=%08" PRIx32 " expected=%08" PRIx32
                     " blockHash: %s", block->version, block->height, BRMerkleBlockAlgoName(BRMerkleBlockAlgo(block)),
                     block->target, expected, u256hex(block->blockHash));
#if DGB_HEADER_DIFF_CHECK >= 2
            r = 0;
#endif
        }
        else {
            BRMerkleBlockDiffCountAdd(BR_DIFF_MATCH);
            diffMatch = 1;
        }
    }
#endif

    // verify block difficulty
    if (r && ! manager->params->verifyDifficulty(block, prev, transitionTime)) {
        peer_log(peer, "relayed block with invalid difficulty target %x, blockHash: %s", block->target,
                 u256hex(block->blockHash));
        r = 0;
    }
    
    if (r) {
        BRMerkleBlock *checkpoint = BRSetGet(manager->checkpoints, block);

        // verify blockchain checkpoints
        if (checkpoint && ! BRMerkleBlockEq(block, checkpoint)) {
            peer_log(peer, "relayed a block that differs from the checkpoint at height %"PRIu32", blockHash: %s, "
                     "expected: %s", block->height, u256hex(block->blockHash), u256hex(checkpoint->blockHash));
            r = 0;
        }

#if DGB_HEADER_DIFF_CHECK >= 1 && !defined(JUDGED_CONFIRMATION_UNFIXED)
        // Whether the wallet can vouch for this header's difficulty (BRMerkleBlock.unjudged): a header at a checkpoint
        // is the checkpoint; any other is vouched for only if its target was judged and matched, against a history
        // that was itself vouched for -- its parent is (a checkpoint, a judged header, or one the chain started from).
        // A verdict read off unjudged headers proves nothing: they set the history it was computed from.
        block->unjudged = (checkpoint || (diffMatch && prev && ! prev->unjudged)) ? 0 : 1;
#endif
    }
    (void)diffMatch;

    return r;
}

#if DGB_HEADER_DIFF_CHECK >= 1 && !defined(JUDGED_CONFIRMATION_UNFIXED)
// the height of the highest checkpoint at or below `height`, or 0
static uint32_t _BRPeerManagerCheckpointAtOrBelow(BRPeerManager *manager, uint32_t height)
{
    uint32_t h = 0;

    for (size_t i = 0; i < manager->params->checkpointsCount; i++) {
        if (manager->params->checkpoints[i].height <= height && manager->params->checkpoints[i].height > h)
            h = manager->params->checkpoints[i].height;
    }

    return h;
}
#endif

// 1 if a wallet transaction may be confirmed into `b`, a block on the chain ending at a tip of height `tipHeight`:
// its header was judged against history the wallet vouches for, or a checkpoint at or below the tip pins it (the
// chain reached that checkpoint, so every block under it is the real one). A block above a checkpoint without a
// difficulty context is neither until the chain reaches the next checkpoint: a confirmation there would rest on
// headers nobody judged. A network that ships no checkpoint context (testnet26) has nothing to judge its first
// headers by and keeps confirming as before. Caller holds manager->lock.
static int _BRPeerManagerConfirmableLocked(BRPeerManager *manager, const BRMerkleBlock *b, uint32_t tipHeight)
{
#if DGB_HEADER_DIFF_CHECK >= 1 && !defined(JUDGED_CONFIRMATION_UNFIXED)
    if (manager->params->checkpointContextsCount == 0 || ! b->unjudged) return 1;
    return b->height <= _BRPeerManagerCheckpointAtOrBelow(manager, tipHeight);
#else
    (void)manager; (void)b; (void)tipHeight;
    return 1;
#endif
}

// 1 if a confirmation at `height` may be taken from outside the peer-to-peer path (a server reported it): the height is
// on the wallet's chain, at or below its tip, and that block is confirmable by the rule above -- its header was judged,
// or a checkpoint at or below the tip pins it. A height above the tip, a block the wallet holds unjudged, and a height
// below the headers it holds that no checkpoint pins all answer 0, and the transaction stays unconfirmed (N1/K4).
int BRPeerManagerHeightConfirmable(BRPeerManager *manager, uint32_t height)
{
    int r = 0;

    assert(manager != NULL);
    if (height == 0 || height >= TX_UNCONFIRMED) return 0;
#ifdef SERVER_HEIGHT_UNFIXED
    return 1;   // the comparison arm: any height a server names counts (4.1.1 behaviour)
#endif
    MGR_LOCK(manager);

    const BRMerkleBlock *tip = manager->lastBlock, *b = tip;

    if (tip && height <= tip->height) {
        // walk the chain down from the tip; it ends at a checkpoint stub (zero prevBlock) or the oldest header held
        while (b && b->height > height) {
            b = UInt256IsZero(b->prevBlock) ? NULL : BRSetGet(manager->blocks, &b->prevBlock);
        }

#if DGB_HEADER_DIFF_CHECK >= 1 && !defined(JUDGED_CONFIRMATION_UNFIXED)
        if (b && b->height == height) r = _BRPeerManagerConfirmableLocked(manager, b, tip->height);
        else r = (height <= _BRPeerManagerCheckpointAtOrBelow(manager, tip->height));   // below the headers held
#else
        r = 1;
#endif
    }

    MGR_UNLOCK(manager);
    return r;
}

// Holds the wallet transactions `txHashes` found in `b`, a main-chain block not yet confirmable, until the chain pins
// it (CONFIRM_HELD_MAX). Returns 0, holding none of them, if they do not all fit. Caller holds manager->lock.
static int _BRPeerManagerHoldConfirmLocked(BRPeerManager *manager, const UInt256 txHashes[], size_t txCount,
                                           const BRMerkleBlock *b)
{
    size_t fresh = 0;

    for (size_t i = 0; i < txCount; i++) {
        int known = 0;

        for (size_t j = 0; ! known && j < manager->confirmHeldCount; j++) {
            known = UInt256Eq(manager->confirmHeld[j].txHash, txHashes[i]) &&
                    UInt256Eq(manager->confirmHeld[j].blockHash, b->blockHash);
        }
        if (! known) fresh++;
    }

    if (fresh > CONFIRM_HELD_MAX - manager->confirmHeldCount) return 0;

    for (size_t i = 0; i < txCount; i++) {
        int known = 0;

        for (size_t j = 0; ! known && j < manager->confirmHeldCount; j++) {
            known = UInt256Eq(manager->confirmHeld[j].txHash, txHashes[i]) &&
                    UInt256Eq(manager->confirmHeld[j].blockHash, b->blockHash);
        }
        if (known) continue;
        manager->confirmHeld[manager->confirmHeldCount++] =
            (BRConfirmHeld) { txHashes[i], b->blockHash, b->height, b->timestamp };
    }

    return 1;
}

// Confirms each held transaction whose block the chain now pins, at that block's height, if the block is still on the
// main chain; forgets one whose height the chain pins with another block. The rest keep waiting. Caller holds
// manager->lock.
static void _BRPeerManagerPersistCFLedgerLocked(BRPeerManager *manager);

static void _BRPeerManagerReleaseHeldLocked(BRPeerManager *manager)
{
    if (manager->confirmHeldCount == 0 || ! manager->lastBlock) return;

    uint32_t tip = manager->lastBlock->height;
    size_t count0 = manager->confirmHeldCount;

    for (size_t i = manager->confirmHeldCount; i > 0; i--) {
        BRConfirmHeld e = manager->confirmHeld[i - 1];
        BRMerkleBlock *b = BRSetGet(manager->blocks, &e.blockHash);
        int onMain = b && e.height <= tip &&
                     UInt256Eq(_BRPeerManagerMainHashAtHeightLocked(manager, e.height), e.blockHash);
        int pinned = e.height <= tip && _BRPeerManagerConfirmableLocked(manager, &(BRMerkleBlock) {
                         .height = e.height, .unjudged = 1 }, tip);

#if !defined(JUDGED_CONFIRMATION_HOLD_UNFIXED)
        // A block no longer resident cannot be placed on or off the chain (memory clearing keeps held blocks; see
        // _BRPeerManagerClearMemory): it keeps waiting rather than be dropped, and the stored ledger still has its
        // height to scan, so a restart settles it.
        if (! b) continue;
#endif
        if (onMain ? ! _BRPeerManagerConfirmableLocked(manager, b, tip) : ! pinned) continue;   // still waiting

        manager->confirmHeld[i - 1] = manager->confirmHeld[--manager->confirmHeldCount];
        if (onMain) {
            _peer_log("confirm-released h=%" PRIu32 " (the chain reached the checkpoint that pins its block)\n", e.height);
            _BRPeerManagerUpdateTx(manager, &e.txHash, 1, e.height, e.timestamp);
        }
        else {
            _peer_log("confirm-dropped h=%" PRIu32 " (its block is not the one the chain holds there)\n", e.height);
        }
    }

    // the stored ledger had the settled heights still to scan; store it as it now is
    if (manager->confirmHeldCount != count0) _BRPeerManagerPersistCFLedgerLocked(manager);
}

// Serialize a set of saved blocks into the flat persistence buffer WHILE THE
// CALLER HOLDS manager->lock. Format (unchanged — the Kotlin onSaveBlocks parser
// relies on it): [u32 count][ per block: u32 serLen, u32 height, serLen bytes ].
// Doing this here, before the lock is released, is what closes the lock-release-
// then-use UAF: a concurrent reorg (BRSetRemove + BRMerkleBlockFree) cannot free
// a block mid-serialize because we still hold the lock, so no manager-owned block
// pointer is dereferenced after the unlock — only the returned flat bytes cross
// the JNI boundary. malloc'd (NOT a VLA: worst case ~24KB of headers, up to
// ~219KB one-time for legacy full merkleblocks); caller frees after the callback.
// Returns NULL (and *outLen = 0) on empty input or alloc failure.
static uint8_t *_serializeSavedBlocks(BRMerkleBlock *blocks[], size_t count, size_t *outLen)
{
    *outLen = 0;
    if (count == 0 || ! blocks) return NULL;

    size_t totalSize = 4; // leading u32 block count
    size_t *sizes = malloc(count * sizeof(size_t));
    if (! sizes) return NULL;
    for (size_t i = 0; i < count; i++) {
        sizes[i] = BRMerkleBlockSerialize(blocks[i], NULL, 0);
        totalSize += 4 + 4 + sizes[i]; // serLen + height + data
    }

    uint8_t *buf = malloc(totalSize);
    if (! buf) { free(sizes); return NULL; }

    size_t pos = 0;
    UInt32SetLE(&buf[pos], (uint32_t)count); pos += 4;
    for (size_t i = 0; i < count; i++) {
        UInt32SetLE(&buf[pos], (uint32_t)sizes[i]); pos += 4;
        UInt32SetLE(&buf[pos], blocks[i]->height);  pos += 4;
        BRMerkleBlockSerialize(blocks[i], &buf[pos], sizes[i]);
        pos += sizes[i];
    }
    free(sizes);
    *outLen = pos;
    return buf;
}

// The scan ledger as it may be stored. A height whose block holds a confirmation still waiting for its checkpoint
// (CONFIRM_HELD_MAX) is complete only in memory: the wait list is not stored, so the stored ledger is rewound to the
// lowest such height and a restart (or a recreate) scans from there again, where the block is fetched and held, or
// confirmed, afresh. Writes like BRCFScanLedgerSerialize. Caller holds manager->lock.
static size_t _BRPeerManagerSerializeLedgerLocked(BRPeerManager *manager, uint8_t *buf, size_t bufLen)
{
#if !defined(JUDGED_CONFIRMATION_HOLD_UNFIXED)
    if (manager->confirmHeldCount > 0) {
        uint32_t lowest = manager->confirmHeld[0].height;
        BRCFScanLedger *copy = malloc(sizeof(*copy));

        for (size_t i = 1; i < manager->confirmHeldCount; i++)
            if (manager->confirmHeld[i].height < lowest) lowest = manager->confirmHeld[i].height;
        if (! copy) return 0;
        memcpy(copy, &manager->cfLedger, sizeof(*copy));
        BRCFScanLedgerRewindTo(copy, lowest);   // only scalars and the hole arrays change; nothing it points to
        size_t n = BRCFScanLedgerSerialize(copy, buf, bufLen);
        free(copy);
        return n;
    }
#endif
    return BRCFScanLedgerSerialize(&manager->cfLedger, buf, bufLen);
}

// Caller holds manager->lock. The callback copies the bytes before returning.
static void _BRPeerManagerPersistCFLedgerLocked(BRPeerManager *manager)
{
    if (!manager->saveCFLedger) return;
    size_t ledgerLen = _BRPeerManagerSerializeLedgerLocked(manager, NULL, 0);
    uint8_t *ledgerBuf = (ledgerLen > 0) ? malloc(ledgerLen) : NULL;
    if (!ledgerBuf) return;
    size_t wrote = _BRPeerManagerSerializeLedgerLocked(manager, ledgerBuf, ledgerLen);
    if (wrote == ledgerLen) {
        manager->saveCFLedger(manager->saveCFLedgerInfo, ledgerBuf, ledgerLen);
    }
    free(ledgerBuf);
}

// ---- CF full-block solicitation table (C1 request-gate) --------------------
// Contract and rationale: see BRCFSolicitedBlock at the top of this file. All three
// require manager->lock.

// Records that WE dispatched getdata for `blockHash` (resolved at `height`) because a
// cfilter that verified against the committed cfheader chain matched the wallet.
static void _BRPeerManagerRecordSolicitedBlockLocked(BRPeerManager *manager, UInt256 blockHash, uint32_t height)
{
    size_t slot = SIZE_MAX, oldest = 0;

    for (size_t i = 0; i < CF_SOLICITED_BLOCKS_MAX; i++) {
        if (manager->cfSolicitedBlocks[i].used &&
            UInt256Eq(manager->cfSolicitedBlocks[i].blockHash, blockHash)) { // re-request of the same block
            manager->cfSolicitedBlocks[i].height = height;
            manager->cfSolicitedBlocks[i].seq    = ++manager->cfSolicitedSeq;
            return;
        }

        if (slot == SIZE_MAX && ! manager->cfSolicitedBlocks[i].used) slot = i;
        if (manager->cfSolicitedBlocks[i].seq < manager->cfSolicitedBlocks[oldest].seq) oldest = i;
    }

    if (slot == SIZE_MAX) { // table full: evict the oldest in-flight solicitation
        slot = oldest;
        _peer_log("cf-ledger: solicited-block table full (%d) — evicting the getdata for height %u; "
                  "that height stays outstanding and is re-requested\n",
                  CF_SOLICITED_BLOCKS_MAX, manager->cfSolicitedBlocks[slot].height);
    }

    manager->cfSolicitedBlocks[slot].blockHash = blockHash;
    manager->cfSolicitedBlocks[slot].height    = height;
    manager->cfSolicitedBlocks[slot].seq       = ++manager->cfSolicitedSeq;
    manager->cfSolicitedBlocks[slot].used      = 1;
}

// Returns the table index of an OUTSTANDING solicitation for exactly this (blockHash, height)
// pair, or -1. Deliberately does NOT consume: a forged/stripped delivery must not be able to
// burn the solicitation and lock the honest block out of completing the height.
static int _BRPeerManagerFindSolicitedBlockLocked(BRPeerManager *manager, UInt256 blockHash, uint32_t height)
{
    for (size_t i = 0; i < CF_SOLICITED_BLOCKS_MAX; i++) {
        if (manager->cfSolicitedBlocks[i].used &&
            manager->cfSolicitedBlocks[i].height == height &&
            UInt256Eq(manager->cfSolicitedBlocks[i].blockHash, blockHash)) return (int)i;
    }

    return -1;
}

// Drops every recorded solicitation. Called wherever the scan they belong to goes away.
static void _BRPeerManagerClearSolicitedBlocksLocked(BRPeerManager *manager)
{
    memset(manager->cfSolicitedBlocks, 0, sizeof(manager->cfSolicitedBlocks));
    manager->cfSolicitedSeq = 0;
}

// ---- PARENTLESS-HEADER ("orphan") SET DISCIPLINE ---------------------------
// The set of headers whose parent is not yet in our chain has a fixed upper limit, its byte
// total always equals what is resident, and every header that leaves the set has exactly one
// owner afterwards: the chain it connected to, or nobody (it is freed unless the checkpoint
// array still references that exact object). See ORPHAN_SET_* in BRPeerManager.h.

// Resident byte cost of a header, for the orphan-set byte bound.
static size_t _BRMerkleBlockResidentBytes(const BRMerkleBlock *b)
{
    return sizeof(*b) + b->hashesCount*sizeof(UInt256) + b->flagsLen;
}

// A parentless header is worth storing only if it could plausibly connect near the tip:
// not more than a week behind (it cannot belong to a near-tip reorg) and not stamped past
// the network's clock-drift tolerance (consensus would reject it anyway).
static int _BRPeerManagerOrphanIsPlausible(const BRMerkleBlock *block, time_t now)
{
    if ((time_t)block->timestamp + 7*24*60*60 < now) return 0;
    if ((time_t)block->timestamp > now + BLOCK_MAX_TIME_DRIFT) return 0;
    return 1;
}

// Account for a header that has just left manager->orphans, by ANY route: connected to the
// chain, displaced by an insert sharing its parent, evicted by the limit, or removed because
// the same object is also resident in manager->blocks. Keeps orphanBytes equal to the resident
// sum, and clears lastOrphan if it named this object, so neither outlives the header's
// membership of the set. Does not free: the caller decides who owns the header next.
// Caller holds manager->lock.
static void _BRPeerManagerOrphanLeftSetLocked(BRPeerManager *manager, const BRMerkleBlock *orphan)
{
    size_t b = _BRMerkleBlockResidentBytes(orphan);

    manager->orphanBytes = (manager->orphanBytes > b) ? manager->orphanBytes - b : 0;
    if (manager->lastOrphan == orphan) manager->lastOrphan = NULL;
}

// Give up ownership of a header that has left manager->orphans and is not going anywhere
// else -- displaced by an insert sharing its parent, or evicted by the limit. Same alias
// discipline the main block set uses: it is freed UNLESS the checkpoint set still references
// this exact pointer, in which case that set stays its one owner. An orphan is never a
// checkpoint in practice; the guard is the same defence-in-depth the prune path keeps.
static void _BRPeerManagerReclaimOrphanLocked(BRPeerManager *manager, BRMerkleBlock *orphan)
{
    _BRPeerManagerOrphanLeftSetLocked(manager, orphan);
    if (BRSetGet(manager->checkpoints, orphan) != orphan) BRMerkleBlockFree(orphan);
}

// qsort comparator: order headers oldest (lowest timestamp) first.
static int _orphanTimestampAsc(const void *a, const void *b)
{
    uint32_t ta = (*(const BRMerkleBlock *const *)a)->timestamp;
    uint32_t tb = (*(const BRMerkleBlock *const *)b)->timestamp;
    return (ta < tb) ? -1 : (ta > tb) ? 1 : 0;
}

// Bring the orphan set back under both limits by evicting the oldest headers, oldest first,
// down to a low-water mark of 3/4 of each limit, so the next pass is about limit/4 inserts
// away and the cost per stored header stays small (the same amortisation
// _BRPeerManagerClearMemory uses for the main block set). Works from a fixed scratch array
// and allocates nothing, so the limit holds whatever the state of the heap. A set larger than
// the scratch array (possible only for what a resume left resident) is brought down over
// several passes. Never evicts `keep` (the just-stored header). Caller holds manager->lock.
// noinline: the scratch array stays out of _peerRelayedBlockOnce's own frame, which runs on
// the peer thread's stack once per relayed header (see the sizing note at ORPHAN_SET_COUNT_MAX).
__attribute__((noinline))
static void _BRPeerManagerEvictOrphansLocked(BRPeerManager *manager, const BRMerkleBlock *keep)
{
    const size_t countLow = (ORPHAN_SET_COUNT_MAX * 3) / 4;
    const size_t bytesLow = (ORPHAN_SET_BYTES_MAX / 4) * 3;
    BRMerkleBlock *all[ORPHAN_SET_COUNT_MAX + 1];

    while (BRSetCount(manager->orphans) > countLow || manager->orphanBytes > bytesLow) {
        size_t got = BRSetAll(manager->orphans, (void **)all, sizeof(all)/sizeof(*all)), evicted = 0;

        qsort(all, got, sizeof(*all), _orphanTimestampAsc);

        for (size_t i = 0; i < got &&
             (BRSetCount(manager->orphans) > countLow || manager->orphanBytes > bytesLow); i++) {
            if (all[i] == keep) continue;   // never evict the header we just stored
            BRSetRemove(manager->orphans, all[i]);
            _BRPeerManagerReclaimOrphanLocked(manager, all[i]);
            evicted++;
        }

        if (! evicted) break;   // only `keep` is left to consider
    }
}

// Store a parentless header, keeping the set within its COUNT and BYTES limits with
// oldest-first eviction, and giving every header the store displaces or evicts its one owner.
// Ownership of `block` passes to the set. Caller holds manager->lock.
static void _BRPeerManagerStoreOrphanLocked(BRPeerManager *manager, BRMerkleBlock *block)
{
#if defined(ORPHAN_SET_LIMITS_UNFIXED) && ORPHAN_SET_LIMITS_UNFIXED
    // Reference arm for orphan_set_limits_kat only; never defined in a production build.
    // The earlier store: a plain insert.
    BRSetAdd(manager->orphans, block);
    manager->lastOrphan = block;
#else
    BRMerkleBlock *displaced = BRSetAdd(manager->orphans, block);

    if (displaced != block) {   // (the same object stored again changes nothing)
        manager->orphanBytes += _BRMerkleBlockResidentBytes(block);
        if (displaced) _BRPeerManagerReclaimOrphanLocked(manager, displaced);   // it shared this parent
    }

    manager->lastOrphan = block;

    if (BRSetCount(manager->orphans) > ORPHAN_SET_COUNT_MAX ||
        manager->orphanBytes > ORPHAN_SET_BYTES_MAX) {
        _BRPeerManagerEvictOrphansLocked(manager, block);
    }
#endif
}

// Decide whether an orphan re-anchor getheaders should go to `peer` now. The request is made
// once per chain of parentless headers (the lastOrphan/prevBlock link identifies a chain) and
// at most once per ORPHAN_REANCHOR_MIN_INTERVAL_SECS per peer. A chain counts as asked-for
// only when a request was really authorized for it, so a chain whose first member arrived
// inside the peer's interval is asked for by a later member, and one peer is always enough
// to make progress. A clock that has stepped backwards counts as an elapsed interval. Stamps
// the per-peer clock and counts the request when it authorizes one. Caller holds
// manager->lock.
static int _BRPeerManagerShouldReanchorForOrphanLocked(BRPeerManager *manager, BRPeer *peer,
                                                       const BRMerkleBlock *orphan, time_t now)
{
    int sameChain = (manager->lastOrphan &&
                     UInt256Eq(manager->lastOrphan->blockHash, orphan->prevBlock));

#if defined(ORPHAN_SET_LIMITS_UNFIXED) && ORPHAN_SET_LIMITS_UNFIXED
    // Reference arm for orphan_set_limits_kat only: the earlier rule, the chain link alone.
    (void)peer; (void)now;
    if (sameChain) return 0;
    manager->orphanReanchorRequests++;
    return 1;
#else
    if (sameChain && manager->orphanChainAsked) return 0;   // this chain has had its request
    if (! sameChain) manager->orphanChainAsked = 0;         // a new chain starts un-asked

    UInt128  addr = peer ? peer->address : UINT128_ZERO;
    uint16_t port = peer ? peer->port : 0;

    int match = -1, lru = 0;
    for (int i = 0; i < PEER_MAX_CONNECTIONS; i++) {
        if (manager->orphanReanchorClocks[i].last != 0 &&
            UInt128Eq(manager->orphanReanchorClocks[i].addr, addr) &&
            manager->orphanReanchorClocks[i].port == port) { match = i; break; }
        if (manager->orphanReanchorClocks[i].last < manager->orphanReanchorClocks[lru].last) lru = i;
    }

    if (match >= 0) {
        time_t last = manager->orphanReanchorClocks[match].last;

        if (now >= last && now - last < ORPHAN_REANCHOR_MIN_INTERVAL_SECS)
            return 0;   // inside this peer's interval; a later member of the chain asks
        manager->orphanReanchorClocks[match].last = now;
    }
    else {   // first request from this peer (or its slot was reused): take the least recent slot
        manager->orphanReanchorClocks[lru].addr = addr;
        manager->orphanReanchorClocks[lru].port = port;
        manager->orphanReanchorClocks[lru].last = now;
    }

    manager->orphanChainAsked = 1;
    manager->orphanReanchorRequests++;
    return 1;
#endif
}

static BRMerkleBlock *_peerRelayedBlockOnce(void *info, BRMerkleBlock *block);

// A relayed header, and then every held header it connects, one pass each. The connect step
// is a loop, not a nested call: the next pass starts exactly where the nested one used to --
// after the unlock, the save callback and the status callback of the pass before it -- and
// costs no more stack than the first, so the size of the parentless-header set is a memory
// bound only (see ORPHAN_SET_COUNT_MAX).
static void _peerRelayedBlock(void *info, BRMerkleBlock *block)
{
    while (block) block = _peerRelayedBlockOnce(info, block);
}

// One pass of the relayed-header path for `block`. Returns the held header that `block`
// connected (taken out of manager->orphans by this pass and owned by the caller from here),
// or NULL. _peerRelayedBlock runs these passes in a loop, so a chain of held headers connects
// on a fixed stack however long it is.
static BRMerkleBlock *_peerRelayedBlockOnce(void *info, BRMerkleBlock *block)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    size_t txCount = BRMerkleBlockTxHashes(block, NULL, 0);
    UInt256 _txHashes[BR_VLA_LEN((sizeof(UInt256)*txCount <= 0x1000) ? txCount : 0)],
            *txHashes = (sizeof(UInt256)*txCount <= 0x1000) ? _txHashes : malloc(txCount*sizeof(*txHashes));
    size_t i, saveCount = 0;
    BRMerkleBlock orphan, *b, *b2, *prev, *next = NULL;
    uint32_t txTime = 0;
    
    assert(txHashes != NULL);
    txCount = BRMerkleBlockTxHashes(block, txHashes, txCount);
    
    MGR_LOCK(manager);
    prev = BRSetGet(manager->blocks, &block->prevBlock);

    if (prev) {
        txTime = block->timestamp/2 + prev->timestamp/2;
        block->height = prev->height + 1;
    }
    
    // Bloom filter false-positive-rate tracking (fpCount/averageTxPerBlock/fpRate)
    // removed along with the bloom filter fields themselves. `i` stays declared
    // above; it is reused by the save-blocks loop further down in this function.

    // ignore block headers that are newer than one week before earliestKeyTime (it's a header if it has 0 totalTx)
    if (manager->syncMode != BR_SYNC_MODE_COMPACT_FILTERS_ONLY &&
        block->totalTx == 0 && block->timestamp + 7*24*60*60 > manager->earliestKeyTime + 2*60*60) {
        BRMerkleBlockFree(block);
        block = NULL;
    }
    // Bloom bailout branch removed (CF-only: compact-only keeps bloomFilter==NULL
    // by design, so `manager->syncMode != COMPACT_FILTERS_ONLY && bloomFilter==NULL`
    // never fires in this mode; it guarded a bloom-mode-only re-request path).
    else if (! prev) { // block is an orphan
        peer_log(peer, "relayed orphan block %s, previous %s, last block is %s, height %"PRIu32,
                 log_u256_hex_encode(block->blockHash), log_u256_hex_encode(block->prevBlock), log_u256_hex_encode(manager->lastBlock->blockHash),
                 manager->lastBlock->height);
        
        time_t nowT = time(NULL);
        if (! _BRPeerManagerOrphanIsPlausible(block, nowT)) { // cannot connect near the tip
            BRMerkleBlockFree(block);
            block = NULL;
        }
        else {
            // Re-anchor to recover from a stale/minority (orphaned) tip. An orphan
            // whose parent isn't in our chain means our tip may be on a fork the
            // network abandoned; the connecting header sits BELOW the fork point, so
            // re-request with the FULL exponential block locators (which include shared
            // ancestors below the fork). A correct peer answers with the connecting
            // header, the stored orphans cascade-connect, and the reorg promotes the
            // main chain.
            //
            // This was previously gated on `lastBlock->height >= BRPeerLastBlock(peer)`,
            // which is FALSE exactly when we're BEHIND — i.e. the reorg case — so a
            // wallet stranded on an orphaned tip while behind the network NEVER
            // re-anchored and wedged forever (the CF-only forward-only getheaders
            // continuation in BRPeer.c only ever walks toward the tip, never back to the
            // fork). The bloom path used to self-heal forks via its inv/getblocks/
            // merkleblock machinery, excised in v4.0.0 — this restores the equivalent
            // for CF-only. Use getheaders, not the dead getblocks/inv detour — CF-only
            // pulls plain headers (mirrors the sync-start path above).
            //
            // The request is spaced two ways (see
            // _BRPeerManagerShouldReanchorForOrphanLocked): once per chain of orphans (the
            // lastOrphan/prevBlock link), and at most once per minimum interval per peer,
            // since each request builds the full block locators under the lock.
            if (_BRPeerManagerShouldReanchorForOrphanLocked(manager, peer, block, nowT)) {
                UInt256 locators[BR_VLA_LEN(_BRPeerManagerBlockLocators(manager, NULL, 0))];
                size_t locatorsCount = _BRPeerManagerBlockLocators(manager, locators,
                                                                   sizeof(locators)/sizeof(*locators));

                peer_log(peer, "orphan re-anchor: getheaders with %zu locators (walk back to reorg)", locatorsCount);
                BRPeerSendGetheaders(peer, locators, locatorsCount, UINT256_ZERO);
            }

            // Store within the set's fixed upper limit; a header the insert displaces (one
            // sharing this parent) or the limit evicts (oldest first) gets its one owner.
            _BRPeerManagerStoreOrphanLocked(manager, block);
        }
    }
    else if (! _BRPeerManagerVerifyBlock(manager, block, prev, peer)) { // block is invalid
        peer_log(peer, "relayed invalid block");
        BRPeerDisconnectTag tag = BR_DISC_TAG_MISBEHAVIN;
#if DGB_HEADER_POW_CHECK >= 2
        // a header refused because its algorithm is not allowed at its height closes with its own tag
        if (! BRChainParamsAlgoAllowed(manager->params, block->height, BRMerkleBlockAlgo(block)))
            tag = BR_DISC_TAG_HEADER_POW;
#endif
        BRMerkleBlockFree(block);
        block = NULL;
        _BRPeerManagerPeerMisbehavinTagged(manager, peer, tag);
    }
    else if (UInt256Eq(block->prevBlock, manager->lastBlock->blockHash)) { // new block extends main chain
        if ((block->height % 500) == 0 || txCount > 0 || block->height >= BRPeerLastBlock(peer)) {
            peer_log(peer, "adding block #%"PRIu32, block->height);
        }
        
        _BRPeerManagerInstallSavedBlock(manager, block);
        manager->lastBlock = block;
        BRWalletSetBlockHeight(manager->wallet, block->height);   // the verified tip, never the estimate
        if (BRSetGet(manager->checkpoints, block)) _BRPeerManagerReleaseHeldLocked(manager);   // the chain is pinned here

        // Paced-convoy: lastBlock just advanced, so the header window changed —
        // recompute it once and re-push the verdict to every connected peer
        // before anything else this pass reads it. (KeepAlive re-pushes on its
        // own ~10 s tick as the backstop for every other lastBlock mutation.)
        _BRPeerManagerPushConvoyHdrGate(manager);

        // Kick cfheaders driver — on fresh-boot the autoFetchCFiltersStart
        // height may sit above the checkpoint, so OnFilterCapablePeerConnected
        // saw tip<start and bailed. Each block that advances lastBlock gives
        // the driver another chance; it self-no-ops once caught up.
        // isConvoyAdvance=1: this kick races the tip alongside header sync, so it
        // is exactly what the convoy paces.
        if (manager->autoFetchCFiltersEnabled &&
            manager->syncMode != BR_SYNC_MODE_BLOOM_ONLY) {
            BRPeer *fp = _BRPeerManagerAnyFilterCapablePeer(manager);
            if (fp) _BRPeerManagerRequestNextCFHeaders(manager, fp, /*isConvoyAdvance=*/1);
        }

        // clear some memory
        _BRPeerManagerClearMemory(manager);
        
        if (txCount > 0 && _BRPeerManagerConfirmableLocked(manager, block, block->height))
            _BRPeerManagerUpdateTx(manager, txHashes, txCount, block->height, txTime);
        if (manager->downloadPeer) BRPeerSetCurrentBlockHeight(manager->downloadPeer, block->height);
            
        if (block->height < manager->estimatedHeight && peer == manager->downloadPeer) {
            BRPeerScheduleDisconnectTagged(peer, PROTOCOL_TIMEOUT, BR_DISC_TAG_SYNC); // reschedule sync timeout
            manager->connectFailureCount = 0; // reset failure count once we know our initial request didn't timeout
        }
        
        if ((block->height % SAVE_BLOCK_INTERVAL) == 0)
            saveCount = SAVE_BLOCK_COUNT; // save transition block immediately
        
        if (block->height == manager->estimatedHeight) { // chain download is complete
            saveCount = SAVE_BLOCK_COUNT;
            _BRPeerManagerLoadMempools(manager);
        }
    }
    else if (BRSetContains(manager->blocks, block)) { // we already have the block (or at least the header)
        if ((block->height % 500) == 0 || txCount > 0 || block->height >= BRPeerLastBlock(peer)) {
            peer_log(peer, "relayed existing block #%"PRIu32, block->height);
        }
        
        // ---- SKIP THE MAIN-CHAIN DESCENT WHEN ITS ANSWER IS UNUSED ------------------
        //
        // The descent below walks prevBlock from the tip down to block->height purely to
        // answer "is `block` on the main chain?". That answer is consumed ONLY by the two
        // statements in the `if` beneath it, and each of those is ITSELF conditional:
        // stamping tx heights needs txCount > 0, and re-pointing lastBlock needs
        // block->height == lastBlock->height. When neither holds the entire walk is dead
        // work and its result is discarded (`b` is reassigned by BRSetAdd immediately after).
        //
        // Neither holds during header catch-up: headers carry no transactions, and an
        // ALREADY-KNOWN header is by definition below the tip. Meanwhile 8 peers send
        // overlapping header ranges, so this branch runs for most arriving headers.
        //
        // MEASURED on a Note 8, deep restore from block 12,100,000 (2026-08-08), with every
        // other profiled section reading ZERO:
        //     51ms/37,711 it   53ms/49,846 it   58ms/51,953 it
        //     52ms/55,474 it   53ms/56,824 it   53ms/61,085 it
        // The iteration count GROWS with the resident set, so cost per block RISES as the
        // restore proceeds — the self-amplifying shape behind the "deep restore never
        // finishes" class: more headers -> longer walk -> slower processing -> more headers.
        //
        // Equivalence is exact, not approximate: under the negated guard both consumers are
        // no-ops, so skipping changes nothing observable.
        int needChainCheck = (txCount > 0) ||
                             (manager->lastBlock && block->height == manager->lastBlock->height);
#ifdef MAINCHAIN_WALK_UNFIXED
        needChainCheck = 1;   // host-KAT red arm: always descend, as before this fix
#endif
        b = NULL;
        if (needChainCheck) {
            b = manager->lastBlock;
            while (b && b->height > block->height) {
                b = BRSetGet(manager->blocks, &b->prevBlock); // is block in main chain?
#ifdef CF_KAT_COUNT_MAINCHAIN_WALK
                _cfMainChainWalkSteps++;   // host-KAT only; never defined in production
#endif
            }
        }
        
        // b == NULL means the walk ran off the bottom of the resident set (see the
        // same guard in _peerRelayedBlockTxns): we cannot prove `block` is on the main
        // chain, so skip the height stamping rather than deref NULL in BRMerkleBlockEq.
        if (b && BRMerkleBlockEq(b, block)) { // if it's not on a fork, set block heights for its transactions
            if (txCount > 0 && _BRPeerManagerConfirmableLocked(manager, b, manager->lastBlock->height))
                _BRPeerManagerUpdateTx(manager, txHashes, txCount, block->height, txTime);
            if (block->height == manager->lastBlock->height) manager->lastBlock = block;
        }
        
        b = BRSetAdd(manager->blocks, block);

        // check if another block with equal hash existed
        if (b != block) {
            block->unjudged = block->unjudged && b->unjudged;   // the same header: a verdict once given stands

            int freeable = 1;
#ifdef CHECKPOINT_STUB_FREE_UNGUARDED_UNFIXED
            // RED ARM ONLY (checkpoint_stub_free_guard_kat) — never defined in a production
            // build. Pre-fix shape: repoints checkpoints by HEIGHT, trusting an assert() that
            // is compiled out under NDEBUG, then frees `b` unconditionally below (P1).
            if (BRSetGet(manager->checkpoints, b) == b) {
                BRMerkleBlock *checkpoint = BRSetAdd(manager->checkpoints, block);
                assert(checkpoint == b);
            }
#else
            if (BRSetGet(manager->checkpoints, b) == b) {
                // checkpoints is keyed by HEIGHT, `b`/manager->blocks by HASH: the repoint
                // below only lands on `b`'s slot when the two heights agree. If they don't,
                // BRSetAdd(checkpoints, block) inserts under a DIFFERENT key and `b` stays
                // resident in manager->checkpoints — freeing it at the bottom of this branch
                // would then leave a dangling pointer in a set nothing ever removes from
                // (P1). Gate the free on the repoint having actually landed, at runtime.
                if (b->height == block->height) {
                    BRMerkleBlock *checkpoint = BRSetAdd(manager->checkpoints, block);
                    assert(checkpoint == b);
                    if (checkpoint != b) freeable = 0;   // still held elsewhere — leak, not dangle
                } else {
                    freeable = 0;   // heights disagree: leave the stub owned by checkpoints
                }
            }
#endif
            // remove the block from orphans, if it exists
            if (BRSetGet(manager->orphans, b) == b) {
                BRSetRemove(manager->orphans, b);
                _BRPeerManagerOrphanLeftSetLocked(manager, b);   // the byte total follows every exit
            }
            if (manager->lastOrphan == b) manager->lastOrphan = NULL;

            // ...and re-point lastBlock, for exactly the same reason lastOrphan is cleared above.
            //
            // `b` is the DISPLACED block that BRSetAdd evicted — a previously-resident header with
            // this same hash. manager->lastBlock may still point at it, and freeing it below then
            // leaves lastBlock dangling. Every later deref is a use-after-free:
            // `manager->lastBlock->height` a few lines up at the height-stamping branch, the fork
            // comparisons below it, and _BRPeerManagerBlockFloor's prevBlock descent.
            //
            // `block` is the identical header by hash (that is why BRSetAdd displaced `b`) and is
            // the copy now resident in manager->blocks, so it is the correct replacement rather
            // than a NULL that would strand the chain tip.
            //
            // Note this is the ONLY free in _peerRelayedBlock that does not null its pointer: the
            // other four all do `BRMerkleBlockFree(block); block = NULL;`, which is why the reads
            // further down are guarded by `if (block && ...)`. This one had no such guard.
            //
            // ASan on-device 2026-08-06, alloc _BRPeerAcceptHeadersMessage:804 -> free here ->
            // read in the same headers message. Also drop the floor memo, which caches lastBlock
            // as floorMemoTip and would otherwise key off a freed pointer.
            if (manager->lastBlock == b) {
                manager->lastBlock = block;
                manager->floorMemoValid = 0;
            }
            if (manager->floorMemoTip == b) manager->floorMemoValid = 0;
#ifndef CF_FLOOR_MEMO_UNFIXED
            // CF-LEDGER-GAPS (a): `block` may carry a parent link `b` did not (a checkpoint
            // stub has prevBlock 0), so the floor below the tip can move although the memo key
            // (set, count, tip) did not. Drop the memo on every replace.
            manager->floorMemoValid = 0;
#endif
            if (manager->startSyncFrom == b) manager->startSyncFrom = block;

#ifdef CHECKPOINT_STUB_FREE_UNGUARDED_UNFIXED
            BRMerkleBlockFree(b);
#else
            if (freeable) {
                BRMerkleBlockFree(b);
            }
            // else: `b` leaks — still resident in manager->checkpoints under a height key
            // that disagrees with `block`'s. The correct degradation per P1: a leak is safe,
            // a dangling checkpoints entry is not.
#endif
        }
    }
    else if (manager->lastBlock->height < BRPeerLastBlock(peer) &&
             block->height > manager->lastBlock->height + 1) { // special case, new block mined durring rescan
        peer_log(peer, "marking new block #%"PRIu32" as orphan until rescan completes", block->height);
        _BRPeerManagerStoreOrphanLocked(manager, block); // same bounded, reclaimed orphan store
    }
    else if (block->height <= manager->params->checkpoints[manager->params->checkpointsCount - 1].height) { // old fork
        peer_log(peer, "ignoring block on fork older than most recent checkpoint, block #%"PRIu32", hash: %s",
                 block->height, u256hex(block->blockHash));
        BRMerkleBlockFree(block);
        block = NULL;
    }
    else { // new block is on a fork
        // A backfilled header (below lastBlock, above the newest block checkpoint) lands
        // here too — it is not really a fork, it is a height we already pruned. Note it
        // so the backfill's next locator advances, and keep quiet: a 20k-height backfill
        // would otherwise emit 20k "chain fork" lines.
        int isBackfill = (manager->cfBackfillTarget != 0 &&
                          block->height < manager->cfBackfillTarget);
        // A reply to a getheaders sent before the run was reset (band retired, cleared, or
        // idled) still lands below the old target: it is a late backfill reply, not a fork.
        if (!isBackfill && block->height >= manager->cfBackfillQuietBelow)
            peer_log(peer, "chain fork reached height %"PRIu32, block->height);
        BRSetAdd(manager->blocks, block);
        if (isBackfill) _BRPeerManagerNoteBackfillHeaderLocked(manager, block);

        if (block->height > manager->lastBlock->height) { // check if fork is now longer than main chain
            uint32_t cfForkNext = 0;   // first height the reorg replaces; 0 = the join point is not resident
            b = block;
            b2 = manager->lastBlock;
            
            while (b && b2 && ! BRMerkleBlockEq(b, b2)) { // walk back to where the fork joins the main chain
                b = BRSetGet(manager->blocks, &b->prevBlock);
                if (b && b->height < b2->height) b2 = BRSetGet(manager->blocks, &b2->prevBlock);
            }
            
#ifdef REORG_NULLGUARD_UNFIXED
            // PRE-FIX shape — host-KAT red-before-green ONLY (never defined in a
            // production build). The join point was assumed resident, so both uses
            // below dereference `b` unguarded and a pruned join is a SIGSEGV. This
            // is the shape test_reorg_below_window_no_crash crashes on (== RED).
            peer_log(peer, "reorganizing chain from height %"PRIu32", new height is %"PRIu32, b->height, block->height);

            BRWalletSetTxUnconfirmedAfter(manager->wallet, b->height); // mark tx after the join point as unconfirmed
            cfForkNext = b->height + 1;
#else
            // The paced convoy makes manager->blocks a bounded WINDOW, so the walk
            // above can exit with b == NULL: the fork's join point may have been
            // pruned below the retention floor between the fork's first block
            // arriving and the one that overtakes the main chain. Before the window
            // existed the join was always resident; now it is not, and dereferencing
            // b here is a SIGSEGV on a real reorg. No join point means no known
            // height to roll back to, so the un-confirm is skipped — the longer fork
            // is still adopted below, which is the safe direction (nothing is lost;
            // at worst a tx confirmed on the abandoned branch keeps a stale height
            // until it is re-relayed or the chain is reconciled).
            if (b) {
                peer_log(peer, "reorganizing chain from height %"PRIu32", new height is %"PRIu32, b->height, block->height);

                BRWalletSetTxUnconfirmedAfter(manager->wallet, b->height); // mark tx after the join point as unconfirmed
                cfForkNext = b->height + 1;
            }
            else {
                peer_log(peer, "reorg fork-join point is no longer in the retained block window — adopting the "
                         "longer fork at height %"PRIu32" without a confirmation roll-back", block->height);
#ifndef SEND_GATE_RED_MANAGER_MARK
                // The send gate's mark must not stay above the fork being adopted. (It cannot take away the
                // heights of transactions the old branch confirmed above the unknown join: see the comment above.)
                BRWalletLowerVerifiedMark(manager->wallet, block->height);
#endif
            }
#endif

            b = block;
        
            while (b && b2 && b->height > b2->height) { // set transaction heights for new main chain
                size_t count = BRMerkleBlockTxHashes(b, NULL, 0);
                uint32_t height = b->height, timestamp = b->timestamp;
                
                if (count > txCount) {
                    txHashes = (txHashes != _txHashes) ? realloc(txHashes, count*sizeof(*txHashes)) :
                               malloc(count*sizeof(*txHashes));
                    assert(txHashes != NULL);
                    txCount = count;
                }
                
                count = BRMerkleBlockTxHashes(b, txHashes, count);
                int confirmable = _BRPeerManagerConfirmableLocked(manager, b, block->height);
                b = BRSetGet(manager->blocks, &b->prevBlock);
                if (b) timestamp = timestamp/2 + b->timestamp/2;
                if (count > 0 && confirmable) BRWalletUpdateTransactions(manager->wallet, txHashes, count, height, timestamp);
            }
        
            if (block)
            manager->lastBlock = block;
            _BRPeerManagerReleaseHeldLocked(manager);   // the new chain may reach a checkpoint the old one did not

#ifndef CF_REORG_REWIND_UNFIXED
            // The filter-header chain and the scan ledger follow the new best chain:
            // everything they hold at or above the fork describes replaced blocks.
            _BRPeerManagerCFFollowReorgLocked(manager, cfForkNext, peer);
#else
            (void)cfForkNext;
#endif
            
            if (block->height == manager->estimatedHeight) { // chain download is complete
                saveCount = SAVE_BLOCK_COUNT;
                _BRPeerManagerLoadMempools(manager);
            }
        }
    }
   
    if (txHashes != _txHashes) free(txHashes);
   
    if (block && block->height != BLOCK_UNKNOWN_HEIGHT) {
        if (block->height > manager->estimatedHeight) manager->estimatedHeight = block->height;
        
        // check if the next block was received as an orphan
        orphan.prevBlock = block->blockHash;
        next = BRSetRemove(manager->orphans, &orphan);
#if !(defined(ORPHAN_SET_LIMITS_UNFIXED) && ORPHAN_SET_LIMITS_UNFIXED)   // (the reference arm keeps the bare remove)
        // `next` has left the set and belongs to this pass from here on: take it out of the
        // byte total, and out of lastOrphan, which only ever names a member of the set.
        if (next) _BRPeerManagerOrphanLeftSetLocked(manager, next);
#endif
    }
    
    // A header run the wallet cannot vouch for is not persisted: a restart would read it back as the wallet's own
    // chain. The tip is confirmable only if everything under it is (_BRPeerManagerConfirmableLocked), so the save
    // waits until the chain reaches a header it can vouch for.
    if (saveCount && block && ! _BRPeerManagerConfirmableLocked(manager, block, block->height)) {
        peer_log(peer, "not saving blocks: the tip at %" PRIu32 " has no difficulty verdict the wallet can vouch for",
                 block->height);
        saveCount = 0;
    }

    BRMerkleBlock **saveBlocks = saveCount ? calloc(saveCount, sizeof(*saveBlocks)) : NULL;
    if (! saveBlocks) saveCount = 0;
    
    for (i = 0, b = block; b && i < saveCount; i++) {
        if (b->height != BLOCK_UNKNOWN_HEIGHT) {
            saveBlocks[i] = b;
            b = BRSetGet(manager->blocks, &b->prevBlock);
        }
    }


    // G5-QUORUM: the highest block this peer has relayed bounds its next cfcheckpt re-check stop.
    if (block && block->height != BLOCK_UNKNOWN_HEIGHT) _cfCkNotePeerHeightLocked(manager, peer, block->height);

    // Refresh the lock-free UI status mirrors before releasing the lock. This is the
    // hot path (runs on every relayed block) so it keeps height/estimate/peer-count/
    // cfTip current for the overlay without the UI ever taking manager->lock.
    _BRPeerManagerRefreshCachedStatus(manager);

    /* Serialize the saved blocks to a flat byte buffer WHILE HOLDING THE LOCK.
     * The saveBlocks[] entries are live pointers into manager->blocks, which a
     * concurrent peer thread's reorg can free; serializing here — before the
     * unlock, not in the callback after it — is the fix for the lock-release-
     * then-use UAF. Only the immutable bytes cross the unlock in THE SAVE PATH —
     * no saveBlocks[]/manager->blocks pointer is serialized after the lock drops.
     * The same discipline applies to the txStatusUpdate gate below: the header's
     * height it needs is copied into a local WHILE THE LOCK STILL PROTECTS IT (see
     * relayedHeight just below), so nothing read from a manager-owned header
     * outlives the lock that protects it. */
    uint8_t *saveBuf = NULL;
    size_t   saveLen = 0;
    if (i > 0 && manager->saveBlocks) {
        debug_log("[STATS]: orphan_count = %ld, block_count = %ld\n", BRSetCount(manager->orphans), BRSetCount(manager->blocks));
        saveBuf = _serializeSavedBlocks(saveBlocks, i, &saveLen); // malloc'd under the lock
    }

    /* Everything the code past the unlock needs from the relayed header is copied into
     * locals here, while manager->lock is held. From this point `block` belongs to the
     * manager's sets and its lifetime is governed by that lock, so it is not dereferenced
     * again below (relayed_header_lifetime_kat holds this, in behaviour and in source). */
    int      relayedHeightKnown = (block && block->height != BLOCK_UNKNOWN_HEIGHT);
    uint32_t relayedHeight      = relayedHeightKnown ? block->height : 0;

    MGR_UNLOCK(manager);
    _BRPeerManagerFlushAnswers(manager);   // publishes the block's transactions confirmed
    free(saveBlocks);

    /* Hand the immutable BYTES to the (lock-free) JNI upcall, then free them. */
    if (saveBuf) {
        manager->saveBlocks(manager->info, REPLACE_SAVED_BLOCKS, saveBuf, saveLen, (uint64_t*) &stackIntegrityCheck);
        free(saveBuf);
    }

#if defined(RELAYED_HEADER_LIFETIME_UNFIXED) && RELAYED_HEADER_LIFETIME_UNFIXED
    // Reference arm for relayed_header_lifetime_kat only; never defined in a production build.
    // The earlier form of the gate, which takes its operands from the header at this point.
    if (block && block->height != BLOCK_UNKNOWN_HEIGHT && block->height >= BRPeerLastBlock(peer) &&
        manager->txStatusUpdate) {
#else
    if (relayedHeightKnown && relayedHeight >= BRPeerLastBlock(peer) &&
        manager->txStatusUpdate) {
#endif
        manager->txStatusUpdate(manager->info); // notify that transaction confirmations may have changed
    }

#if defined(RELAY_CONNECT_RECURSION_UNFIXED) && RELAY_CONNECT_RECURSION_UNFIXED
    // Reference arm for orphan_set_limits_kat only; never defined in a production build.
    // The earlier connect step: one nested pass per connecting header.
    if (next) _peerRelayedBlock(info, next);
    return NULL;
#else
    return next;
#endif
}

// Confirms wallet txs delivered via a compact-filter-driven full "block" message (see BRPeer.c
// _BRPeerAcceptBlockMessage). Chain extension for the block itself is handled entirely by the
// regular headers/merkleblock path (_peerRelayedBlock above); this handler only fires once that
// block's header is already known, so it can attach a confirmation height/timestamp to the txs.
// BRPeer.c hands a block on only when that peer was asked for it and its txs hash to its header's
// root; the confirmation below is still made only inside the solicited + merkle-verified branch.
static void _peerRelayedBlockTxns(void *info, UInt256 blockHash, UInt256 merkleRoot,
                                  const UInt256 txHashes[], size_t txCount)
{
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRMerkleBlock *b, *b2;
    int confirmed = 0;

    if (txCount == 0) return;

    MGR_LOCK(manager);
    b = BRSetGet(manager->blocks, &blockHash);

    if (! b) { // header not synced yet; the block will be re-requested/re-relayed once it is
        // Observe-only (Phase 1): record the wallet txs against this not-yet-connected
        // block so a pending-confirm hole is visible. Record only — do NOT drain.
        BRCFScanLedgerRecordPending(&manager->cfLedger, blockHash, txHashes, txCount, (uint32_t)time(NULL));
        debug_log("cf-ledger: pending-confirm hole — recorded %zu wallet tx(s) for not-yet-connected block %s\n",
                  txCount, log_u256_hex_encode(blockHash));
        MGR_UNLOCK(manager);
        return;
    }

    b2 = manager->lastBlock;
    while (b2 && b2->height > b->height) b2 = BRSetGet(manager->blocks, &b2->prevBlock); // is block in main chain?

#ifdef RELAYEDBLOCKTXNS_MAINCHAIN_NULLGUARD_UNFIXED
    // PRE-FIX shape — host-KAT red-before-green ONLY (never defined in a production
    // build). b2 was assumed resident, so BRMerkleBlockEq derefs NULL. This is the
    // shape test4 in cf_confirm_kat crashes on (== RED).
    if (! BRMerkleBlockEq(b2, b)) { // block is on a fork, not the main chain; don't confirm against it
        MGR_UNLOCK(manager);
        return;
    }
#else
    // b2 == NULL means the walk ran off the bottom of the resident block set before
    // reaching b's height: b is below everything we still hold, so we cannot prove it
    // is on the main chain. BRPeerManagerNewEx seeds every hardcoded checkpoint as a
    // stub into manager->blocks and never sets prevBlock, so each stub terminates the
    // walk at the zero hash while sitting millions of blocks below the retained
    // window. BRPeer.c hands a block up only when this wallet asked that peer for it
    // and its txids hash to its header's root, but this check must not rely on that:
    // a requested hash can still name a stub. BRMerkleBlockEq (BRMerkleBlock.h) derefs
    // BOTH arguments, so reaching it with a NULL b2 is a remote NULL-deref crash.
    // Unprovable-main-chain is exactly as unconfirmable as on-a-fork, so both take
    // the same bail-out.
    if (! b2 || ! BRMerkleBlockEq(b2, b)) { // on a fork, or below the resident set; don't confirm against it
        MGR_UNLOCK(manager);
        return;
    }
#endif

    UInt256 *walletHashes = malloc(txCount*sizeof(*walletHashes));
    size_t walletCount = 0;

    assert(walletHashes != NULL);

    for (size_t i = 0; i < txCount; i++) {
        if (BRWalletTransactionForHash(manager->wallet, txHashes[i])) walletHashes[walletCount++] = txHashes[i];
    }

#if defined(BLOCK_DELIVERY_GATE_UNFIXED) || defined(CF_MATCH_MARK_ON_REQUEST_UNFIXED) || \
    defined(CF_BLOCK_COMPLETION_UNGATED_UNFIXED)
    // Comparison arms only (block_delivery_gate_kat, and the completion-gate arms of cf_confirm_kat,
    // cf_scan_ledger_drive_kat and cf_block_completion_gate_kat); never defined in a production build. The earlier shape: the wallet's transactions are confirmed into any resident
    // main-chain block named by a delivery, before (or without) the request and merkle checks below.
    if (walletCount > 0) {
        _BRPeerManagerUpdateTx(manager, walletHashes, walletCount, b->height, b->timestamp);
        confirmed = 1;
    }
#endif

#ifndef CF_MATCH_MARK_ON_REQUEST_UNFIXED
    // Every transaction in the full block was parsed and handed through relayedTx
    // before this callback. Only now is a matched filter durably complete.
#ifdef CF_BLOCK_COMPLETION_UNGATED_UNFIXED
    // PRE-FIX shape — host-KAT red-before-green ONLY (never defined in a production build).
    // Completion trusts the `block` message outright: any dialed peer's UNSOLICITED block
    // clears an outstanding hole, and a SOLICITED block with the wallet's payment stripped
    // out of its tx list completes the height with the receive uncredited. See the
    // cf_block_completion_gate_kat RED arm.
    BRCFScanLedgerMarkEvaluated(&manager->cfLedger, b->height);
    _BRPeerManagerPersistCFLedgerLocked(manager);
#else
    // C1 (fund safety). Two things must hold before this delivery is allowed to retire a
    // scan height (or confirm anything). BRPeer.c:_BRPeerAcceptBlockMessage now delivers
    // only a block this wallet asked that peer for whose txids hash to the header's root;
    // both are checked again here, against the manager's own solicitation table, so the
    // manager never depends on the peer layer for either:
    //
    //   1. WE asked for it. The callback is wired on every connected peer — so without
    //      this, a peer could erase a hole another peer was asked to fill (and
    //      RecordRequested puts an ENTIRE requested range into `outstanding` at getcfilters
    //      time, so a peer that withholds its cfilters and sprays blocks could drive
    //      scannedThrough to requestedThrough with ZERO filters ever evaluated).
    //
    //   2. The delivered tx list is the block's ACTUAL tx list. Were the peer-layer root
    //      check ever bypassed or removed, the peer serving the height could
    //      answer our own getdata with the real 80-byte header (correct blockHash, resolves
    //      here, passes the main-chain walk) and a tx list with the wallet's payment removed.
    //      Recomputing the root over the delivered txids is exactly what catches that.
    //
    // `merkleRoot` is the root committed by the DELIVERED header (BRPeer.c hands up msg[36..68]
    // from the same 80 bytes blockHash is the double-SHA256 of). Since blockHash just resolved
    // in our own header set, that root is authentic — and it is the right one to check against,
    // because our RESIDENT header can be a hardcoded checkpoint stub with no merkleRoot at all
    // (BRPeerManagerNewEx seeds every checkpoint as a stub, and the scan floor sits on one).
    // Checking a stub's zero root instead would refuse every honest delivery at the floor and
    // wedge the scan there forever. b->merkleRoot is still cross-checked when it HAS one.
    //
    // A verified block with NO wallet transactions still completes the height — the question
    // is "did I ask for this, and does it verify", never "did it pay me". On either failure
    // the height stays OUTSTANDING and the ordinary re-request driver retries it, which is
    // the safe direction: re-scanning a height costs a round trip, skipping one hides a
    // receive until a manual rescan.
    int solicited = _BRPeerManagerFindSolicitedBlockLocked(manager, blockHash, b->height);

    if (solicited >= 0) {
        UInt256 deliveredRoot = UINT256_ZERO;

        if (! BRMerkleRootFromTxHashes(&deliveredRoot, txHashes, txCount)) {
            _peer_log("cf-ledger: block %u tx list is not a usable merkle preimage (%zu tx, "
                      "duplicate-subtree mutation?) — height stays outstanding\n", b->height, txCount);
        }
        else if (! UInt256Eq(deliveredRoot, merkleRoot)) {
            // Stripped/substituted/reordered tx list: it does not hash to what this block's own
            // header commits to, so it proves nothing about what height b->height contains.
            _peer_log("cf-ledger: block %u tx list does NOT hash to the header's committed merkle "
                      "root — refusing to complete the height, left outstanding for re-request\n",
                      b->height);
        }
        else if (! UInt256IsZero(b->merkleRoot) && ! UInt256Eq(merkleRoot, b->merkleRoot)) {
            // Defence in depth: unreachable while blockHash resolution is sound (the hash commits
            // to the header the root lives in), so reaching it means our resident header and the
            // delivered one disagree — do not complete on that.
            _peer_log("cf-ledger: block %u delivered header's merkle root disagrees with our "
                      "resident header — refusing to complete the height\n", b->height);
        }
        else {
            manager->cfSolicitedBlocks[solicited].used = 0; // consume ONLY on success
            manager->cfSolicitedBlocks[solicited].seq  = 0;
#ifndef BLOCK_DELIVERY_GATE_UNFIXED
            // invariant: a block delivery confirms the wallet's transactions only here, once this
            // wallet solicited the block and its delivered list hashes to the root its header
            // commits to. (BRPeer.c already refuses to hand on anything else; this holds on its own.)
            // Confirmed BEFORE the height is marked evaluated, so a stop in between leaves the height
            // to be scanned again rather than evaluated with its receive unconfirmed.
            //
            // A block the wallet cannot vouch for yet (_BRPeerManagerConfirmableLocked) does not confirm them: they
            // wait, unconfirmed, until the chain reaches the checkpoint that pins it. The height is still complete
            // (the wallet holds its transactions); if the wait list is full it stays outstanding instead.
            int complete = 1;

            if (walletCount > 0) {
                if (_BRPeerManagerConfirmableLocked(manager, b, manager->lastBlock->height)) {
                    _BRPeerManagerUpdateTx(manager, walletHashes, walletCount, b->height, b->timestamp);
                    confirmed = 1;
                }
                else if (_BRPeerManagerHoldConfirmLocked(manager, walletHashes, walletCount, b)) {
                    _peer_log("confirm-held h=%u tx=%zu (its header has no difficulty verdict the wallet can vouch "
                              "for; confirmed once the chain reaches the next checkpoint)\n", b->height, walletCount);
                }
                else {
                    _peer_log("confirm-held h=%u tx=%zu: the wait list is full -- the height stays outstanding\n",
                              b->height, walletCount);
                    complete = 0;
                }
            }
#else
            int complete = 1;
#endif
            if (complete) {
                BRCFScanLedgerMarkEvaluated(&manager->cfLedger, b->height);
                _BRPeerManagerPersistCFLedgerLocked(manager);
            }
        }
    }
    else {
        _peer_log("cf-ledger: full block for height %u was never solicited by this wallet — "
                  "not completing its scan height\n", b->height);
    }
#endif
#endif

    free(walletHashes);
    MGR_UNLOCK(manager);
    _BRPeerManagerFlushAnswers(manager);   // publishes the block's transactions confirmed

    // notify outside the lock, matching _peerRelayedBlock's txStatusUpdate call below
    if (confirmed && manager->txStatusUpdate) manager->txStatusUpdate(manager->info);
}

// CF-only new-tip driver. In COMPACT_FILTERS_ONLY the wallet loads no bloom filter and
// syncs headers with getheaders (never getblocks), so once caught up the only signal that
// the chain advanced is a block `inv`. _BRPeerAcceptInvMessage forwards each announced
// block hash here; we pull plain headers from our current tip so the new header connects
// via _peerRelayedBlock (which re-kicks the cfheaders/cfilter driver and, on a wallet
// match, the confirmation path). No-op if we already have the header, the peer dropped,
// or we're not in CF-only (BLOOM_ONLY/BOTH use the inv -> getdata(merkleblock) path).
// Pick the sole peer allowed to drive the block-header stream. This mirrors
// Neutrino's explicit syncPeer: without one owner, the same block inv arriving
// from N peers queues N full DigiByte 20,000-header responses. Caller holds lock.
static BRPeer *_BRPeerManagerHeaderSyncPeer(BRPeerManager *manager)
{
    BRPeer *peer = manager->downloadPeer;
    if (peer && BRPeerConnectStatus(peer) == BRPeerStatusConnected && BRPeerIsSocketOpen(peer)) return peer;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        peer = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(peer) == BRPeerStatusConnected && BRPeerIsSocketOpen(peer)) return peer;
    }
    return NULL;
}

static void _peerRelayedBlockInv(void *info, UInt256 blockHash)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    MGR_LOCK(manager);

    // PACED-CONVOY GATE, getheaders half (spec Part A). This is the second
    // tip-racing continuation: every block inv pulls headers from our tip, so on
    // a deep restore it drags the header frontier toward the tip in lockstep with
    // BRPeer.c's batch continuation. Suppressed on the same window; unlike the
    // BRPeer.c:622 site this one runs in-manager under the lock, so it reads the
    // predicate directly instead of a pushed flag. Download-peer sync-start is
    // gated separately in _peerConnected; orphan re-anchor and tip-stall
    // recovery are separate call sites that are not this driver.
    BRPeer *syncPeer = _BRPeerManagerHeaderSyncPeer(manager);
    if (manager->syncMode == BR_SYNC_MODE_COMPACT_FILTERS_ONLY && manager->lastBlock &&
        BRPeerConnectStatus(peer) == BRPeerStatusConnected &&
#ifndef CF_INV_ANY_PEER_UNFIXED
        peer == syncPeer &&
#endif
        ! CF_CONVOY_HDR_GATED(manager) &&
        ! BRSetGet(manager->blocks, &blockHash)) { // header not yet known — pull it from our tip
        UInt256 locators[BR_VLA_LEN(_BRPeerManagerBlockLocators(manager, NULL, 0))];
        size_t count = _BRPeerManagerBlockLocators(manager, locators, sizeof(locators)/sizeof(*locators));

        peer_log(peer, "cf-only: block inv %s — requesting headers from tip %"PRIu32,
                 log_u256_hex_encode(blockHash), manager->lastBlock->height);
        BRPeerSendGetheaders(peer, locators, count, UINT256_ZERO);
    }

    MGR_UNLOCK(manager);
}

static void _peerDataNotfound(void *info, const UInt256 txHashes[], size_t txCount,
                             const UInt256 blockHashes[], size_t blockCount)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    MGR_LOCK(manager);

    for (size_t i = 0; i < txCount; i++) {
        _BRTxPeerListRemovePeer(manager->txRelays, txHashes[i], peer);
        _BRTxPeerListRemovePeer(manager->txRequests, txHashes[i], peer);
    }

    MGR_UNLOCK(manager);
}

static void _peerSetFeePerKb(void *info, uint64_t feePerKb)
{
    BRPeer *p, *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    uint64_t maxFeePerKb = 0, secondFeePerKb = 0;
    
    MGR_LOCK(manager);
    
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) { // find second highest fee rate
        p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (BRPeerFeePerKb(p) > maxFeePerKb) secondFeePerKb = maxFeePerKb, maxFeePerKb = BRPeerFeePerKb(p);
    }
    
    if (secondFeePerKb*3/2 > DEFAULT_FEE_PER_KB && secondFeePerKb*3/2 <= MAX_FEE_PER_KB &&
        secondFeePerKb*3/2 > BRWalletFeePerKb(manager->wallet)) {
        peer_log(peer, "increasing feePerKb to %"PRIu64" based on feefilter messages from peers", secondFeePerKb*3/2);
        BRWalletSetFeePerKb(manager->wallet, secondFeePerKb*3/2);
    }

    MGR_UNLOCK(manager);
}

//static void _peerRequestedTxPingDone(void *info, int success)
//{
//    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
//    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
//    UInt256 txHash = ((BRPeerCallbackInfo *)info)->hash;
//
//    free(info);
//    MGR_LOCK(manager);
//
//    if (success && ! _BRTxPeerListHasPeer(manager->txRequests, txHash, peer)) {
//        _BRTxPeerListAddPeer(&manager->txRequests, txHash, peer);
//        BRPeerSendGetdata(peer, &txHash, 1, NULL, 0); // check if peer will relay the transaction back
//    }
//    
//    MGR_UNLOCK(manager);
//}

static BRTransaction *_peerRequestedTx(void *info, UInt256 txHash)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
//    BRPeerCallbackInfo *pingInfo;
    BRTransaction *tx = NULL;
    void *txInfo = NULL;
    void (*txCallback)(void *, int) = NULL;
    int hasPendingCallbacks = 0, error = 0, answer = 0;

    MGR_LOCK(manager);

    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) {
            tx = manager->publishedTx[i - 1].tx;

            if (tx && ! BRWalletTransactionIsValid(manager->wallet, tx)) {
                // The entry leaves the list through the one drop site: its callback is answered
                // EINVAL once (after the unlock), and its object is released iff the list owns it.
                error = EINVAL;
                _BRPeerManagerDropEntry(manager, i - 1, EINVAL);
                tx = NULL;
            }
            else {
                txInfo = manager->publishedTx[i - 1].info;
                txCallback = manager->publishedTx[i - 1].callback;
                manager->publishedTx[i - 1].info = NULL;
                manager->publishedTx[i - 1].callback = NULL;
            }
        }
        else if (manager->publishedTx[i - 1].callback != NULL) hasPendingCallbacks = 1;
    }

    // cancel tx publish timeout if no publish callbacks are pending, and syncing is done or this is not downloadPeer
    if (! hasPendingCallbacks && (manager->syncStartHeight == 0 || peer != manager->downloadPeer)) {
        BRPeerScheduleDisconnect(peer, -1); // cancel publish tx timeout
    }

    if (tx && ! error) {
        // The stem peer taking a stem is not the network relaying it back: counting it would tell
        // the wallet's embargo the stem propagated when the stem peer may yet drop it.
        if (! _BRPeerManagerIsStemming(manager, txHash)) _BRTxPeerListAddPeer(&manager->txRelays, txHash, peer);
        BRWalletRegisterOutcome held = BR_WALLET_REGISTER_REFUSED;
#ifdef SEND_GATE_RED_REQUESTED
        // Comparison arm only (send_gate_kat): the earlier shape, registered as plain trusted and served.
        BRWalletRegisterTransactionOutcome(manager->wallet, tx, BR_WALLET_REGISTER_TRUSTED, &held);
#else
        // A tx this wallet published (signed itself) entering the wallet here is a send of this wallet, so it
        // registers as an own send: checked as trusted, behind the send gate (G3, BRSendGate.h).
        BRWalletRegisterTransactionOutcome(manager->wallet, tx, BR_WALLET_REGISTER_OWN_SEND, &held);
#endif
        // If the wallet took the listed object here, the entry follows it to the wallet's ownership.
#ifndef PUBLISH_OWNED_FOLLOWS_UNFIXED
        _BRPeerManagerOwnershipFollowsObject(manager, tx, held);
#endif
#ifndef SEND_GATE_RED_REQUESTED
        // A listed transaction the gate keeps off the network is not served. The publish entries refuse such a
        // transaction before it is listed, so this is met only if a later change lists one, or if the wallet
        // came to know the coin it spends after it was listed. The peer is not counted as a relay, the entry
        // leaves the list through the one drop site (its object released iff the list owns it), and a publish
        // still waiting on it is answered with the gate's code, once, after the unlock.
        if (held == BR_WALLET_REGISTER_GATE_CLOSED || ! BRWalletSendGatePublishAllows(manager->wallet, tx, NULL)) {
            _BRTxPeerListRemovePeer(manager->txRelays, txHash, peer);
            for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
                if (UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) _BRPeerManagerDropEntry(manager, i - 1, BR_SEND_GATE_EPUBLISH);
            }
            answer = BR_SEND_GATE_EPUBLISH;
            tx = NULL;
        }
#endif
    }

//    pingInfo = calloc(1, sizeof(*pingInfo));
//    assert(pingInfo != NULL);
//    pingInfo->peer = peer;
//    pingInfo->manager = manager;
//    pingInfo->hash = txHash;
//    BRPeerSendPing(peer, pingInfo, _peerRequestedTxPingDone);

    // Hand the caller a private copy made under the lock, not the object the list or the wallet
    // owns. The caller reads and serialises the returned object after this lock is dropped, so a
    // pointer whose lifetime belongs to another owner could be released out from under that read;
    // a copy has exactly one owner — the caller — which releases it once it has been sent. The copy
    // is the list's own new allocation, so this adds no release of any object the base released.
#ifndef PUBLISH_SERVED_COPY_UNFIXED
    if (tx) tx = BRTransactionCopy(tx);
#ifndef PUBLISH_STEM_TYPE_UNFIXED
    // The served copy carries the stem decision: while the entry is in its stem phase the copy
    // goes out as a Dandelion transaction, afterwards as an ordinary one. The decision lives on
    // the entry (stemming) and is stamped on the caller's copy only — no listed or wallet-owned
    // object is ever written. The message type is a snapshot taken here, by design.
    if (tx) tx->is_dandelion = _BRPeerManagerIsStemming(manager, txHash);
#endif
#endif
    MGR_UNLOCK(manager);
    if (txCallback) txCallback(txInfo, answer);   // 0: a peer asked for it; the gate's code when it was not served
    _BRPeerManagerFlushAnswers(manager);   // an invalid request's EINVAL, if the entry was dropped
    return tx;
}

static int _peerNetworkIsReachable(void *info)
{
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    return (manager->networkIsReachable) ? manager->networkIsReachable(manager->info) : 1;
}

static void _peerThreadCleanup(void *info)
{
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    void (*threadCleanup)(void *) = manager->threadCleanup;
    void *managerInfo = manager->info;
    int freeNow;

    MGR_LOCK(manager);
    manager->peerThreadCount--;
    freeNow = _BRPeerManagerDeferredFreeDue(manager);
    MGR_UNLOCK(manager);
    
    free(info);
    // Last thread out of a parked manager (see BRPeerManagerFree): nothing else can reach it now.
    if (freeNow) _BRPeerManagerFreeNow(manager);
    if (threadCleanup) threadCleanup(managerInfo);
}

static void _dummyThreadCleanup(void *info)
{
}

// returns a newly allocated BRPeerManager struct that must be freed by calling BRPeerManagerFree()
BRPeerManager *BRPeerManagerNew(const BRChainParams *params, BRWallet *wallet, uint32_t earliestKeyTime,
                                  BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount)
{
    return BRPeerManagerNewEx(params, wallet, earliestKeyTime, blocks, blocksCount, peers, peersCount, NULL);
}

// Install a persisted header into the live main-chain set. A persisted run may
// cross a hardcoded checkpoint whose hash-only stub is already in both sets.
// Replace that stub in BOTH indexes with the real serialized header so its
// prevBlock keeps the restored chain connected and ownership remains singular.
static void _BRPeerManagerInstallSavedBlock(BRPeerManager *manager, BRMerkleBlock *block)
{
    BRMerkleBlock *replaced = BRSetAdd(manager->blocks, block);
#ifndef CF_FLOOR_MEMO_UNFIXED
    // CF-LEDGER-GAPS (a): a same-hash replace keeps the floor memo's key but may connect the
    // chain below (a checkpoint stub has prevBlock 0), so the memo goes on every replace --
    // the stub branch below used to drop it never, the other branch only for the tip.
    if (replaced && replaced != block) manager->floorMemoValid = 0;
#endif
#ifdef CHECKPOINT_STUB_FREE_UNGUARDED_UNFIXED
    // RED ARM ONLY (checkpoint_stub_free_guard_kat) — never defined in a production build.
    // Pre-fix shape: manager->blocks matched `replaced` by HASH but manager->checkpoints
    // is repointed by HEIGHT, and the only guard against the two disagreeing was
    // assert(checkpoint == replaced) — a no-op under NDEBUG. If block->height differs
    // from replaced->height, BRSetAdd(checkpoints, block) inserts under a different key,
    // `replaced` stays resident in manager->checkpoints, and this frees it anyway (P1).
    if (replaced && replaced != block &&
        BRSetGet(manager->checkpoints, replaced) == replaced) {
        BRMerkleBlock *checkpoint = BRSetAdd(manager->checkpoints, block);
        assert(checkpoint == replaced);
        BRMerkleBlockFree(replaced);
    }
#else
    if (replaced && replaced != block &&
        BRSetGet(manager->checkpoints, replaced) == replaced) {
        // checkpoints is keyed by HEIGHT, blocks is keyed by HASH: the repoint below
        // only lands on `replaced`'s slot when the two heights agree. If they don't,
        // BRSetAdd(checkpoints, block) inserts under a DIFFERENT key and `replaced`
        // stays resident in manager->checkpoints — freeing it here would then leave a
        // dangling pointer in a set nothing ever removes from (P1). Gate the free on
        // the repoint having actually landed, at runtime, not just via assert().
        if (replaced->height == block->height) {
            BRMerkleBlock *checkpoint = BRSetAdd(manager->checkpoints, block);
            assert(checkpoint == replaced);
            if (checkpoint == replaced) {
                BRMerkleBlockFree(replaced);
            }
            // else: checkpoints still holds `replaced` under some other key — leak
            // rather than dangle. Should be unreachable given the height check above;
            // kept as the runtime backstop the assert alone cannot provide.
        }
        // else: heights disagree — leave the stub owned by checkpoints and manager->blocks
        // alone now points at `block`. `replaced` leaks (the pre-diff behavior) instead of
        // dangling in manager->checkpoints.
    }
#endif
#if !(defined(RESIDENT_REPLACE_OWNER_UNFIXED) && RESIDENT_REPLACE_OWNER_UNFIXED)   // (the reference arm leaves `replaced` unowned)
    else if (replaced && replaced != block) {
        // A resident header of the same hash that is NOT a checkpoint stub: the chain above a
        // moved-back tip, delivered again. `block` has just taken its place in manager->blocks,
        // so `replaced` is owned by nothing from here and is released -- after every other
        // pointer the manager may keep to it is made to follow, exactly as the "we already
        // have the block" branch of _peerRelayedBlockOnce does for the header it displaces
        // (keep the two lists identical): the parentless set and its byte total, lastOrphan,
        // lastBlock and the floor memo it keys, startSyncFrom.
        if (BRSetGet(manager->orphans, replaced) == replaced) {
            BRSetRemove(manager->orphans, replaced);
            _BRPeerManagerOrphanLeftSetLocked(manager, replaced);
        }
        if (manager->lastOrphan == replaced) manager->lastOrphan = NULL;
        if (manager->lastBlock == replaced) {
            manager->lastBlock = block;
            manager->floorMemoValid = 0;
        }
        if (manager->floorMemoTip == replaced) manager->floorMemoValid = 0;
        if (manager->startSyncFrom == replaced) manager->startSyncFrom = block;
        BRMerkleBlockFree(replaced);
    }
#endif
}

// returns a newly allocated BRPeerManager struct that must be freed by calling BRPeerManagerFree()
BRPeerManager *BRPeerManagerNewEx(const BRChainParams *params, BRWallet *wallet, uint32_t earliestKeyTime,
                                BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount, BRMerkleBlock* startSyncFrom)
{
    BRPeerManager *manager = calloc(1, sizeof(*manager));
    BRMerkleBlock orphan, *block = NULL;
    
    assert(manager != NULL);
    assert(params != NULL);
    assert(wallet != NULL);
    assert(blocks != NULL || blocksCount == 0);
    assert(peers != NULL || peersCount == 0);
    manager->params = params;
    manager->wallet = wallet;
    manager->earliestKeyTime = earliestKeyTime;
    // The network is this manager's params, not the process-wide switch: a manager is built for one chain.
    // Compared by magic number, as BRTestNetParams is a static const with a copy in every translation unit.
    manager->listCanonCount = BRPeerCanonAddrs(params->magicNumber == BRTestNetParams.magicNumber ? 1 : 0,
                                               manager->listCanon, BR_PEER_CANON_MAX_COUNT);
    manager->maxConnectCount = PEER_MAX_CONNECTIONS;
    array_new(manager->peers, peersCount);
    if (peers)
        array_add_array(manager->peers, peers, peersCount);
#ifndef ADDR_TIMESTAMP_UNFIXED
    // A saved list may carry entries an older build wrapped from a peer's addr timestamp (4.1.2 row 22,
    // GHSA-cqxw): a time in the future sorted above every honest peer, every launch. Clamped as the addr
    // handler clamps an unknown time.
    {
        time_t nowLoad = time(NULL);
        for (size_t i = 0; i < array_count(manager->peers); i++) {
            if (manager->peers[i].timestamp > (uint64_t)nowLoad + 10*60) manager->peers[i].timestamp = nowLoad - 5*24*60*60;
        }
    }
#endif
    qsort(manager->peers, array_count(manager->peers), sizeof(*manager->peers), _peerTimestampCompare);
#ifndef PEER_LIST_CAP_UNFIXED
    // A saved list longer than the limit keeps its newest peers, as the relayed-peers trim does, and its canon
    // peers (no pin is set yet).
    if (array_count(manager->peers) > BR_PEER_LIST_MAX_PEERS) {
        _BRPeerManagerProtectedFirst(manager);
        array_set_count(manager->peers, BR_PEER_LIST_MAX_PEERS);
    }
#endif
    array_new(manager->connectedPeers, PEER_MAX_CONNECTIONS);
    
    manager->blocks = BRSetNew(BRMerkleBlockHash, BRMerkleBlockEq, blocksCount);
    manager->orphans = BRSetNew(_BRPrevBlockHash, _BRPrevBlockEq, blocksCount); // orphans are indexed by prevBlock
    manager->checkpoints = BRSetNew(_BRBlockHeightHash, _BRBlockHeightEq, 100); // checkpoints are indexed by height
    manager->startSyncFrom = NULL;
    
    if (startSyncFrom) {
        manager->startSyncFrom = startSyncFrom;
        manager->earliestKeyTime = startSyncFrom->timestamp;
        BRSetAdd(manager->checkpoints, startSyncFrom);
        BRSetAdd(manager->blocks, startSyncFrom);
        manager->lastBlock = startSyncFrom;
    }
    
    for (size_t i = 0; i < manager->params->checkpointsCount; i++) {
        block = BRMerkleBlockNew();
        block->height = manager->params->checkpoints[i].height;
        block->blockHash = UInt256Reverse(manager->params->checkpoints[i].hash);
        block->timestamp = manager->params->checkpoints[i].timestamp;
        block->target = manager->params->checkpoints[i].target;
        
        BRSetAdd(manager->checkpoints, block);
        BRSetAdd(manager->blocks, block);
        
        if ((i == 0 && !startSyncFrom) || block->timestamp + 7*24*60*60 < manager->earliestKeyTime)
            manager->lastBlock = block;
    }

#if DGB_HEADER_DIFF_CHECK >= 1 && !defined(CHECKPOINT_DIFF_CONTEXT_UNFIXED)
    // The difficulty context at the newest checkpoints: the real headers ending at each, so a resident chain that
    // starts at one of those stubs has the history MultiShield V4 reads for its first headers. A run is used only if
    // it verifies against this network's own checkpoint table and holds the whole averaging window; the newest
    // DIFF_V4_CONTEXTS_MAX are kept. (The pre-fix shape, -DCHECKPOINT_DIFF_CONTEXT_UNFIXED, is built only by the host
    // KAT's red arm: no context, so the first headers above a starting checkpoint are not judged.)
    for (size_t i = 0; manager->params->checkpointContexts && i < manager->params->checkpointContextsCount; i++) {
        const BRCheckPointContext *ctx = &manager->params->checkpointContexts[i];
        UInt256 hash;

        if (ctx->count < BR_DIFF_V4_NUM_ALGOS*manager->params->diffV4.averagingInterval + BR_DIFF_V4_MEDIAN_SPAN ||
            ! BRCheckPointContextVerify(manager->params->checkpoints, manager->params->checkpointsCount, ctx, &hash)) {
            debug_log("checkpoint difficulty context at %" PRIu32 " does not verify; not used\n", ctx->height);
            continue;
        }

        if (manager->diffContextCount == DIFF_V4_CONTEXTS_MAX) {
            size_t oldest = 0;

            for (size_t j = 1; j < DIFF_V4_CONTEXTS_MAX; j++) {
                if (manager->diffContexts[j]->height < manager->diffContexts[oldest]->height) oldest = j;
            }

            if (manager->diffContexts[oldest]->height >= ctx->height) continue;
            manager->diffContexts[oldest] = ctx;
            manager->diffContextHashes[oldest] = hash;
        }
        else {
            manager->diffContexts[manager->diffContextCount] = ctx;
            manager->diffContextHashes[manager->diffContextCount++] = hash;
        }
    }
#endif

    block = NULL;
    
    for (size_t i = 0; blocks && i < blocksCount; i++) {
        
        // height must be saved/restored along with serialized block
        assert(blocks[i]->height != BLOCK_UNKNOWN_HEIGHT);
        
        // add to orphans
        BRSetAdd(manager->orphans, blocks[i]);

        // find last transition block
        if (!block || blocks[i]->height > block->height)
            block = blocks[i];
    }
    
    // ---- Chain the persisted run DOWNWARD (fix wave R2) --------------------
    //
    // This loop used to chain FORWARD: it added `block` (the HIGHEST saved
    // header) to manager->blocks, then looked in `orphans` — which is indexed by
    // prevBlock — for that block's CHILD. The highest saved header has no child,
    // so BRSetGet returned NULL and the loop exited after exactly ONE iteration.
    // Exactly one of the SAVE_BLOCK_COUNT persisted headers ever reached
    // manager->blocks; the other 299 stayed stranded in `orphans`, unreachable
    // for the whole session and freed at teardown.
    //
    // Consequence: on EVERY resume the resolvable block FLOOR
    // (_BRPeerManagerBlockFloor — a prevBlock walk through manager->blocks) was
    // the saved TIP, so every height below it was unservable in both directions
    // (getcfilters stop hash can't resolve; a volunteered cfilter is dropped by
    // _peerRelayedCFilter as an unknown block). The CF scan ledger is persisted on
    // a 20-s coalescing timer while saved blocks are written on every save
    // callback, so an abrupt kill of a HEALTHY, fully-synced wallet routinely left
    // the restored ledger 1–2 heights below the restored block tip — and those
    // heights, though genuinely scanned, then had to be SURFACED as an abandoned
    // band (non-dismissible banner, "Synced" withheld). Walking prevBlock DOWNWARD
    // makes the whole persisted [tip-299..tip] run resident, so the floor is
    // savedTip-(SAVE_BLOCK_COUNT-1) and that entire class is simply resolvable
    // again — no band is surfaced at all. (It does NOT cure the deep-restore band:
    // 300 << CF_CONVOY_WINDOW, so a resumed deep descent still surfaces, correctly.)
    //
    // SET MEMBERSHIP IS LOAD-BEARING — BRPeerManagerFree frees `blocks` and
    // `orphans` SEPARATELY (BRSetApply(..., _setApplyFreeBlock) on each, :4634-4637),
    // so a block living in BOTH sets is DOUBLE-FREED. Every header this loop adds
    // to `blocks` is therefore removed from `orphans` first, keyed by its own
    // prevBlock (the `orphans` index). If some other block — a saved sibling on a
    // fork sharing the same parent, which BRSetAdd would have collapsed onto that
    // one key — is what actually sat under the key, it is put straight back, so it
    // stays owned by exactly one set too.
    //
    // `savedByHash` is a lookup index ONLY: it is needed because `orphans` is keyed
    // by prevBlock and the downward step needs a lookup BY blockHash. BRSetFree
    // releases only the hash table, never the items (unlike the BRSetApply pairs in
    // BRPeerManagerFree), so it never competes for ownership of a header.
#ifdef RESUME_FLOOR_UNFIXED
    // Pre-fix shape, built ONLY by the host-KAT red-before-green gate
    // (-DRESUME_FLOOR_UNFIXED). Chains FORWARD from the highest saved block:
    // looks for a child, finds none, exits after ONE iteration. Everything else
    // in the resume path stays live, so what is proven red is the DIRECTION of
    // the chaining, not the surrounding machinery.
    while (block) {
        BRSetAdd(manager->blocks, block);
        manager->lastBlock = block;
        orphan.prevBlock = block->prevBlock;
        BRSetRemove(manager->orphans, &orphan);
        orphan.prevBlock = block->blockHash;
        block = BRSetGet(manager->orphans, &orphan);
    }
#else
    if (block) {
        BRSet *savedByHash = BRSetNew(BRMerkleBlockHash, BRMerkleBlockEq, blocksCount);

        for (size_t i = 0; blocks && i < blocksCount; i++) BRSetAdd(savedByHash, blocks[i]);

        manager->lastBlock = block;   // the TOP of the run — set ONCE, not per step
                                      // (the forward loop's per-iteration assignment
                                      // ended on the highest block; walking down, that
                                      // is where we START, so it must not be re-assigned)

        // Bounded by blocksCount: a corrupt saved blob whose prevBlock links form a
        // cycle can never spin here, and the BRSetContains check stops the walk the
        // moment it would revisit a header already made resident.
        for (size_t i = 0; block && i < blocksCount; i++) {
            _BRPeerManagerInstallSavedBlock(manager, block);
            orphan.prevBlock = block->prevBlock;
            BRMerkleBlock *dropped = BRSetRemove(manager->orphans, &orphan);
            if (dropped && dropped != block) BRSetAdd(manager->orphans, dropped);   // a sibling: keep it owned
            block = BRSetGet(savedByHash, &block->prevBlock);
            if (block) {
                BRMerkleBlock *resident = BRSetGet(manager->blocks, block);
#ifdef RESUME_CHECKPOINT_STUB_UNFIXED
                if (resident) block = NULL;
#else
                BRMerkleBlock *checkpoint = BRSetGet(manager->checkpoints, block);
                if (resident && resident != checkpoint) block = NULL;
#endif
            }

        }

#if !(defined(RESIDENT_REPLACE_OWNER_UNFIXED) && RESIDENT_REPLACE_OWNER_UNFIXED)   // (the reference arm leaves a displaced sibling unowned)
        // Every saved header was adopted above. One that the walk did not make resident and
        // that the parentless set no longer holds -- a saved header sharing a parent with a
        // later one in the array, displaced by it at the insert above -- is in savedByHash
        // only, which frees nothing. Give it its one owner now: pointer identity, so a header
        // that IS resident in a set (or that replaced a checkpoint stub) is never touched.
        for (size_t i = 0; blocks && i < blocksCount; i++) {
            if (BRSetGet(manager->blocks, blocks[i]) != blocks[i] &&
                BRSetGet(manager->orphans, blocks[i]) != blocks[i] &&
                BRSetGet(manager->checkpoints, blocks[i]) != blocks[i]) {
                BRMerkleBlockFree(blocks[i]);
            }
        }
#endif

        BRSetFree(savedByHash);
    }
#endif  // RESUME_FLOOR_UNFIXED

    // Seed the orphan-bound byte accounting from whatever the resume left resident in
    // manager->orphans, so the running total the relay path maintains starts exact.
    manager->orphanBytes = 0;
    {
        BRMerkleBlock *ob = NULL;
        while ((ob = BRSetIterate(manager->orphans, ob)) != NULL)
            manager->orphanBytes += _BRMerkleBlockResidentBytes(ob);
    }

    if (startSyncFrom) {
        manager->lastBlock = startSyncFrom;
    }

    BRWalletSetBlockHeight(manager->wallet, manager->lastBlock->height);   // the initial verified tip
#ifndef SEND_GATE_RED_MANAGER_MARK
    // The send gate's mark (BRSendGate.h): a wallet object that already has one -- from an earlier manager, from
    // its loaded transactions, from the platform -- may have stood on blocks above this start, on a branch this
    // manager cannot vouch for. Nothing above the start block is verified here until this manager verifies it.
    BRWalletLowerVerifiedMark(manager->wallet, manager->lastBlock->height);
#endif
    
    printf("BITCOIN_TESTNET=%d\n", BITCOIN_TESTNET);
    
    printf("Starting sync from height: %d\n", manager->lastBlock->height);
    printf("Starting sync from timestamp: %d\n", manager->lastBlock->timestamp);
    
    array_new(manager->txRelays, 10);
    array_new(manager->txRequests, 10);
    array_new(manager->txRejects, 10);
    array_new(manager->publishedTx, 10);
    array_new(manager->publishedTxHashes, 10);
    array_new(manager->pendingAnswers, 4);
    array_new(manager->dandelionPeers, 4);
    manager->dandelionEnabled = 1;   // default on; Kotlin overrides from the saved setting
    pthread_mutex_init(&manager->lock, NULL);
    manager->threadCleanup = _dummyThreadCleanup;
    // Initialize the lock-free UI status mirrors (safe here: manager is single-threaded
    // until Connect spawns peer threads). Without this the overlay reads 0 for
    // height/syncMode until the first block lands.
    _BRPeerManagerRefreshCachedStatus(manager);
    return manager;
}

// --- BIP 158 helpers ------------------------------------------------------
//
// All helpers below assume the caller holds manager->lock.

// Walk manager->lastBlock backwards via prevBlock until we reach `height`,
// returning the block hash at that height. Returns UINT256_ZERO if the
// height is outside the in-memory window. Bounded by the local chain
// length so it is at most O(chainLength).
static UInt256 _BRPeerManagerBlockHashAtHeight(BRPeerManager *manager, uint32_t height)
{
    BRMerkleBlock *b = manager->lastBlock;
    while (b && b->height > height) {
        b = BRSetGet(manager->blocks, &b->prevBlock);
    }
    if (b && b->height == height) return b->blockHash;
    return UINT256_ZERO;
}

// ---- MAIN-CHAIN HASH AT HEIGHT, INDEXED -------------------------------------
// The same answer as _BRPeerManagerBlockHashAtHeight, without its cost per call. That walk takes (tip - height)
// lookups, and the INT-2026-10-09-D checks ask it for every filter match and every delivered wallet tx, at heights
// that sit deep below the tip during a long scan. This keeps the main-chain hash at every height that is a multiple
// of MAIN_INDEX_STRIDE, from the tip down, so a query walks at most one stride from an entry.
//   - Every entry is an ancestor of the tip it was recorded under: a block's ancestors are fixed by its header.
//   - Before use, that tip must still be lastBlock, or an ancestor of it (checked by walking down from lastBlock to
//     its height; the entries that walk passes are added on top). Anything else (a reorg, a rewind) drops the index.
//   - An entry whose block is no longer resident is answered by the full walk.
// Entries are added as walks pass them, so the index costs nothing until it is asked, and each header the tip
// advances by is walked at most twice. Caller holds manager->lock.
static void _BRPeerManagerMainIndexNoteLocked(BRPeerManager *manager, const BRMerkleBlock *b)
{
    size_t n = manager->mainIndexCount;

    // the next entry down is at mainIndexTop - n*MAIN_INDEX_STRIDE
    if (n < MAIN_INDEX_MAX && manager->mainIndexTop >= n*MAIN_INDEX_STRIDE &&
        b->height == manager->mainIndexTop - n*MAIN_INDEX_STRIDE) {
        manager->mainIndex[n] = b->blockHash;
        manager->mainIndexCount = n + 1;
    }
}

static UInt256 _BRPeerManagerMainHashAtHeightLocked(BRPeerManager *manager, uint32_t height)
{
    BRMerkleBlock *tip = manager->lastBlock, *b;

    if (! tip || height > tip->height) return UINT256_ZERO;

    if (manager->mainIndexCount > 0 && ! UInt256Eq(manager->mainIndexTip, tip->blockHash)) {
        int kept = 0;

        if (tip->height >= manager->mainIndexTipHeight &&
            tip->height - manager->mainIndexTipHeight <= MAIN_INDEX_MAX*MAIN_INDEX_STRIDE) {
            size_t m = 0;   // entry heights above mainIndexTop, up to the new tip

            for (b = tip; b && b->height > manager->mainIndexTipHeight; b = BRSetGet(manager->blocks, &b->prevBlock)) {
                if (b->height % MAIN_INDEX_STRIDE == 0 && b->height > manager->mainIndexTop) m++;
            }

            if (b && UInt256Eq(b->blockHash, manager->mainIndexTip)) {   // lastBlock extends the indexed tip
                kept = 1;

                if (m > 0) {   // shift the old entries down by m and write the new ones above them, highest first
                    size_t keep = (manager->mainIndexCount + m <= MAIN_INDEX_MAX) ? manager->mainIndexCount :
                                  (MAIN_INDEX_MAX > m ? MAIN_INDEX_MAX - m : 0);
                    size_t k = 0;

                    memmove(&manager->mainIndex[m], &manager->mainIndex[0], keep*sizeof(manager->mainIndex[0]));
                    for (b = tip; b && k < m; b = BRSetGet(manager->blocks, &b->prevBlock)) {
                        if (b->height % MAIN_INDEX_STRIDE == 0 && b->height > manager->mainIndexTop) {
                            manager->mainIndex[k++] = b->blockHash;
                        }
                    }

                    if (k == m) {
                        manager->mainIndexTop += (uint32_t)m*MAIN_INDEX_STRIDE;
                        manager->mainIndexCount = m + keep;
                    }
                    else kept = 0;   // the second walk did not see what the first did: start over
                }

                manager->mainIndexTip = tip->blockHash;
                manager->mainIndexTipHeight = tip->height;
            }
        }

        if (! kept) manager->mainIndexCount = 0;
    }

    if (manager->mainIndexCount == 0) {   // start an index under this tip; the walk below adds its entries
        manager->mainIndexTip = tip->blockHash;
        manager->mainIndexTipHeight = tip->height;
        manager->mainIndexTop = tip->height - tip->height % MAIN_INDEX_STRIDE;
    }

    // start from the lowest entry at or above the height (the tip when there is none)
    b = tip;
    if (manager->mainIndexCount > 0 && height <= manager->mainIndexTop) {
        size_t k = (manager->mainIndexTop - height)/MAIN_INDEX_STRIDE;   // entry k is at or above the height

        if (k >= manager->mainIndexCount) k = manager->mainIndexCount - 1;
        b = BRSetGet(manager->blocks, &manager->mainIndex[k]);
        if (! b) return _BRPeerManagerBlockHashAtHeight(manager, height);   // no longer resident: the full walk
    }

    while (b && b->height > height) {
        _BRPeerManagerMainIndexNoteLocked(manager, b);
        b = BRSetGet(manager->blocks, &b->prevBlock);
    }

    if (b && b->height == height) {
        _BRPeerManagerMainIndexNoteLocked(manager, b);
        return b->blockHash;
    }

    return UINT256_ZERO;
}

#if CF_LEDGER_DRIVE_REREQUEST
// Resolve N heights to block hashes in ONE descent from lastBlock. Equivalent to
// calling _BRPeerManagerBlockHashAtHeight for each height, but O(chainLen) once
// instead of O(chainLen)*N. Per-call scratch, no persistent state, correct-by-
// construction from the current chain view. outHashes[i] corresponds to
// heights[i] (UINT256_ZERO if the height is above the tip or not in the
// in-memory window). heights[] may be unsorted and may contain duplicates.
// Caller must hold manager->lock.
//
// A persistent height->hash index was deliberately REJECTED (a stale entry
// would hand getcfilters a wrong stop-hash = silent wrong-range fetch); this
// per-call resolver is correct-by-construction and cannot go stale.
static void _BRPeerManagerResolveHashesAtHeightsLocked(BRPeerManager *manager,
                                                       const uint32_t *heights, size_t n,
                                                       UInt256 *outHashes)
{
    if (n == 0 || heights == NULL || outHashes == NULL) return;

    // Default every slot to ZERO up front: an early return (malloc failure) or a
    // height that never matches leaves the clean "not found" sentinel, not garbage.
    for (size_t i = 0; i < n; i++) outHashes[i] = UINT256_ZERO;

    // Per-call scratch of (height, originalIndex) pairs. No persistent state, so
    // a reorg between ticks can never resurface a stale hash. n is bounded by the
    // residual tick's CF_REREQ_BATCH_PER_TICK-derived range count, but malloc/free
    // per call keeps this correct for any n with no fixed-cap overflow risk.
    typedef struct { uint32_t height; size_t idx; } cfResolveReq;
    cfResolveReq *req = malloc(n * sizeof(*req));
    if (req == NULL) return; // outHashes already all-ZERO -> safe conservative no-op
    for (size_t i = 0; i < n; i++) { req[i].height = heights[i]; req[i].idx = i; }

    // Insertion sort DESCENDING by height. n is small (the CF residual batch) and
    // this O(n^2) sort is independent of chain length, so it is dwarfed by the
    // single O(chainLen) descent below — the whole point of batching.
    for (size_t i = 1; i < n; i++) {
        cfResolveReq key = req[i];
        size_t j = i;
        while (j > 0 && req[j - 1].height < key.height) { req[j] = req[j - 1]; j--; }
        req[j] = key;
    }

    // ONE descent from lastBlock. Because the requested heights are now
    // non-increasing, the walk pointer only ever moves DOWN — each height
    // continues from where the previous (higher) one stopped. `b` is always on
    // lastBlock's prevBlock chain, so continuing is identical to restarting from
    // lastBlock: it reaches exactly the blocks N independent naive walks would,
    // including hitting the SAME severed prevBlock link (-> ZERO) on a gap and
    // NEVER an orphan/fork block off the main chain.
    BRMerkleBlock *b = manager->lastBlock;
    for (size_t k = 0; k < n; k++) {
        uint32_t h = req[k].height;
        while (b && b->height > h) b = BRSetGet(manager->blocks, &b->prevBlock);
        if (b && b->height == h) outHashes[req[k].idx] = b->blockHash;
        // else: leave the pre-set UINT256_ZERO (above tip, off the bottom, or a
        // severed link) — byte-identical to what _BRPeerManagerBlockHashAtHeight
        // returns for that height.
    }

    free(req);
}
#endif // CF_LEDGER_DRIVE_REREQUEST

// Returns 1 if the peer is eligible to serve BIP 158 messages given the
// manager's current sync mode, 0 otherwise.
static int _BRPeerManagerPeerSupportsCompactFilters(BRPeerManager *manager, BRPeer *peer)
{
    if (manager->syncMode == BR_SYNC_MODE_BLOOM_ONLY) return 0;
    if (!peer) return 0;
    return (peer->services & SERVICES_NODE_COMPACT_FILTERS) == SERVICES_NODE_COMPACT_FILTERS ? 1 : 0;
}

// Pick any connected filter-capable peer (returns NULL if none). Used
// to kick the cfheaders driver from non-peer-scoped contexts (e.g. when
// header sync catches up to the auto-fetch start height after a fresh
// boot). Caller must hold manager->lock.
static BRPeer *_BRPeerManagerAnyFilterCapablePeer(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (! BRPeerIsSocketOpen(p)) continue; // skip dead-socket zombie — don't hand the driver a dead peer
        if (_BRPeerManagerPeerSupportsCompactFilters(manager, p)) return p;
    }
    return NULL;
}

// Returns a connected filter-capable peer NOT already tried for the current
// cfheaders batch (i.e. not in manager->cfTriedPeers). This is how the driver
// cycles through ALL filter peers on successive timeouts instead of alternating
// two. Returns NULL when every connected filter peer has been tried. Caller must
// hold manager->lock.
static BRPeer *_BRPeerManagerNextUntriedFilterPeer(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (! BRPeerIsSocketOpen(p)) continue; // skip dead-socket zombie — rotate onto a live filter peer
        if (!_BRPeerManagerPeerSupportsCompactFilters(manager, p)) continue;
        int tried = 0;
        for (uint8_t k = 0; k < manager->cfTriedCount; k++) {
            if (UInt128Eq(manager->cfTriedPeers[k], p->address)) { tried = 1; break; }
        }
        if (!tried) return p;
    }
    return NULL;
}

// Self-heal for a cfheaders batch on which EVERY connected filter peer has stalled:
// disconnect the last-tried filter peer so the manager dials a fresh filter node in
// its place (what a manual app-restart used to do, but automatic). Dropping just one
// per stall round keeps the rest of the pool up while the set gradually refreshes.
// Caller must hold manager->lock (BRPeerDisconnect under the lock is the existing
// pattern in _peerConnected / _peerRelayedBlock; _peerDisconnected fires async).
static void _BRPeerManagerDropStalledFilterPeer(BRPeerManager *manager)
{
    if (UInt128IsZero(manager->cfHeadersPeerAddr)) return;
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (UInt128Eq(p->address, manager->cfHeadersPeerAddr)) {
            peer_log(p, "cfheaders: whole filter set stalled on batch — dropping this peer to force a fresh one");
            BRPeerDisconnectTagged(p, BR_DISC_TAG_CF_STALL);
            return;
        }
    }
}

// Drive the cfheaders fetch loop. Asks `peer` for the next batch
// starting at chain->NextHeight, capped at MAX_CFHEADERS_RESULTS and at
// the manager's known tip. No-op if the chain is already caught up or
// the peer is not filter-capable. If no chain exists yet, the first batch
// request runs anyway with startHeight=0 — the chain is created lazily in
// _peerRelayedCFHeaders when the response lands.
// If an in-flight cfheaders request gets no response within this many seconds
// (peer dropped, slow link), the serialization guard releases so another peer
// can retry the same batch.
#define CF_HEADERS_REQUEST_TIMEOUT_SECS 5
// Tor circuits are slow to establish and high-latency; a 5s timeout mis-punishes
// a good-but-slow filter peer, churning peer rotation and forcing expensive
// circuit re-dials that push our thin fleet toward a 0-peer wedge. Widen the CF
// request timeout while a SOCKS proxy (Tor) is active. (R4, Neutrino review.)
#define CF_HEADERS_REQUEST_TIMEOUT_TOR_SECS 20
#define CF_REQUEST_TIMEOUT_SECS() (BRPeerHasSocksProxy() ? CF_HEADERS_REQUEST_TIMEOUT_TOR_SECS : CF_HEADERS_REQUEST_TIMEOUT_SECS)

// PACED-CONVOY GATE, getcfheaders half (spec Part A). `isConvoyAdvance` is
// supplied per CALL SITE — this function serves both roles and the classification
// is NOT re-derivable from inside it:
//   isConvoyAdvance = 1 (GATEABLE, races the tip):
//     * continuation on a clean cfheaders append (_peerRelayedCFHeaders)
//     * the block-extend kick in _peerRelayedBlock
//   isConvoyAdvance = 0 (NEVER gated — suppressing one wedges sync forever):
//     * sync-start on filter-capable peer connect (_BRPeerManagerOnFilterCapablePeerConnected)
//     * floor re-anchor recovery (_BRPeerManagerReanchorAtFloorLocked)
// Two more never-gated paths are structural rather than call-site-tagged: the
// TIMEOUT RETRY is a branch INSIDE this function (isTimeoutRetry below, excluded
// from the gate condition), and the CONTINUITY PROBE sends via
// _BRPeerManagerProbeOtherFilterPeersForCFHeaders -> BRPeerSendGetCFHeaders
// directly, never through here.

// CF-UNSOLICITED. Remember that `peer` is asked for the filter headers [start .. stop]. Caller holds manager->lock.
static void _cfHeadersAskNoteLocked(BRPeerManager *manager, const BRPeer *peer, uint8_t filterType, uint32_t start,
                                    uint32_t stop, UInt256 stopHash)
{
    size_t k = 0;
    for (size_t i = 1; i < CF_HEADERS_ASK_MAX && manager->cfHeadersAsks[k].seq != 0; i++) {
        if (manager->cfHeadersAsks[i].seq < manager->cfHeadersAsks[k].seq) k = i;   // a free slot, else the oldest
    }
    manager->cfHeadersAsks[k] = (BRCFHeadersAsk) { .address = peer->address, .port = peer->port,
        .filterType = filterType, .start = start, .stop = stop, .stopHash = stopHash, .seq = ++manager->cfHeadersAskSeq };
}

// Send getcfheaders [start .. stop] to `peer`. Every getcfheaders whose answer may extend, anchor or contradict the
// chain goes out through here. Caller holds manager->lock.
static void _cfHeadersAskLocked(BRPeerManager *manager, BRPeer *peer, uint8_t filterType, uint32_t start, uint32_t stop,
                                UInt256 stopHash)
{
    _cfHeadersAskNoteLocked(manager, peer, filterType, start, stop, stopHash);
    BRPeerSendGetCFHeaders(peer, filterType, start, stopHash);
}

// Forget what `peer` was asked (its connection closed), or with NULL what everyone was (the chain the questions were
// about is gone). Caller holds manager->lock.
static void _cfHeadersAskForgetLocked(BRPeerManager *manager, const BRPeer *peer)
{
    for (size_t i = 0; i < CF_HEADERS_ASK_MAX; i++) {
        BRCFHeadersAsk *a = &manager->cfHeadersAsks[i];
        if (! peer || (UInt128Eq(a->address, peer->address) && a->port == peer->port)) a->seq = 0;
    }
}

// Is this cfheaders batch the whole answer to a request `peer` still owes us? If so take the request off the list, so
// that it is answered once, and return 1 with it in `ask`. Caller holds manager->lock.
static int _cfHeadersAskTakeLocked(BRPeerManager *manager, const BRPeer *peer, uint8_t filterType, UInt256 stopHash,
                                   size_t count, BRCFHeadersAsk *ask)
{
    for (size_t i = 0; i < CF_HEADERS_ASK_MAX; i++) {
        BRCFHeadersAsk *a = &manager->cfHeadersAsks[i];
        if (a->seq == 0 || a->port != peer->port || ! UInt128Eq(a->address, peer->address)) continue;
        if (a->filterType != filterType || ! UInt256Eq(a->stopHash, stopHash)) continue;
        if (count != (size_t)(a->stop - a->start) + 1) continue;
        *ask = *a;
        a->seq = 0;
        return 1;
    }
    return 0;
}

static void _BRPeerManagerRequestNextCFHeaders(BRPeerManager *manager, BRPeer *peer, int isConvoyAdvance)
{
    if (!_BRPeerManagerPeerSupportsCompactFilters(manager, peer)) return;
    if (!manager->lastBlock) return;

    // No chain yet → start from the configured wallet birth height (TOFU).
    // Genesis (next=0) would force a full-chain backfill we don't want.
    uint32_t next;
    if (manager->compactFilterChain) {
        next = BRCompactFilterChainNextHeight(manager->compactFilterChain);
    } else {
        next = manager->autoFetchCFiltersEnabled
               ? manager->autoFetchCFiltersStart
               : 0;
    }
    uint8_t filterType = manager->compactFilterChain
                         ? BRCompactFilterChainType(manager->compactFilterChain)
                         : FILTER_TYPE_BASIC;
    uint32_t tip = manager->lastBlock->height;
    if (next > tip) return; // already caught up

    // Serialize: if a batch covering `next` is already in flight and hasn't
    // timed out, don't send a duplicate. The driver is kicked on every
    // block-extend during the initial sync; without this it fires the same
    // [next..batchEnd] request at several filter peers, and the late
    // responses fail the continuity check (chain already moved) and get those
    // peers marked misbehavin' and disconnected — stalling cfheaders entirely.
    if (manager->cfHeadersRequestedThrough >= next &&
        (time(NULL) - manager->cfHeadersRequestTime) < CF_REQUEST_TIMEOUT_SECS()) {
        return;
    }

    // We got past the guard with a request already outstanding for this height only
    // if it timed out (the guard's < TIMEOUT arm is what would have returned). That
    // means the peer we last sent to never answered — rotate away from it below.
    int isTimeoutRetry = (manager->cfHeadersRequestedThrough >= next);

    uint32_t batchEnd = next + (MAX_CFHEADERS_RESULTS - 1);
    if (batchEnd > tip) batchEnd = tip;

    UInt256 stopHash = _BRPeerManagerBlockHashAtHeight(manager, batchEnd);
    if (UInt256IsZero(stopHash)) {
        // batchEnd is below the walkable block-header floor, so its hash can't be
        // resolved and the whole [next..batchEnd] batch is unreachable. This is the
        // post-rescan case: the rebuild armed the CF start (autoFetchCFiltersStart)
        // below the checkpoint the block-header chain actually anchored at. Headers
        // only walk back to their anchoring checkpoint — there is no block hash below
        // it — and CF scanning below the block floor is impossible anyway (no
        // in-memory block to match a filter against). So snap the CF start UP to the
        // resolvable block floor and retry, instead of busy-looping "no block hash for
        // height H, deferring" forever.
        //
        // ⚠️ THE OLD RATIONALE HERE WAS FALSE AND IS CORRECTED (paced-convoy C-1).
        // It read: "The floor is <= the wallet's birth height (the header chain
        // anchors at the last checkpoint at/before wallet birth), so this never skips
        // a wallet transaction." That holds only on a FRESH sync. On a RESUME the
        // header chain anchors just under the SAVED TIP, not at a checkpoint
        // (BRPeerManagerNewEx makes only the persisted
        // [savedTip-(SAVE_BLOCK_COUNT-1) .. savedTip] run resident) — the floor is then far ABOVE the wallet's
        // birth height and this snap DOES skip history. A stale rationale on a safety
        // guard is how the guard gets deleted later by someone who believes it, so:
        // the snap still happens, but the skipped band is now SURFACED below.
        // (Fix wave R2 moved that resume floor down to savedTip-(SAVE_BLOCK_COUNT-1);
        // it is still far above a deep-restore birth height, so nothing here changes.)
        uint32_t floor = _BRPeerManagerBlockFloor(manager);
        if (floor > next) {
            uint32_t lowestBefore = _cfConvoyScanArmed(manager)
                                    ? BRCFScanLedgerLowestNeededHeight(&manager->cfLedger) : 0;
            if (lowestBefore > 0 && lowestBefore < floor) {
                _BRPeerManagerSurfaceUnscannableLocked(manager, lowestBefore, floor,
                                                       "cfheaders floor mismatch");
                return;
            }

            uint32_t restart = (lowestBefore > floor) ? lowestBefore : floor;
            peer_log(peer, "cfheaders: rebuilding filter chain at recoverable scan frontier %u "
                     "(block floor %u)", restart, floor);
            if (manager->compactFilterChain) {
                BRCompactFilterChainFree(manager->compactFilterChain);
                manager->compactFilterChain = NULL;
            }
            manager->autoFetchCFiltersEnabled  = 1;
            manager->autoFetchCFiltersStart    = restart;
            manager->autoFetchCFiltersThrough  = restart > 0 ? restart - 1 : 0;
            _BRPeerManagerReinitCFLedgerLocked(manager, restart);   // keeps a band surfaced this tick
            _cfHeadersAskForgetLocked(manager, NULL);
            _cfBackCutLocked(manager, 0);
            _BRPeerManagerClearSolicitedBlocksLocked(manager); // C1: in-flight solicitations belong to the scan just replaced
#if CF_LEDGER_DRIVE_REREQUEST
            BRCFScanLedgerClearFilterBuffer(&manager->cfLedger);
#endif
            manager->cfHeadersRequestedThrough = 0;
            next     = restart;
            batchEnd = next + (MAX_CFHEADERS_RESULTS - 1);
            if (batchEnd > tip) batchEnd = tip;
            stopHash = _BRPeerManagerBlockHashAtHeight(manager, batchEnd);
        }
        if (UInt256IsZero(stopHash)) {
            peer_log(peer, "cfheaders: no block hash for height %u, deferring", batchEnd);
            return;
        }
    }

    // ---- PACED-CONVOY GATE (spec Part A) -----------------------------------
    // Deliberately placed BELOW the isTimeoutRetry determination and BELOW the
    // floor-snap/re-anchor branch above, so neither recovery path is ever
    // suppressed:
    //   * a TIMEOUT RETRY is excluded explicitly (`! isTimeoutRetry`) — the
    //     previous request went unanswered, so re-sending it is recovery, not an
    //     advance;
    //   * a FLOOR SNAP has already run by this point and freed compactFilterChain,
    //     which opens the window predicate via the NULL-chain carve-out, so the
    //     re-anchored request continues out on this same pass.
    // Suppressing here (rather than at BRPeerSendGetCFHeaders) also leaves
    // cfHeadersRequestedThrough / cfHeadersRequestTime untouched, so a held
    // advance records no phantom in-flight batch and the next tick re-evaluates
    // cleanly. The KeepAlive convoy driver re-issues the advance once the scan
    // frontier climbs back inside the window.
    if (isConvoyAdvance && ! isTimeoutRetry && CF_CONVOY_CFH_GATED(manager)) {
        return;
    }

    // On a timeout retry, cycle to a filter peer we haven't tried yet for THIS batch.
    // The block-extend kick always hands us the same deterministic peer, so without
    // rotation one blackholing filter node pins cfheaders at a height forever. We track
    // every tried peer (cfTriedPeers) so successive timeouts walk through ALL connected
    // filter peers, not just alternate two. When the whole connected filter set has been
    // tried and none answered, self-heal: drop one stalled peer so a fresh filter node
    // connects, then start a new round. Falls back to `peer` if nothing better exists.
    BRPeer *reqPeer = peer;
    if (isTimeoutRetry) {
        if (!UInt128IsZero(manager->cfHeadersPeerAddr) &&
            manager->cfTriedCount < (uint8_t)(sizeof(manager->cfTriedPeers)/sizeof(manager->cfTriedPeers[0]))) {
            int present = 0;
            for (uint8_t k = 0; k < manager->cfTriedCount; k++) {
                if (UInt128Eq(manager->cfTriedPeers[k], manager->cfHeadersPeerAddr)) { present = 1; break; }
            }
            if (!present) manager->cfTriedPeers[manager->cfTriedCount++] = manager->cfHeadersPeerAddr;
        }

        BRPeer *alt = _BRPeerManagerNextUntriedFilterPeer(manager);
        if (!alt) {
            // Every connected filter peer tried, all stalled. Drop one for a fresh
            // peer ONLY while we'd keep a safe floor of filter peers — otherwise a
            // batch that NO peer can serve (e.g. a contested cfheaders range during a
            // rescan) turns a batch-level stall into a fleet-wipe: the drop primitive
            // has no min-peer guard, so it shreds one filter peer per full rotation
            // and drains the pool to 0, then oscillates 0↔few against the keepalive
            // forever. Below the floor, keep retrying on the survivors and let the
            // keepalive grow the pool back instead of racing a shredder.
            if (_BRPeerManagerConnectedFilterPeerCount(manager) > CF_MIN_FILTER_PEERS) {
                _BRPeerManagerDropStalledFilterPeer(manager);
                manager->cfTriedCount = 0;
                alt = _BRPeerManagerNextUntriedFilterPeer(manager);
            }
        }
        if (alt) {
            peer_log(alt, "cfheaders: rotating to untried filter peer for batch [%u..%u]", next, batchEnd);
            reqPeer = alt;
        }
    }

    if (!_BRPeerManagerPeerSupportsCompactFilters(manager, reqPeer)) return; // no usable filter peer this pass

    peer_log(reqPeer, "cfheaders: requesting [%u..%u] (%u headers)",
             next, batchEnd, batchEnd - next + 1);
    _cfHeadersAskLocked(manager, reqPeer, filterType, next, batchEnd, stopHash);
    _cfServedNoteSend(manager, reqPeer, CF_SERVED_HDR);   // OWNNODE-LIVE
    manager->cfHeadersRequestedThrough = batchEnd;
    manager->cfHeadersRequestTime = time(NULL);
    manager->cfHeadersPeerAddr = reqPeer->address;
}

// Is `p` already in the disagreed set? A peer is its address AND its port: two
// nodes behind one IP (e.g. :12024 and :13024 on the same host) are two peers, and
// counting them once undercounts honest agreement. Caller holds manager->lock.
static int _cfDisagreedContains(BRPeerManager *manager, const BRPeer *p)
{
    for (uint8_t k = 0; k < manager->cfDisagreedCount; k++) {
        if (! UInt128Eq(manager->cfDisagreedPeers[k], p->address)) continue;
#ifndef CF_DISAGREER_PORT_UNFIXED
        if (manager->cfDisagreedPorts[k] != p->port) continue;
#endif
        return 1;
    }
    return 0;
}

// How many distinct hosts (network groups) among the disagreers claim `prev`. Caller holds manager->lock.
static uint8_t _cfDisagreedHosts(const BRPeerManager *manager, UInt256 prev)
{
    uint8_t hosts = 0;
    for (uint8_t j = 0; j < manager->cfDisagreedCount; j++) {
        if (! UInt256Eq(prev, manager->cfDisagreedPrev[j])) continue;
        int seen = 0;
        for (uint8_t k = 0; k < j && ! seen; k++) {
#ifdef CF_CKPT_G5R2_UNFIXED
            int sameHost = UInt128Eq(manager->cfDisagreedPeers[k], manager->cfDisagreedPeers[j]);
#else
            int sameHost = _BRAddressNetGroup(manager->cfDisagreedPeers[k]) ==
                           _BRAddressNetGroup(manager->cfDisagreedPeers[j]);
#endif
            seen = UInt256Eq(prev, manager->cfDisagreedPrev[k]) && sameHost;
        }
        if (! seen) hosts++;
    }
    return hosts;
}

// On the FIRST continuity mismatch (one disagreer recorded, still below the
// re-anchor threshold), actively ask every OTHER connected filter peer about the
// SAME contested batch. Their responses are continuity-checked against our
// (divergent) tip too, so distinct disagreers accumulate to K within ~one round
// trip — instead of waiting for the driver to rotate peers, which it won't once a
// post-restore block rescan resets the block tip below cfTip and the driver goes
// dormant (next > tip). Each probe replays the exact getcfheaders the current
// peer just answered, so the replies align with our expected start height (the
// alignment guard in _peerRelayedCFHeaders rejects any that arrive after a
// re-anchor has already moved the chain). Peers already in the disagreed set are
// skipped, so this can't storm. Assumes manager->lock is held.
static void _BRPeerManagerProbeOtherFilterPeersForCFHeaders(BRPeerManager *manager, BRPeer *current,
                                                            uint8_t filterType, uint32_t startHeight,
                                                            uint32_t stopHeight, UInt256 stopHash)
{
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerEq(p, current)) continue;
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (! _BRPeerManagerPeerSupportsCompactFilters(manager, p)) continue;

        if (_cfDisagreedContains(manager, p)) continue;

        peer_log(p, "cfheaders: probing contested batch [%u..stop %s] to confirm divergence",
                 startHeight, log_u256_hex_encode(stopHash));
        _cfHeadersAskLocked(manager, p, filterType, startHeight, stopHeight, stopHash);
    }
}

// Consecutive diverged cfheaders rounds tolerated while only one filter peer is
// connected before forcing a re-anchor. With a single peer the K-distinct-
// disagreers path (CF_CONTINUITY_REANCHOR_K) can never fire — the probe loop
// reaches no other filter peer — so this is the escape hatch. Overall still
// bounded by CF_CONTINUITY_REANCHOR_MAX total re-anchors per session.
#define CF_SINGLE_PEER_REANCHOR_ROUNDS 3

// G5-QUORUM: the cfheaders driver's hold after a refused lone-peer round, doubling per stall.
#define CF_LONE_STALL_BACKOFF_MIN_SECS 30u
#define CF_LONE_STALL_BACKOFF_MAX_SECS 600u

// Count connected peers eligible to serve BIP 158 messages in the current sync
// mode. Mirrors the per-peer guards in the active-probe loop above
// (_BRPeerManagerProbeOtherFilterPeersForCFHeaders). Caller must hold manager->lock.
static int _BRPeerManagerConnectedFilterPeerCount(BRPeerManager *manager)
{
    int n = 0;
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (! _BRPeerManagerPeerSupportsCompactFilters(manager, p)) continue;
        n++;
    }
    return n;
}

// Task 4 (cfcheckpt-active-rejection) — close the single-peer-liar hole. Both
// re-anchor triggers below (the K-distinct-disagreers quorum path and the
// single-peer escape hatch) exist to recover when OUR chain is the divergent
// outlier. But if a pinned mainnet filter-header checkpoint falls at or below
// the contested height AND our own committed chain's header there matches the
// pin exactly, our chain is independently proven correct at that point — a
// disagreeing peer (quorum or lone) is the one that's wrong, whether lying or
// stuck on a fork. Vetoing the re-anchor there closes the hole where a single
// lying peer (CF_SINGLE_PEER_REANCHOR_ROUNDS consecutive diverged rounds)
// could otherwise force the wallet off a checkpoint-confirmed chain and onto
// its fork. Returns 0 (do not veto — proceed with the re-anchor) whenever the
// checkpoint can't vouch for us: mainnet-only, no checkpoint at/below
// `contested`, chain not yet resident that far, or our own header there
// simply doesn't match (i.e. WE are the ones off the confirmed chain, and
// re-anchoring away is the correct call). Caller must hold manager->lock.
static int _BRPeerManagerCheckpointConfirmsOurChainLocked(BRPeerManager *manager, uint32_t contested)
{
    if (manager->params->standardPort != BRMainNetParams.standardPort) return 0;
#ifndef CF_VETO_TIP_UNFIXED
    // Checkpoints vouch only for the historical region up to the top pin; above it
    // (the tip region) they say nothing, so a tip-region divergence must fall through
    // to the quorum path (design Piece 2). Without this, a historical checkpoint match
    // vetoes a legitimate tip re-anchor and bans honest peers — the near-tip wedge.
    if (contested > BRCFTopCheckpointHeight()) return 0;
#endif
    const BRCFCheckpoint *cp = BRCFHighestCheckpointAtOrBelow(contested);
    if (! cp) return 0;
    if (BRCompactFilterChainCount(manager->compactFilterChain) == 0) return 0;
    if (BRCompactFilterChainStartHeight(manager->compactFilterChain) > cp->height) return 0;
    return UInt256Eq(BRCompactFilterChainHeader(manager->compactFilterChain, cp->height),
                     cp->filterHeader);
}

// --- BIP 158 peer callbacks -----------------------------------------------

static void _peerRelayedCFHeaders(void *info, uint8_t filterType, UInt256 stopHash,
                                  UInt256 prevFilterHeader,
                                  const UInt256 *filterHashes, size_t count)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    MGR_LOCK(manager);

    // G5-QUORUM: the answer to this peer's outstanding single-height re-check probe is judged as a corroboration
    // and consumed here -- never appended, never taken for a sync batch, never touching the sync driver's state.
    if (_cfCkTakeProbeAnswerLocked(manager, peer, filterType, stopHash, prevFilterHeader, filterHashes, count)) {
        MGR_UNLOCK(manager);
        return;
    }

#ifndef CF_EMPTY_BATCH_UNFIXED
    // An empty batch is not progress (4.1.2 row 26, bobverga 1a163a2c). It returned OK before continuity,
    // so the handler reset cfTriedCount, credited the peer as serving filters and asked the same peer
    // again: one peer answering empty stalled CF sync for the session (and, with no chain yet, anchored a
    // fresh one on its word). Every getcfheaders this wallet sends covers a non-empty range, so an empty
    // answer is not a valid one: no credit, no anchor, and the peer goes, as for a batch that contradicts.
    if (count == 0) {
        peer_log(peer, "cfheaders: empty batch -- not progress, dropping peer");
        manager->cfHeadersRequestedThrough = 0;   // the range is asked again, of another peer
        _BRPeerManagerPeerMisbehavin(manager, peer);
        MGR_UNLOCK(manager);
        return;
    }
#endif

#ifndef CF_UNSOLICITED_UNFIXED
    // CF-UNSOLICITED. INVARIANT: a batch enters the filter-header chain only as the answer to a request of ours: the
    // peer we asked (address and port), a request it has not answered yet, the whole range asked for, and a stop block
    // that is still our main chain's at that height. That holds for a new chain's first batch and for the divergence
    // probes too. Anything else is dropped here and touches nothing: not the chain, not the driver's request (its
    // timeout and rotation run on), not the peer's standing, because an honest answer can arrive after we moved on.
    BRCFHeadersAsk ask;
    if (! _cfHeadersAskTakeLocked(manager, peer, filterType, stopHash, count, &ask)) {
        peer_log(peer, "cfheaders: %zu header(s) ending at %s answer no request to this peer — ignoring", count,
                 log_u256_hex_encode(stopHash));
        _cfServedNoteAnswered(manager, peer, CF_SERVED_HDR);   // OWNNODE-LIVE: it did send headers, perhaps late
        MGR_UNLOCK(manager);
        return;
    }
    // The driver's request in flight, not one it has moved on from: when its answer is of no use, ask again at once.
    int current = (ask.stop == manager->cfHeadersRequestedThrough && UInt128Eq(peer->address, manager->cfHeadersPeerAddr));
#ifndef CF_REORG_REWIND_UNFIXED
    if (! UInt256Eq(_BRPeerManagerBlockHashAtHeight(manager, ask.stop), stopHash)) {
        // Asked before a reorg (or a rescan moved the tip): the stop block is not on our best chain now. Not evidence
        // about the peer, and appending it would put the filter-header chain on the branch the block chain has left.
        peer_log(peer, "cfheaders: batch ends on block %s at %u, which is not on our best chain — "
                 "stale, ignoring", log_u256_hex_encode(stopHash), ask.stop);
        _cfServedNoteAnswered(manager, peer, CF_SERVED_HDR);   // OWNNODE-LIVE: answered; our reorg
        if (current) manager->cfHeadersRequestedThrough = 0;
        MGR_UNLOCK(manager);
        return;
    }
#endif
    {
        // The chain may have moved since we asked: another peer's answer was appended, or it was truncated.
        uint32_t expectedStart = manager->compactFilterChain
                                 ? BRCompactFilterChainNextHeight(manager->compactFilterChain)
                                 : (manager->autoFetchCFiltersEnabled ? manager->autoFetchCFiltersStart : 0);
        if (ask.start != expectedStart) {
            peer_log(peer, "cfheaders: batch start %u != expected %u — stale/misaligned, ignoring",
                     ask.start, expectedStart);
            _cfServedNoteAnswered(manager, peer, CF_SERVED_HDR);   // OWNNODE-LIVE: answered; our chain moved
            if (current) manager->cfHeadersRequestedThrough = 0;
            MGR_UNLOCK(manager);
            return;
        }
    }
#else
    // Reference arm for cf_header_request_kat only: the earlier shape, any peer's batch.
    // Height-alignment guard. Compute the block height this batch claims to cover
    // (stop height − count + 1) and compare it to where our chain expects the next
    // batch to begin. This rejects responses that don't line up — in particular a
    // stale active-probe reply for the OLD contested range that lands AFTER a
    // re-anchor has already moved the chain start down to the block floor; without
    // this it would lazily anchor a fresh chain at the floor but fill it with the
    // contested range's filter hashes, mislabeling their heights. We only enforce
    // the guard when the stop block is known and the batch is non-empty; otherwise
    // we fall through to the existing continuity logic unchanged.
    {
        BRMerkleBlock *stopBlock = BRSetGet(manager->blocks, &stopHash);
#ifndef CF_REORG_REWIND_UNFIXED
        // A batch that ends on a block our best chain no longer holds at that height
        // describes the branch the block chain has left (typically a request sent just
        // before a reorg). It is not evidence about the peer and must not extend our
        // chain: appending it would put the filter-header chain back on that branch.
        if (stopBlock && stopBlock->height != BLOCK_UNKNOWN_HEIGHT) {
            UInt256 best = _BRPeerManagerBlockHashAtHeight(manager, stopBlock->height);
            if (! UInt256IsZero(best) && ! UInt256Eq(best, stopHash)) {
                peer_log(peer, "cfheaders: batch ends on block %s at %u, which is not on our best chain — "
                         "stale, ignoring", log_u256_hex_encode(stopHash), stopBlock->height);
                _cfServedNoteAnswered(manager, peer, CF_SERVED_HDR);   // OWNNODE-LIVE: answered; our reorg
                manager->cfHeadersRequestedThrough = 0;
                MGR_UNLOCK(manager);
                return;
            }
        }
#endif
        if (stopBlock && count > 0 && (uint32_t)stopBlock->height + 1 >= (uint32_t)count) {
            uint32_t batchStart = (uint32_t)stopBlock->height - (uint32_t)count + 1;
            uint32_t expectedStart = manager->compactFilterChain
                                     ? BRCompactFilterChainNextHeight(manager->compactFilterChain)
                                     : (manager->autoFetchCFiltersEnabled
                                        ? manager->autoFetchCFiltersStart : 0);
            if (batchStart != expectedStart) {
                peer_log(peer, "cfheaders: batch start %u != expected %u — stale/misaligned, ignoring",
                         batchStart, expectedStart);
                // Clear the in-flight marker (as the continuity-mismatch path below
                // does) so the next driver tick issues a FRESH request for the
                // expected height instead of seeing cfHeadersRequestedThrough still
                // set, treating it as a timeout-retry, and rotating the SAME
                // (unservable) batch forever.
                _cfServedNoteAnswered(manager, peer, CF_SERVED_HDR);   // OWNNODE-LIVE: answered; our chain moved
                manager->cfHeadersRequestedThrough = 0;
                MGR_UNLOCK(manager);
                return;
            }
        }
    }
#endif

    // Lazily allocate the chain on the first batch if persistence hadn't
    // restored one yet. Anchor TOFU-style at the wallet birth height with
    // the peer's claimed prevFilterHeader; Append() then succeeds because
    // the anchor it checks against equals the value we just stored.
    int chainWasNew = 0;   // this batch anchors a fresh chain on trust (see the re-anchor budget refund)
    if (!manager->compactFilterChain) {
        uint32_t startHeight = manager->autoFetchCFiltersEnabled
                               ? manager->autoFetchCFiltersStart
                               : 0;
        manager->compactFilterChain = BRCompactFilterChainNew(filterType, startHeight, prevFilterHeader);
        chainWasNew = 1;
    }

    if (filterType != BRCompactFilterChainType(manager->compactFilterChain)) {
        peer_log(peer, "cfheaders: ignoring filter type %u (chain type %u)",
                 (unsigned)filterType, (unsigned)BRCompactFilterChainType(manager->compactFilterChain));
        MGR_UNLOCK(manager);
        return;
    }

    // Task 3 (cfcheckpt-active-rejection) — PRE-COMMIT checkpoint enforcement.
    // Before this batch is allowed to touch the chain at all, fold it forward
    // (without mutating anything — BRCompactFilterChainBatchViolatesCheckpoint
    // is pure) and compare against any pinned mainnet filter-header checkpoint
    // that falls inside it. A mismatch means this peer is either lying or
    // stuck on a divergent fork; reject the whole batch, ban the peer, and
    // leave cfHeadersRequestedThrough untouched so the existing "no advance"
    // continuity path re-requests it from someone else. Mainnet-only — the
    // checkpoint table is DGB mainnet filter-headers; testnet26 has none.
    // Guarded behind CF_CHECKPOINT_ENFORCE_UNFIXED so the red arm of
    // cf_checkpoint_enforce_kat can restore the pre-Task-3 observe-only shape
    // (append-then-log) and prove the gate is load-bearing.
#ifndef CF_CHECKPOINT_ENFORCE_UNFIXED
    // Only a batch that claims to continue OUR tip (prevFilterHeader == tip) is folded
    // against the pins: then the fold is fully the peer's data, and a pin mismatch is
    // the peer's error. A batch that does not continue our tip goes to the continuity
    // path below; folding it from our tip would measure our state, not the peer.
    if (manager->params->standardPort == BRMainNetParams.standardPort &&
        UInt256Eq(prevFilterHeader, BRCompactFilterChainTipHeader(manager->compactFilterChain))) {
        uint32_t vh; UInt256 vc;
        if (BRCompactFilterChainBatchViolatesCheckpoint(manager->compactFilterChain,
                filterHashes, count, &vh, &vc)) {
            const BRCFCheckpoint *pinned = BRCFHighestCheckpointAtOrBelow(vh);
            peer_log(peer, "cf-checkpoint: height %u *** ENFORCE REJECT *** computed=%s pinned=%s",
                     vh, log_u256_hex_encode(vc),
                     pinned ? log_u256_hex_encode(pinned->filterHeader) : "?");
            _BRPeerManagerPeerMisbehavin(manager, peer);   // crypto-proof ban
            manager->cfHeadersRequestedThrough = 0;  // let another (honest) peer be tried immediately
            // Do NOT append, do NOT advance cfHeadersRequestedThrough — the
            // existing "no advance" path (see the !ok branch below) re-requests
            // on the next driver tick via a fresh peer.
            MGR_UNLOCK(manager);
            return;
        }
    }
#endif

    BRCompactFilterChainAppendResult appendResult =
        BRCompactFilterChainAppendEx(manager->compactFilterChain, prevFilterHeader, filterHashes, count);
    if (appendResult == BR_CF_APPEND_LIMIT || appendResult == BR_CF_APPEND_NOMEM) {
        // The batch continues our chain; only our own store is full. That is the
        // wallet's state, never a peer disagreeing: keep the headers the scan still
        // needs (anchored at the one below them) and append again.
        if (_BRPeerManagerTrimCFChainLocked(manager) > 0) {
            appendResult = BRCompactFilterChainAppendEx(manager->compactFilterChain, prevFilterHeader,
                                                        filterHashes, count);
        }
        if (appendResult != BR_CF_APPEND_OK) {
            peer_log(peer, "cfheaders: filter-header chain is at its size limit (%zu header(s) from %u) and the "
                     "scan still needs all of them — holding this batch (not a disagreement)",
                     BRCompactFilterChainCount(manager->compactFilterChain),
                     BRCompactFilterChainStartHeight(manager->compactFilterChain));
            _cfServedNoteAnswered(manager, peer, CF_SERVED_HDR);   // OWNNODE-LIVE: answered; our store is full
            manager->cfHeadersRequestedThrough = 0;   // re-request once the scan has moved
            MGR_UNLOCK(manager);
            return;
        }
    }
    int ok = (appendResult == BR_CF_APPEND_OK);

    // R1 (Neutrino review) — OBSERVE-MODE filter-header checkpoint cross-check.
    // The chain now covers the freshly-appended batch; compare any hardcoded
    // filter-header checkpoint that falls inside this batch against the wallet's
    // own computed header. OBSERVE ONLY: log MATCH/MISMATCH, never reject or ban.
    // This proves the compiled checkpoint data + byte order against honest chains
    // in the wild before Phase 2 turns it into enforced trust (reject+ban on
    // mismatch, gate single-peer re-anchor). Mainnet-only — the table is DGB
    // mainnet filter-headers; applying it on testnet would falsely mismatch.
    if (ok && manager->params->standardPort == BRMainNetParams.standardPort) {
        uint32_t newTip = BRCompactFilterChainStartHeight(manager->compactFilterChain) +
                          (uint32_t)BRCompactFilterChainCount(manager->compactFilterChain) - 1;
        uint32_t batchStart = ((uint32_t)count <= newTip) ? (newTip - (uint32_t)count + 1) : 0;
        for (size_t ci = 0; ci < BRMainNetCFCheckpointsCount; ci++) {
            uint32_t h = BRMainNetCFCheckpoints[ci].height;
            if (h < batchStart || h > newTip) continue;
            UInt256 computed = BRCompactFilterChainHeader(manager->compactFilterChain, h);
            if (UInt256Eq(computed, BRMainNetCFCheckpoints[ci].filterHeader)) {
                peer_log(peer, "cf-checkpoint: height %u MATCH (observe)", h);
            } else {
                // Separate calls, and this is safe even though both compute a hex
                // string for the same peer_log() format: log_u256_hex_encode is a
                // compound-literal macro (BRInt.h ((const char[]){…})), so each
                // expansion produces its own distinct block-scoped array — no
                // shared/static buffer to alias between the two calls below.
                peer_log(peer, "cf-checkpoint: height %u *** MISMATCH (observe) *** computed=%s",
                         h, log_u256_hex_encode(computed));
                peer_log(peer, "cf-checkpoint: height %u *** MISMATCH (observe) *** pinned=%s",
                         h, log_u256_hex_encode(BRMainNetCFCheckpoints[ci].filterHeader));
            }
        }
    }

    if (!ok) {
        // Task 4 (cfcheckpt-active-rejection) — the height the divergent batch
        // would have written had it appended. The append above failed, so
        // manager->compactFilterChain is untouched and NextHeight is still the
        // base this (and every subsequent, same-round) contested batch tries to
        // extend; stable for the rest of this !ok block since nothing here
        // mutates the chain. Used by both re-anchor gates below.
        uint32_t contestedHeight = BRCompactFilterChainNextHeight(manager->compactFilterChain);
        manager->cfCleanAppendsSinceReanchor = 0;   // a failure: the run the budget bounds continues

        // Record this peer as one that disagrees with our tip (dedup by address and port),
        // alongside the prevFilterHeader IT claims (Task 5: the quorum decision
        // below needs to know whether disagreers describe the SAME alternate
        // chain or are just independent noise). Do NOT mark it misbehavin'/
        // disconnect here — if a genuine majority disagrees, the honest peers
        // are right and OUR chain is the divergent outlier.
        if (!_cfDisagreedContains(manager, peer) && manager->cfDisagreedCount < CF_DISAGREED_CAP) {
            manager->cfDisagreedPrev[manager->cfDisagreedCount] = prevFilterHeader;
            manager->cfDisagreedPorts[manager->cfDisagreedCount] = peer->port;
            manager->cfDisagreedPeers[manager->cfDisagreedCount++] = peer->address;
        }
        manager->cfHeadersRequestedThrough = 0;  // let another peer be tried

        // Below the collection cap: actively probe the OTHER filter peers about
        // this same contested batch so distinct disagreers accumulate toward the
        // quorum floor.
        //
        // Re-fire on EVERY mismatch while below the cap — not only on the first
        // (fresh add). The disagreeing peer is usually the priority peer
        // (digiscope.me), which connects first; the seeder's other filter peers
        // finish their handshake a few seconds LATER. A one-shot probe (gated on
        // the fresh add) therefore loops over a peer list that holds no other
        // filter peer yet, reaches nobody, and the count wedges short of the
        // floor until an unrelated rescan resets it ~tens of minutes on.
        // Re-probing each round catches those peers the moment they connect. The
        // probe skips peers already in the disagreed set and we only reach here
        // once per cfheaders round-trip (the request is serialized), so it can't
        // storm. Capped on CF_DISAGREED_CAP (not the old K) so probing keeps
        // running until CF_CONTINUITY_REANCHOR_FLOOR agreeing disagreers can
        // actually be collected — capping this at the old K==2 would silently
        // wedge collection two short of a 3-agreeing-disagreer floor, recreating
        // the exact "count wedges" failure mode this comment describes, just one
        // threshold higher.
        if (manager->cfDisagreedCount < CF_DISAGREED_CAP) {
            _BRPeerManagerProbeOtherFilterPeersForCFHeaders(manager, peer, filterType,
                                                            BRCompactFilterChainNextHeight(manager->compactFilterChain),
                                                            BRCompactFilterChainNextHeight(manager->compactFilterChain) +
                                                            (uint32_t)count - 1, stopHash);
        }

        // Task 5 (cfcheckpt-active-rejection) — quorum-reliability. The old
        // trigger was "CF_CONTINUITY_REANCHOR_K distinct disagreers, any
        // complaint" — two peers with UNRELATED complaints (different claimed
        // prevFilterHeader, i.e. independent transients rather than a coherent
        // alternate chain) could force a re-anchor. Replace it with "a strict
        // majority of connected filter peers AND >= CF_CONTINUITY_REANCHOR_FLOOR
        // distinct disagreers that agree with EACH OTHER on the claimed
        // prevFilterHeader": compute the plurality prevFilterHeader among the
        // stored disagreers (O(N^2) over N <= CF_DISAGREED_CAP ==
        // PEER_MAX_CONNECTIONS (8), trivial — 64 comparisons worst case) and
        // require the largest agreeing bucket to clear both the floor and a
        // majority of the currently connected filter-peer population.
        //
        // CF_DISAGREED_CAP is sized to the FULL connected-peer pool (not just
        // CF_CONTINUITY_REANCHOR_FLOOR) precisely so this majority half stays
        // satisfiable at healthy fleet size: since bestAgree <= cfDisagreedCount
        // <= CF_DISAGREED_CAP, capping storage at the floor (3) would make
        // "bestAgree > connected/2" structurally impossible the moment >=6
        // filter peers are connected (3 can never exceed 6/2==3), even when a
        // real majority of 6-8 honest peers coherently disagrees — see
        // BRPeerManager.h's CF_DISAGREED_CAP comment.
        UInt256 bestPrev = prevFilterHeader;   // what the largest agreeing set claims
#ifndef CF_QUORUM_UNFIXED
        uint8_t bestAgree = 0;
        for (uint8_t i = 0; i < manager->cfDisagreedCount; i++) {
            uint8_t agree = 0;
            for (uint8_t j = 0; j < manager->cfDisagreedCount; j++) {
                if (UInt256Eq(manager->cfDisagreedPrev[i], manager->cfDisagreedPrev[j])) agree++;
            }
            if (agree > bestAgree) { bestAgree = agree; bestPrev = manager->cfDisagreedPrev[i]; }
        }
        int quorumMet = (bestAgree >= CF_CONTINUITY_REANCHOR_FLOOR) &&
                        (bestAgree > _BRPeerManagerConnectedFilterPeerCount(manager) / 2);
#else
        // Red KAT arm only: restores the pre-Task-5 "K distinct disagreers,
        // any complaint" trigger — CF_CONTINUITY_REANCHOR_FLOOR does not exist
        // in this arm, so the decision cannot reference it.
        int quorumMet = (manager->cfDisagreedCount >= CF_CONTINUITY_REANCHOR_K);
#endif

        if (quorumMet &&
            manager->cfReanchorCount < CF_CONTINUITY_REANCHOR_MAX) {
#ifndef CF_CHECKPOINT_VETO_UNFIXED
            // Task 4 — a checkpoint-confirmed chain vetoes the re-anchor. The
            // quorum above is normally trustworthy, but if our own chain is
            // independently proven correct at the contested height by a pinned
            // checkpoint, the "quorum" is itself wrong (colluding or
            // coincidentally all stuck on the same fork) — do not throw away
            // confirmed history for it. Ban the disagreeing peer instead.
            if (_BRPeerManagerCheckpointConfirmsOurChainLocked(manager, contestedHeight)) {
                peer_log(peer, "cf-checkpoint: re-anchor VETOED (quorum path, %u disagreers) — "
                         "our chain is checkpoint-confirmed at/below height %u",
                         manager->cfDisagreedCount, contestedHeight);
                _BRPeerManagerPeerMisbehavin(manager, peer);  // the disagreeing peer is the liar
                MGR_UNLOCK(manager);
                return;
            }
#endif
            manager->cfReanchorCount++;
            peer_log(peer, "cfheaders: %u peers disagree with our tip — chain is the outlier, "
                     "re-anchoring (attempt %u/%u)",
                     manager->cfDisagreedCount, manager->cfReanchorCount, CF_CONTINUITY_REANCHOR_MAX);
            _BRPeerManagerReanchorDisagreedLocked(manager, _cfDisagreedHosts(manager, bestPrev));
            MGR_UNLOCK(manager);
            return;
        }

        // Single-filter-peer escape hatch. Runs only if the quorum path above did NOT
        // fire. With a single connected filter peer that path can never fire (the probe
        // reaches no other filter peer), and cfheaders would not advance. Count
        // CONSECUTIVE diverged rounds instead; after N of them a re-anchor may follow,
        // still bounded by the same CF_CONTINUITY_REANCHOR_MAX total budget.
        // INVARIANT (G5-QUORUM): the filter-header chain the wallet scans with is the
        // only data path (bloom was excised in v4.0.0), so above the top compiled
        // checkpoint, where no pin can check a new chain, it moves only on the word of
        // more than one host. The moment a 2nd filter peer arrives the round counter
        // resets and the quorum path decides.
        if (_BRPeerManagerConnectedFilterPeerCount(manager) <= 1) {
            if (manager->cfSingleDisagreeRounds < UINT8_MAX) manager->cfSingleDisagreeRounds++;
            uint8_t corroborating = 0;   // most distinct hosts behind one claimed prevFilterHeader
            for (uint8_t i = 0; i < manager->cfDisagreedCount; i++) {
                uint8_t hosts = _cfDisagreedHosts(manager, manager->cfDisagreedPrev[i]);
                if (hosts > corroborating) corroborating = hosts;
            }
#ifndef CF_LONE_PEER_REANCHOR_UNFIXED
            // G5-QUORUM: no lone-peer re-anchor above the top compiled checkpoint
            // (mainnet; testnet has no table and keeps the hatch). Exempt: the user's
            // own node in exclusive mode (BRPeerManagerSetPinnedPeer(..., exclusive=1)
            // with this peer as the pin): the user trusts it and it is by design the
            // only peer, so it keeps the hatch. Anyone else must be corroborated: at
            // least CF_CONTINUITY_REANCHOR_K disagreers of this window (connected or
            // not -- the hatch runs precisely because the others are gone) must have
            // claimed the same prevFilterHeader from that many distinct HOSTS, a host
            // being a network group (_BRAddressNetGroup), the same rule as the cfcheckpt
            // quorum. Disagreers are kept per address and port (canonical nodes can share
            // an IP behind tunnels), but one operator's ports and addresses count once.
            // Short of that the stall is recorded and the chain kept; the cfheaders driver
            // is held back (a doubling backoff, not a re-ask every round), and a slot is
            // freed for another filter peer if the pool is full. A new filter peer's
            // connect releases the hold. LIVENESS COST: only a filter peer at an address
            // other than the source's releases it, so a canon node behind the same tunnel
            // IP as the lone peer waits out the hold (at most 600 s plus the timeout).
            int loneRefused = 0;
            int ownNodeOnly = _BRPeerManagerIsOnlyNode(manager, peer);
            int aboveTable = manager->params->standardPort == BRMainNetParams.standardPort &&
                             contestedHeight > BRCFTopCheckpointHeight();
            if (aboveTable && ! ownNodeOnly &&
                manager->cfSingleDisagreeRounds >= CF_SINGLE_PEER_REANCHOR_ROUNDS &&
                manager->cfReanchorCount < CF_CONTINUITY_REANCHOR_MAX) {
                if (corroborating < CF_CONTINUITY_REANCHOR_K) {
                    loneRefused = 1;
                    if (manager->cfLoneStallCount < UINT32_MAX) manager->cfLoneStallCount++;
                    uint32_t stall = manager->cfLoneStallCount;
                    int report = (stall & (stall - 1)) == 0;   // log and seek on stalls 1, 2, 4, 8, ...
#ifndef CF_CKPT_G5R2_UNFIXED
                    // Back off: hold the driver on the contested batch (its serialize guard waits while
                    // cfHeadersRequestedThrough covers `next` and the request is younger than the timeout), for
                    // CF_LONE_STALL_BACKOFF_MIN_SECS doubling per stall up to CF_LONE_STALL_BACKOFF_MAX_SECS,
                    // plus the timeout. The lone peer is not re-asked every round.
                    uint32_t shift = stall > 1 ? stall - 1 : 0;
                    uint32_t backoff = shift >= 5 ? CF_LONE_STALL_BACKOFF_MAX_SECS
                                                  : (uint32_t)CF_LONE_STALL_BACKOFF_MIN_SECS << shift;
                    if (backoff > CF_LONE_STALL_BACKOFF_MAX_SECS) backoff = CF_LONE_STALL_BACKOFF_MAX_SECS;
                    manager->cfHeadersRequestedThrough = contestedHeight;
                    manager->cfHeadersRequestTime = time(NULL) + (time_t)backoff;
                    manager->cfLoneStallHeld = 1;
                    // Seek another filter peer. Below the connection target the platform's periodic top-up
                    // (BRPeerManagerSetMaxConnectCount -> BRPeerManagerNeedsTopUp) dials one, filter peers first;
                    // at the target, every slot but this one may hold a peer that serves no filters, and nothing
                    // dials -- so free one such slot (never the download peer, never the pinned node); its
                    // disconnect re-dials, filter peers first.
                    if (report && array_count(manager->connectedPeers) >= (size_t)manager->maxConnectCount) {
                        for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
                            BRPeer *p = manager->connectedPeers[i - 1];
                            if (p == peer || p == manager->downloadPeer) continue;
                            if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
                            if (_BRPeerManagerPeerSupportsCompactFilters(manager, p)) continue;
                            if (BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort, p->address, p->port)) continue;
                            peer_log(p, "cfheaders: freeing this slot for a second filter peer (lone-peer stall %u)", stall);
                            BRPeerScheduleDisconnectTagged(p, 0, BR_DISC_TAG_FILTER_SLOT);
                            break;
                        }
                    }
#else
                    report = 1;
#endif
                    if (report) {
                        peer_log(peer, "cfheaders: lone filter peer diverges above the compiled table at %u "
                                 "(%u rounds, stall %u) — chain kept until a second host corroborates",
                                 contestedHeight, manager->cfSingleDisagreeRounds, stall);
                    }
                }
            }
#else
            const int loneRefused = 0;
#endif
            if (! loneRefused &&
                manager->cfSingleDisagreeRounds >= CF_SINGLE_PEER_REANCHOR_ROUNDS &&
                manager->cfReanchorCount < CF_CONTINUITY_REANCHOR_MAX) {
#ifndef CF_CHECKPOINT_VETO_UNFIXED
                // Task 4 — close the single-peer-liar hole. Without this, one
                // lying (or fork-stuck) lone peer can run out the clock on
                // CF_SINGLE_PEER_REANCHOR_ROUNDS and force the wallet to tear
                // down and re-anchor a chain that a pinned checkpoint has
                // already independently confirmed as correct.
                if (_BRPeerManagerCheckpointConfirmsOurChainLocked(manager, contestedHeight)) {
                    peer_log(peer, "cf-checkpoint: re-anchor VETOED (single-peer escape hatch, "
                             "%u rounds) — our chain is checkpoint-confirmed at/below height %u",
                             manager->cfSingleDisagreeRounds, contestedHeight);
                    _BRPeerManagerPeerMisbehavin(manager, peer);  // the lone disagreer is the liar
                    MGR_UNLOCK(manager);
                    return;
                }
#endif
                manager->cfReanchorCount++;
                peer_log(peer, "cfheaders: single filter peer, %u rounds diverged — "
                         "forcing re-anchor (attempt %u/%u)",
                         manager->cfSingleDisagreeRounds,
                         manager->cfReanchorCount, CF_CONTINUITY_REANCHOR_MAX);
                _BRPeerManagerReanchorDisagreedLocked(manager, corroborating);   // the claim the gate above went by
                MGR_UNLOCK(manager);
                return;
            }
        } else {
            manager->cfSingleDisagreeRounds = 0;  // 2nd filter peer present → prefer K=2 path
        }

        // Below the quorum, or re-anchor budget exhausted: don't append and
        // don't punish (the below-quorum case may still recover as more
        // agreeing peers arrive — acting on it here would false-alarm).
#ifndef CF_NEVERBRICK_UNFIXED
        // NEVER-BRICK (Task 6, cfcheckpt-active-rejection). Once the re-anchor
        // budget is truly EXHAUSTED (cfReanchorCount >= CF_CONTINUITY_REANCHOR_MAX),
        // no further re-anchor can EVER fire again for this manager — both gates
        // above are `cfReanchorCount < CF_CONTINUITY_REANCHOR_MAX` — so unlike the
        // below-quorum case there is nothing left to wait for; act on the very
        // first mismatch that reaches here once exhausted, whatever the quorum
        // state happens to be that round. Silently stopping used to be excused by
        // "the SyncService watchdog falls back to bloom" — that fallback no longer
        // exists (bloom/BIP37 was fully excised in v4.0.0), so a silent stop here
        // is a permanent brick: no data path is left to catch what the CF chain can
        // no longer verify. Park the forward-fetch cursor at the nearest TRUSTED
        // mainnet checkpoint instead — a compiled-in table value, never anything a
        // peer supplied in this batch — and surface the unverifiable band through
        // the same abandonedBelow funnel every other unscannable-band site uses, so
        // "Scan for missing transactions" becomes reachable instead of the wallet
        // spinning on "Syncing" forever. Mainnet-only (the checkpoint table is DGB
        // mainnet filter-headers; testnet26 has none).
        if (manager->cfReanchorCount >= CF_CONTINUITY_REANCHOR_MAX &&
            manager->params->standardPort == BRMainNetParams.standardPort) {
            uint32_t tip = manager->compactFilterChain
                          ? BRCompactFilterChainNextHeight(manager->compactFilterChain) - 1 : 0;
            const BRCFCheckpoint *cp = BRCFHighestCheckpointAtOrBelow(tip);
            if (cp) {
                // THE REAL resume cursor. Every forward-fetch request site computes
                // reqStart = autoFetchCFiltersThrough + 1, clamped UP to
                // autoFetchCFiltersStart (see :4280-4281 and the residual driver at
                // :5969-5970) — Through, not Start, is what actually governs where
                // the next fetch resumes. Setting only autoFetchCFiltersStart (a
                // literal reading of this task's brief pseudocode) would be a NO-OP
                // here: Through already sits at/above the checkpoint height from the
                // header chain's own prior advance, so max(Through+1, Start) would
                // still resolve to that old, unverified value. Snap BOTH — same
                // idiom every other "park the cursor at X" site in this file uses
                // (_BRPeerManagerReanchorAtFloorLocked, the C-1 snap-down in
                // BRPeerManagerSnapAutoFetchThroughToScanFrontier, the abandon-band
                // snap at :7407-7408): Start=X, Through=X-1, so reqStart resolves to
                // exactly X on the next cycle — pinned to the checkpoint table, never
                // a peer-supplied value.
                uint32_t parkAt = cp->height;
#ifndef CF_PARK_BELOW_START_UNFIXED
                // Never below our own filter-header chain: a cfilter there has no header
                // to verify against, so a fetch parked there can only fail — and those
                // failures must not read as peers lying. The chain's start is the lowest
                // height the scan can still verify.
                {
                    uint32_t chainStart = BRCompactFilterChainStartHeight(manager->compactFilterChain);
                    if (parkAt < chainStart) parkAt = chainStart;
                }
#endif
#ifndef CF_PARK_CONTIG_UNFIXED
                // CF-LEDGER-GAPS (c): the park may move the cursor BACK, never forward. When the
                // fetch lags below the checkpoint, parking at the checkpoint would start the next
                // fetch above what the ledger requested, and _cfLedgerAdvance (which assumes
                // contiguous requests) would carry scannedThrough over [requested+1 .. parkAt-1]
                // without one of those heights ever being asked for. Rule: scannedThrough never
                // advances over a height that was never requested and evaluated, so the cursor
                // never resumes above requestedThrough + 1 (or the surfaced watermark).
                if (_cfConvoyScanArmed(manager) && BRCFScanLedgerStartHeight(&manager->cfLedger) > 0) {
                    uint32_t resume = manager->cfLedger.requestedThrough + 1;
                    if (resume < manager->cfLedger.abandonedBelow) resume = manager->cfLedger.abandonedBelow;
                    // Only inside the filter-header chain: below its start no cfilter can be
                    // verified (CF_PARK_BELOW_START above), and a ledger that lags below the
                    // chain's start is the re-anchor's business, not the park's.
                    uint32_t chainStart = BRCompactFilterChainStartHeight(manager->compactFilterChain);
                    if (parkAt > resume && resume >= chainStart) parkAt = resume;
#ifndef CF_PARK_LAG_UNFIXED
                    // A ledger lagging below the chain's start still must not be carried over
                    // the in-chain heights [chainStart .. parkAt-1]: those CAN be verified, so
                    // the cursor stops at the chain's start, the lowest verifiable height. The
                    // heights below it are not written off here: a lone disagreer must not
                    // condemn anything, and resolving a ledger below the chain is the re-anchor's.
                    else if (parkAt > chainStart && resume < chainStart) parkAt = chainStart;
#endif
                }
#endif
                manager->autoFetchCFiltersStart   = parkAt;
                manager->autoFetchCFiltersThrough = (parkAt > 0) ? parkAt - 1 : 0;

                // Parking the cursor above IS the anti-brick action: the next cycle
                // re-fetches from a checkpoint-pinned height, so progress resumes. Whether
                // to ALSO abandon the band is a separate and much heavier question, because
                // abandoning marks those heights permanently unscannable (abandonedBelow is
                // monotonic) and raises a user-facing "history gap" that no rescan can clear.
                //
                // Shipped in v4.0.41 with no quorum gate at all — "act on the very first
                // mismatch that reaches here once exhausted, whatever the quorum state" —
                // which is wrong. Measured 2026-08-21 on a wallet ~6h into a session:
                //
                //   continuity mismatch (1/8 disagreers collected, reanchors 3/3)
                //   ABANDONED 20273 height(s) [24050000..24070272]
                //
                // ONE peer out of eight disagreed, and 20k heights were condemned. The
                // re-anchor budget is never reset, so any long session eventually spends it
                // on ordinary tip churn; after that a single disagreeing peer — routine
                // noise at the tip, where a reorg is often in flight — was enough.
                //
                // Require the SAME corroboration the re-anchor itself requires: a largest
                // agreeing bucket that clears CF_CONTINUITY_REANCHOR_FLOOR and a majority of
                // connected filter peers. A lone disagreer no longer condemns anything; it
                // just costs a re-fetch from the checkpoint.
                // Guarded so cf_checkpoint_neverbrick_kat's red arm
                // (-DCF_NEVERBRICK_QUORUM_UNFIXED) can restore the ungated v4.0.41 shape and
                // prove this corroboration check is load-bearing. Without a dedicated guard
                // the only red arm available removes Task 6 wholesale, which cannot
                // distinguish "no never-brick" from "never-brick without a quorum gate" —
                // and it is exactly that missing distinction which shipped the field bug.
#ifdef CF_NEVERBRICK_QUORUM_UNFIXED
                int nbCorroborated = 1;   // v4.0.41: act on ANY mismatch once exhausted
                (void)0;
#else
                uint8_t nbBestAgree = 0;
                for (uint8_t i = 0; i < manager->cfDisagreedCount; i++) {
                    uint8_t agree = 0;
                    for (uint8_t j = 0; j < manager->cfDisagreedCount; j++) {
                        if (UInt256Eq(manager->cfDisagreedPrev[i], manager->cfDisagreedPrev[j])) agree++;
                    }
                    if (agree > nbBestAgree) nbBestAgree = agree;
                }
                size_t nbFilterPeers = _BRPeerManagerConnectedFilterPeerCount(manager);
                int nbCorroborated = (nbBestAgree >= CF_NEVERBRICK_CORROBORATION_FLOOR) &&
                                     (nbFilterPeers > 0) &&
                                     ((size_t)nbBestAgree * 2 > nbFilterPeers);
#endif
                if (nbCorroborated) {
                    _BRPeerManagerSurfaceUnscannableLocked(manager, parkAt, tip + 1,
                        "filter-header chain could not be verified against checkpoints");
                } else {
#ifndef CF_NEVERBRICK_QUORUM_UNFIXED
                    peer_log(peer, "cf-checkpoint: parked fetch at %u (trusted checkpoint %u, chain start %u; "
                             "reanchors exhausted); NOT abandoning — only %u/%zu filter peers "
                             "corroborate the divergence",
                             parkAt, cp->height, BRCompactFilterChainStartHeight(manager->compactFilterChain),
                             nbBestAgree, nbFilterPeers);
#endif
                }
            }
            // cp == NULL means tip sits below the lowest pinned checkpoint — no
            // trusted anchor exists yet to park at; fall through to the log below
            // with no action (unreachable in practice: the lowest checkpoint is
            // height 50000, far below any wallet birth height that could reach
            // three exhausted re-anchor attempts).
        }
#endif
        peer_log(peer, "cfheaders: continuity mismatch (%u/%u disagreers collected, reanchors %u/%u) — not appending",
                 manager->cfDisagreedCount, CF_DISAGREED_CAP,
                 manager->cfReanchorCount, CF_CONTINUITY_REANCHOR_MAX);
        MGR_UNLOCK(manager);
        return;
    }

    uint32_t chainTip = BRCompactFilterChainNextHeight(manager->compactFilterChain) - 1;
    // Mark the in-flight request satisfied through the actual new tip (a peer
    // may return fewer than MAX_CFHEADERS_RESULTS); the continuation below then
    // requests the next batch instead of being blocked by a stale guard value.
    manager->cfHeadersRequestedThrough = chainTip;
#ifndef CF_UNSOLICITED_UNFIXED
    manager->cfHeadersPeerAddr = peer->address;   // the chain's source is who answered, not who was asked last
#endif
    _cfBackNoteLocked(manager, peer, chainTip);   // its batch continued our tip: it agrees with all of the chain
    manager->cfDisagreedCount = 0;   // appended cleanly — clear the disagreement window
    manager->cfSingleDisagreeRounds = 0;   // ...and the single-peer diverged-round counter
    manager->cfLoneStallHeld = 0;          // ...and any lone-peer hold (G5-QUORUM)
#ifndef CF_REANCHOR_REFUND_UNFIXED
    // The re-anchor budget bounds a run of failures, not the manager's life: enough
    // clean appends onto an existing chain after a re-anchor end the run. See
    // CF_REANCHOR_REFUND_CLEAN_APPENDS for the count and why the anchoring batch is excluded.
    if (manager->cfReanchorCount > 0 && ! chainWasNew &&
        ++manager->cfCleanAppendsSinceReanchor >= CF_REANCHOR_REFUND_CLEAN_APPENDS) {
        peer_log(peer, "cfheaders: %u clean appends since the last re-anchor — re-anchor budget restored "
                 "(was %u/%u used)", (unsigned)manager->cfCleanAppendsSinceReanchor,
                 (unsigned)manager->cfReanchorCount, CF_CONTINUITY_REANCHOR_MAX);
        manager->cfReanchorCount = 0;
        manager->cfCleanAppendsSinceReanchor = 0;
    }
#else
    (void)chainWasNew;
#endif
    manager->cfTriedCount = 0;       // batch advanced — fresh rotation round for the next one
    _recordCFServed(manager, peer, CF_SERVED_HDR);  // this peer answered cfheaders (positive CF-served signal)
    peer_log(peer, "cfheaders: chain extended to height %u (added %zu, stop %s)",
             chainTip, count, log_u256_hex_encode(stopHash));
    _BRPeerManagerCFCheckptRecheckLocked(manager);   // G5-QUORUM: re-ask peers whose last check this append outgrew

    // ⚠️ LOCK-PLACEMENT INVARIANT (do NOT "optimize" by moving the unlock above this):
    // this hands the callback a LIVE manager-owned pointer (manager->compactFilterChain).
    // It is safe ONLY because manager->lock is still held here — the bridge copies the
    // chain into its own buffer under the lock and does not re-lock. Releasing the lock
    // before this call would make it byte-for-byte the saveBlocks lock-release-then-use
    // UAF (see _serializeSavedBlocks) on the CF header chain. The unlock MUST stay below.
    if (manager->saveFilterHeaders) {
        manager->saveFilterHeaders(manager->saveFilterHeadersInfo, manager->compactFilterChain);
    }

    // Persist the CF scan-completeness ledger alongside the filter headers. Size
    // first (NULL buf), then malloc + fill. Coalescing/throttling is the Kotlin
    // caller's job (same contract as saveFilterHeaders).
    _BRPeerManagerPersistCFLedgerLocked(manager);

    // Auto-fetch cfilters for the newly validated range, capped at the spec
    // MAX_CFILTERS_RESULTS. The driver requests one batch per cfheaders
    // arrival; consecutive cfheaders responses advance the cursor through
    // the chain until it catches up to the block tip.
    //
    // Phase 2 back-pressure: once the ledger's outstanding set reaches
    // CF_OUTSTANDING_LOWWATER, pause forward auto-fetch so a stalled/slow
    // filter peer can't keep growing outstanding toward CF_OUTSTANDING_MAX
    // (which would start silently evicting the oldest holes). The residual
    // re-request driver (BRPeerManagerKeepAlive) keeps working the existing
    // backlog down in the meantime.
    if (manager->autoFetchCFiltersEnabled
#if CF_LEDGER_DRIVE_REREQUEST
        && _cfForwardFetchAllowed(manager)
#endif
        ) {
        uint32_t reqStart = manager->autoFetchCFiltersThrough + 1;
        if (reqStart < manager->autoFetchCFiltersStart) reqStart = manager->autoFetchCFiltersStart;
        if (reqStart <= chainTip) {
            uint32_t reqStop = chainTip;
            if (reqStop > reqStart + (MAX_CFILTERS_RESULTS - 1)) {
                reqStop = reqStart + (MAX_CFILTERS_RESULTS - 1);
            }
            size_t n = _BRPeerManagerRequestCFiltersLocked(manager, reqStart, reqStop, peer);
            if (n > 0) {
                manager->autoFetchCFiltersThrough = reqStop;
#if CF_LEDGER_DRIVE_REREQUEST
                // Never silent about CF_OUTSTANDING_MAX overflow (Phase 2): log the
                // dropped-oldest-holes range so a hole caused by hitting the hard cap
                // is loud instead of a silent missed-scan.
                uint32_t dLo = CF_LEDGER_NO_DROP, dHi = CF_LEDGER_NO_DROP;
                int nDropReq = BRCFScanLedgerRecordRequestedDropped(&manager->cfLedger, reqStart, reqStop,
                                              peer->address, peer->port, (uint32_t)time(NULL), &dLo, &dHi);
                if (nDropReq > 0) {
                    peer_log(peer, "cf-ledger: OUTSTANDING OVERFLOW — dropped %d oldest holes [%u..%u]",
                             nDropReq, dLo, dHi);
                }
#else
                BRCFScanLedgerRecordRequested(&manager->cfLedger, reqStart, reqStop,
                                              peer->address, peer->port, (uint32_t)time(NULL));
#endif
                peer_log(peer, "cfilters: auto-requested [%u..%u] (%zu blocks)",
                         reqStart, reqStop, n);
            }
        }
    }

    // Request the next batch if still behind the local block tip.
    // isConvoyAdvance=1: THE tip-racing cfheaders continuation — this is the
    // self-sustaining loop the convoy paces (a clean append immediately asks for
    // the next 2000). Held when the cfheader frontier is already a full window
    // ahead of the scan; the KeepAlive convoy driver re-fires it.
    _BRPeerManagerRequestNextCFHeaders(manager, peer, /*isConvoyAdvance=*/1);
    // cfheaders advanced — refresh cachedCFTip so the watchdog/overlay see progress
    // between blocks (cfheaders can climb faster than new blocks arrive).
    _BRPeerManagerRefreshCachedStatus(manager);
    MGR_UNLOCK(manager);
}

// Returns the wallet's BIP 158 element set, rebuilding it only when the wallet's address
// set has actually changed. Caller holds manager->lock and MUST NOT free the result — it
// is owned by the manager and freed in BRPeerManagerFree.
//
// Why this exists: BRWalletGetFilterElements enumerates every wallet address and calls
// BRAddressScriptPubKey twice per address (a sizing pass and a fill pass), each a
// base58check decode with SHA256d. It was called once per arriving cfilter — "up to 1000
// per batch, tens of millions across a deep sync", as BRWalletFilterElements.c already
// notes — which measured 1.90 ms per filter against the real DGB mainnet fixture in this
// tree, 98.8% of the per-filter cost, i.e. ~45 min of single-core CPU per 1.44M blocks.
// Cached, the per-filter cost is the GCS match alone (~41 us measured).
//
// THE INVALIDATION RULE. The element BYTES are a function of (address strings, network) —
// NOT of the address set alone: BRAddressScriptPubKey encodes per BRNetworkIsTestnet().
// So the cache key is a three-field tuple, all cheap, all compared before every use:
//
//   addrGen   monotonic, process-global, bumped at every append to an enumerated chain and
//             at wallet construction. Catches appends AND a change of WALLET — which a
//             count cannot see, because two different seeds yield identical address counts
//             with fully disjoint sets (measured: 1045 == 1045, 0 shared) — and being
//             process-global it is immune to malloc reusing the same chunk.
//   addrCount defence-in-depth. If a future author adds a chain mutation and forgets to
//             bump addrGen, the count still catches it, so a missed bump degrades to a
//             weaker check instead of to silent fund loss.
//   isTestnet a free global read. Without it a network switch leaves gen and count
//             unchanged while changing the elements — measured: count 645 -> 645,
//             elements 645 -> 0. The PARTIAL-drop variant is the dangerous one: some
//             addresses stop encoding while others still do, so the set stays non-empty
//             and the build-failure retry below never fires. Silent and permanent.
//
// gen and count are read in ONE lock hold (BRWalletAddrSetKey) because read separately they
// could straddle an append and yield a pair that never existed.
//
// The key is read BEFORE the rebuild and the PRE-build value is stamped. That looks like a
// bug and is load-bearing: because gen and count are monotonic, an append racing the build
// leaves the stamped key mismatched, so the next filter rebuilds. Stamping a post-build
// value could swallow that append. Do not "fix" the ordering.
//
// This is deliberately a probe rather than invalidation at known mutation sites, because the
// mutations are not all reachable from here. Three matter, and only a probe catches all
// three:
//   - a tx registered mid-scan: BRWalletRegisterTransaction extends all six chains, and
//     the very NEXT filter must already match the newly derived addresses. This is
//     self-referential — scanning is what grows the set it scans for.
//   - a receive address handed out on the Receive screen: BRWalletReceiveAddress extends a
//     chain from the JVM thread, with no peer-manager involvement at all.
//   - a watched address pinned over JNI, likewise off-thread.
// Getting this wrong does not degrade gracefully: a stale set means a filter that should
// have matched does not, the block is never fetched, and the payment is never seen.
// Silent, permanent, and it is money. Hence a rule that cannot miss a mutation site
// rather than a list of sites we believe is complete.
static BRWalletFilterElements *_BRPeerManagerFilterElementsLocked(BRPeerManager *manager)
{
    uint64_t addrGen = 0;
    size_t addrCount = 0;
    int isTestnet;

    BRWalletAddrSetKey(manager->wallet, &addrGen, &addrCount);
    isTestnet = BRNetworkIsTestnet() ? 1 : 0;

#ifdef CF_ELEMS_CACHE_NOINVALIDATE
    // NAIVE-CACHE shape — host-KAT red-before-green ONLY (never defined in a production
    // build). Caches once and never invalidates, so an address added after the first filter
    // is never matched: the exact silent missed receive this rule prevents.
    if (manager->cfElems) return manager->cfElems;
#elif defined(CF_ELEMS_CACHE_COUNT_ONLY)
    // COUNT-ONLY shape — host-KAT red-before-green ONLY. Keys on the address count alone,
    // which is UNSOUND: it misses a network switch (elements re-encode with gen and count
    // unchanged) and misses a wallet swap (disjoint sets, identical counts).
    if (manager->cfElems && manager->cfElemsAddrCount == addrCount) return manager->cfElems;
#else
    if (manager->cfElems &&
        manager->cfElemsAddrGen == addrGen &&
        manager->cfElemsAddrCount == addrCount &&
        manager->cfElemsIsTestnet == isTestnet) return manager->cfElems;
#endif

    BRWalletFilterElementsFree(manager->cfElems);   // NULL-safe
    manager->cfElems = BRWalletGetFilterElements(manager->wallet);
    // On a build failure leave the key mismatched so the next filter retries rather than
    // caching "no elements" — matching nothing forever would be a silent missed receive.
    // (Note this only saves the TOTAL-drop case; the partial-drop case is why isTestnet is
    // part of the key rather than relying on this.)
    manager->cfElemsAddrGen   = manager->cfElems ? addrGen : 0;
    manager->cfElemsAddrCount = manager->cfElems ? addrCount : 0;
    manager->cfElemsIsTestnet = isTestnet;
    return manager->cfElems;
}

// cfilter response handler. Three jobs:
//   1. Verify the filter against the chain (catches lying peers).
//   2. Match the wallet's address set against the decoded filter.
//   3. On match, ask the same peer for the full block via inv_block getdata.
//      The block message handler in BRPeer.c walks the txs and dispatches
//      each via the existing relayedTx callback, which is wired to
//      BRWalletRegisterTransaction. Idempotent on duplicate registers.
#ifdef CF_RECV_DIAG
static uint64_t _cfNowNanos(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
#endif

static void _peerRelayedCFilter(void *info, uint8_t filterType, UInt256 blockHash,
                                const uint8_t *encoded, size_t encodedLen)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

#ifdef CF_RECV_DIAG
    uint64_t _tPre = _cfNowNanos();
#endif
    MGR_LOCK(manager);
#ifdef CF_RECV_DIAG
    {
        uint64_t _tPost = _cfNowNanos();
        manager->cfLockWaitNanos += (_tPost - _tPre);
        if (manager->cfLastArrivalNanos) manager->cfGapNanos += (_tPre - manager->cfLastArrivalNanos);
        manager->cfLastArrivalNanos = _tPre;
        manager->cfTimedSamples++;
    }
    manager->cfRecvTotal++;
#endif
    if (!manager->compactFilterChain ||
        filterType != BRCompactFilterChainType(manager->compactFilterChain)) {
#ifdef CF_RECV_DIAG
        // Previously a wholly SILENT drop — no log, no counter. A filter arriving
        // while the chain is NULL (fresh arm, manager recreate, mid re-anchor) or
        // for a mismatched type vanished without trace.
        manager->cfExitNoChain++;
#endif
        MGR_UNLOCK(manager);
        return;
    }

#ifdef CF_PIN_DIAG
    // ---- ARRIVAL-SIDE DIAGNOSTIC (never a production build) --------------------------
    // The send side is now fully accounted for; what stays dark is the path from "a cfilter
    // arrived" to MarkEvaluated. This tags every filter landing in the PIN's window and
    // names which of the five exits it takes, so a height that is requested, arrives, and
    // still never advances the frontier is no longer invisible.
    uint32_t arrPinH = 0; int arrPinOfferable = 1;
    uint8_t  arrCyc = 0, arrLive = 0;
    int      arrHavePin = BRCFScanLedgerPinningHole(&manager->cfLedger, &arrPinH,
                                                    &arrPinOfferable, &arrCyc, &arrLive);
    int      arrInWindow = 0;   // decided once the height is known (or not)
#endif

    BRMerkleBlock *b = BRSetGet(manager->blocks, &blockHash);

#ifdef CF_PIN_DIAG
    if (arrHavePin) {
        if (b && b->height != BLOCK_UNKNOWN_HEIGHT) {
            arrInWindow = (b->height >= arrPinH && b->height < arrPinH + CF_REREQ_MAX_RANGE);
            if (arrInWindow) {
                debug_log("[CF-ARR] h=%u pin=%u ARRIVED len=%zu — block resolved\n",
                          b->height, arrPinH, encodedLen);
            }
        }
        else {
            // Height unknown: cannot tell if it is the pin's, but this IS the
            // "unknown block, dropping" class, so count it against the pin window.
            debug_log("[CF-ARR] pin=%u ARRIVED but BLOCK UNRESOLVED (hash %s) — buffered/dropped, "
                      "no MarkEvaluated possible\n", arrPinH, log_u256_hex_encode(blockHash));
        }
    }
#endif
    if (!b) {
        peer_log(peer, "cfilter: unknown block %s, dropping", log_u256_hex_encode(blockHash));
        // Observe-only (Phase 1): the height stays outstanding in the ledger (we do
        // NOT MarkEvaluated), so scannedThrough naturally holds below it.
        peer_log(peer, "cf-ledger: header-race hole (block %s unknown) — left outstanding",
                 log_u256_hex_encode(blockHash));
#if CF_LEDGER_DRIVE_REREQUEST
        // Phase 2: hold the raw (unverified) filter bytes keyed by blockHash so a
        // buffered-drain (BRPeerManagerKeepAlive) can evaluate it the moment the
        // block header AND cfheader both connect, instead of relying solely on the
        // slower residual re-request path for what is usually just a brief race.
        if (! BRCFScanLedgerBufferFilter(&manager->cfLedger, blockHash, encoded, encodedLen, (uint32_t)time(NULL))) {
            /* too big / not stored — height stays outstanding for the residual re-request path */
#ifdef CF_RECV_DIAG
            manager->cfExitUnknownDrop++;   /* buffer REFUSED the bytes: they are lost */
#endif
        }
        else {
#ifdef CF_RECV_DIAG
            manager->cfExitUnknownBuf++;    /* held for the buffered-drain path */
#endif
        }
#else
#ifdef CF_RECV_DIAG
        manager->cfExitUnknownDrop++;
#endif
#endif
        _cfServedNoteAnswered(manager, peer, CF_SERVED_FLT);   // OWNNODE-LIVE: answered; a header race
        MGR_UNLOCK(manager);
        return;
    }

#ifndef CF_OUTSIDE_CHAIN_PENALTY_UNFIXED
    // A filter can be judged only against a filter header we hold. Below the chain's
    // start or above its tip there is none, so a failed check there would measure our
    // own state (a chain re-anchored, trimmed or not yet caught up), not the peer: no
    // penalty, the height stays outstanding. Above the tip the bytes are kept for the
    // drain, which evaluates them once the cfheader arrives.
    {
        uint32_t cfStart = BRCompactFilterChainStartHeight(manager->compactFilterChain);
        uint32_t cfNext  = BRCompactFilterChainNextHeight(manager->compactFilterChain);
        if (b->height == BLOCK_UNKNOWN_HEIGHT || b->height < cfStart || b->height >= cfNext) {
            int kept = 0;
#if CF_LEDGER_DRIVE_REREQUEST
            if (b->height != BLOCK_UNKNOWN_HEIGHT && b->height >= cfNext) {
                kept = BRCFScanLedgerBufferFilter(&manager->cfLedger, blockHash, encoded, encodedLen,
                                                  (uint32_t)time(NULL));
            }
#endif
            peer_log(peer, "cfilter: block %s @ %u is outside our filter-header chain [%u..%u] — not verifiable "
                     "here, %s (no penalty)", log_u256_hex_encode(blockHash), b->height, cfStart,
                     cfNext > 0 ? cfNext - 1 : 0, kept ? "held until its cfheader arrives" : "left outstanding");
#ifdef CF_RECV_DIAG
            if (kept) manager->cfExitUnknownBuf++; else manager->cfExitVerifyFail++;
#endif
            _cfServedNoteAnswered(manager, peer, CF_SERVED_FLT);   // OWNNODE-LIVE: answered; outside our chain
            MGR_UNLOCK(manager);
            return;
        }
    }
#endif
    if (!BRCompactFilterChainVerifyFilter(manager->compactFilterChain, b->height, encoded, encodedLen)) {
#ifdef CF_PIN_DIAG
        if (arrInWindow) debug_log("[CF-ARR] h=%u EXIT=verify_fail (chain mismatch) — no MarkEvaluated\n", b->height);
#endif
#ifndef CF_OUTSIDE_CHAIN_PENALTY_UNFIXED
        // Our header at this height is for the block our best chain holds there. A filter
        // for a different block (one a reorg replaced, asked for before the reorg) cannot
        // contradict it. Only a filter for OUR block that fails is wrong data.
        if (! UInt256Eq(_BRPeerManagerBlockHashAtHeight(manager, b->height), blockHash)) {
            peer_log(peer, "cfilter: filter for block %s @ %u is for a block our best chain does not hold there — "
                     "stale, left outstanding (no penalty)", log_u256_hex_encode(blockHash), b->height);
#ifdef CF_RECV_DIAG
            manager->cfExitVerifyFail++;
#endif
            _cfServedNoteAnswered(manager, peer, CF_SERVED_FLT);   // OWNNODE-LIVE: answered; our reorg
            MGR_UNLOCK(manager);
            return;
        }
#endif
        peer_log(peer, "cfilter: filter for block %s does not match chain — misbehavin'",
                 log_u256_hex_encode(blockHash));
        _BRPeerManagerPeerMisbehavin(manager, peer);
        // Observe-only (Phase 1): height left outstanding (not MarkEvaluated).
#ifdef CF_RECV_DIAG
        manager->cfExitVerifyFail++;   /* filter hash != cfheader chain */
#endif
        peer_log(peer, "cf-ledger: hole @ %u reason=verify_fail — left outstanding (scannedThrough=%u, outstanding=%zu)",
                 b->height, BRCFScanLedgerScannedThrough(&manager->cfLedger),
                 BRCFScanLedgerOutstandingCount(&manager->cfLedger));
        MGR_UNLOCK(manager);
        return;
    }

    // The filter verified against the chain — this peer served a valid cfilter
    // (positive CF-served signal), independent of whether it hits our wallet.
    _recordCFServed(manager, peer, CF_SERVED_FLT);

#ifndef INT_2026_10_09_D_UNFIXED
    // INT-2026-10-09-D. A filter is evaluated only for the block our main chain holds at this height. The bytes are
    // checked against the filter header at the height, not against this block hash, and the block hash is the key
    // the filter is read with. Keyed by another block at the same height (a stale one, or any other), neither a match
    // nor a miss says anything about ours. So nothing is requested, the height is not marked scanned, and it stays
    // outstanding for the ordinary re-request, which asks by our own block hash.
    if (! UInt256Eq(_BRPeerManagerMainHashAtHeightLocked(manager, b->height), blockHash)) {
        peer_log(peer, "cfilter: filter for block %s @ %u, which our main chain does not hold there — not evaluated, "
                 "left outstanding", log_u256_hex_encode(blockHash), b->height);
#ifdef CF_RECV_DIAG
        manager->cfExitVerifyFail++;
#endif
        MGR_UNLOCK(manager);
        return;
    }
#endif

    BRGCSFilter *gcs = BRGCSFilterBasicParse(encoded, encodedLen, blockHash);
    if (!gcs) {
#ifdef CF_PIN_DIAG
        if (arrInWindow) debug_log("[CF-ARR] h=%u EXIT=parse_fail — no MarkEvaluated\n", b->height);
#endif
        peer_log(peer, "cfilter: failed to parse filter for block %s",
                 log_u256_hex_encode(blockHash));
        // Observe-only (Phase 1): height left outstanding (not MarkEvaluated).
#ifdef CF_RECV_DIAG
        manager->cfExitParseFail++;   /* GCS parse failed */
#endif
        peer_log(peer, "cf-ledger: hole @ %u reason=parse_fail — left outstanding (scannedThrough=%u, outstanding=%zu)",
                 b->height, BRCFScanLedgerScannedThrough(&manager->cfLedger),
                 BRCFScanLedgerOutstandingCount(&manager->cfLedger));
        MGR_UNLOCK(manager);
        return;
    }

#ifdef CF_RECV_DIAG
    uint64_t _tEval0 = _cfNowNanos();
#endif
    // CACHED, MANAGER-OWNED. Rebuilding this per filter was ~98.8% of the per-filter
    // cost: a full address-set copy plus two BRAddressScriptPubKey passes over ~645
    // addresses, twice, with two allocations — every arrival. Keyed on
    // (addrGen, addrCount, isTestnet); see _BRPeerManagerFilterElementsLocked.
    // DO NOT FREE: the manager owns it and reuses it across arrivals.
    BRWalletFilterElements *fe = _BRPeerManagerFilterElementsLocked(manager);
    size_t feCount = (fe ? fe->count : 0);
    int hit = 0;
    if (fe && fe->count > 0) {
        hit = BRGCSFilterMatchAny(gcs, fe->elements, fe->elementLens, fe->count);
    }
    // DIAGNOSTIC (v3.10.8): compact-filter match decision, now GATED ON hit. The
    // per-block line used to fire for EVERY scanned block — thousands of lines
    // during catch-up that flooded logd and plausibly starved the binder buffer
    // on the acceptance rig (2026-07-26). Scan progress is already covered by the
    // `cf-ledger: scannedThrough=…` counts, so only log the rare, interesting
    // event: an actual match (how many elements were asked, and the filter's byte
    // size). Never an element: it is one of the wallet's addresses, and this log
    // is written in release builds.
    if (hit) {
        peer_log(peer, "cfilter: block %u — matched %zu wallet element(s) vs %zu-byte filter",
                 b->height, feCount, encodedLen);
    }
    // NOTE: fe is the manager-owned cache — freeing it here would dangle
    // manager->cfElems and the NEXT arrival would use-after-free it.
    BRGCSFilterFree(gcs);
#ifdef CF_RECV_DIAG
    manager->cfEvalNanos += (_cfNowNanos() - _tEval0);
#endif

    if (hit) {
        peer_log(peer, "cfilter: MATCH on block %s @ height %u, requesting full block",
                 log_u256_hex_encode(blockHash), b->height);
        // C1 request-gate: record the solicitation BEFORE the send, so the answer can
        // never race ahead of the record. Only a block in this table may complete a scan
        // height in _peerRelayedBlockTxns.
        _BRPeerManagerRecordSolicitedBlockLocked(manager, blockHash, b->height);
        // Send while holding the lock — matches the pattern used elsewhere
        // in this file (e.g. _BRPeerManagerRequestNextCFHeaders also sends
        // under the lock). The lock guards manager state, not the socket.
        BRPeerSendGetdataBlocks(peer, &blockHash, 1);
    }

    // A clean miss is complete immediately. A match is not: the requested full
    // block still has to be parsed and registered into the wallet, so its height
    // remains outstanding until _peerRelayedBlockTxns.
#ifdef CF_PIN_DIAG
    if (arrInWindow) {
        debug_log("[CF-ARR] h=%u EXIT=evaluated (hit=%d) — scannedThrough before=%u\n",
                  b->height, hit, BRCFScanLedgerScannedThrough(&manager->cfLedger));
    }
#endif
#ifdef CF_RECV_DIAG
    manager->cfExitEvaluated++;   /* the only good outcome */
#endif
    if (!hit) {
        BRCFScanLedgerMarkEvaluated(&manager->cfLedger, b->height);
    }
#ifdef CF_MATCH_MARK_ON_REQUEST_UNFIXED
    else {
        BRCFScanLedgerMarkEvaluated(&manager->cfLedger, b->height);
    }
#else
    else {
        peer_log(peer, "cf-ledger: matched block @ %u left outstanding until full block delivery",
                 b->height);
    }
#endif

    MGR_UNLOCK(manager);
}

// G5-QUORUM bookkeeping. Every helper below runs under manager->lock and touches only bounded arrays.
//
// IDENTITY. A voter, a re-check cursor, a probe tag and the source exclusion are keyed by address AND port: some
// canonical filter nodes share one public IP behind reverse tunnels, and each is a distinct node we talk to. A HOST,
// for counting votes, is a network group (_BRAddressNetGroup: IPv4 /16, otherwise /32), the codebase's "one operator
// counts once" rule: any number of ports, or of addresses in one group, are one host's word.

// Is the peer at addr:port Connected (handshake done)? A Connecting peer has answered nothing and does not vote.
static int _cfCkPeerIsConnected(BRPeerManager *manager, UInt128 addr, uint16_t port)
{
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (! UInt128Eq(p->address, addr) || p->port != port) continue;
#ifdef CF_CKPT_G5R2_UNFIXED
        if (BRPeerConnectStatus(p) != BRPeerStatusDisconnected) return 1;   // reference arm: Connecting counted
#else
        if (BRPeerConnectStatus(p) == BRPeerStatusConnected) return 1;
#endif
    }
    return 0;
}

static int _cfCkFind(BRPeerManager *manager, UInt128 addr, uint16_t port)
{
    for (uint8_t i = 0; i < manager->cfCkRepCount; i++) {
        if (UInt128Eq(manager->cfCkRepPeers[i], addr) && manager->cfCkRepPorts[i] == port) return i;
    }
    return -1;
}

static void _cfCkRemoveAt(BRPeerManager *manager, uint8_t i)
{
    uint8_t last = manager->cfCkRepCount - 1;
    manager->cfCkRepPeers[i]      = manager->cfCkRepPeers[last];
    manager->cfCkRepPorts[i]      = manager->cfCkRepPorts[last];
    manager->cfCkRepDisputes[i]   = manager->cfCkRepDisputes[last];
    manager->cfCkRepDisHeights[i] = manager->cfCkRepDisHeights[last];
    manager->cfCkRepDisValues[i]  = manager->cfCkRepDisValues[last];
    manager->cfCkRepCount = last;
}

// Forget addr:port's vote, reply and dispute alike.
static void _cfCkForgetPeer(BRPeerManager *manager, UInt128 addr, uint16_t port)
{
    int i = _cfCkFind(manager, addr, port);
    if (i >= 0) _cfCkRemoveAt(manager, (uint8_t)i);
}

#if defined(CF_CKPT_G5R2_UNFIXED) || defined(CF_CKPT_KAT_READOUT)
// Entries holding a dispute: the f795f60 reference arm's cap, and a KAT read-out. Not built into the app.
static uint8_t _cfCkDisputeCount(BRPeerManager *manager)
{
    uint8_t n = 0;
    for (uint8_t i = 0; i < manager->cfCkRepCount; i++) n += manager->cfCkRepDisputes[i] ? 1 : 0;
    return n;
}
#endif

// Count `peer` among the voters and return its entry. A full table evicts an entry whose peer is not Connected
// first; only if every entry's peer is Connected (more than CF_CKPT_PEER_CAP connections, which the connection cap
// rules out) is the lowest index evicted. Either way the evicted peer's dispute leaves with it, so a vote is always
// inside the denominator and no departed peer can hold a slot a live one needs.
static int _cfCkRecordReplier(BRPeerManager *manager, const BRPeer *peer)
{
    int i = _cfCkFind(manager, peer->address, peer->port);
    if (i >= 0) return i;
    if (manager->cfCkRepCount < CF_CKPT_PEER_CAP) i = manager->cfCkRepCount++;
    else {
        for (i = 0; i < manager->cfCkRepCount; i++) {
            if (! _cfCkPeerIsConnected(manager, manager->cfCkRepPeers[i], manager->cfCkRepPorts[i])) break;
        }
#ifdef CF_CKPT_G5R2_UNFIXED
        if (i == manager->cfCkRepCount) return -1;   // reference arm: a table of live peers refused the newcomer
#else
        if (i == manager->cfCkRepCount) i = 0;
#endif
    }
    manager->cfCkRepPeers[i]      = peer->address;
    manager->cfCkRepPorts[i]      = peer->port;
    manager->cfCkRepDisputes[i]   = 0;
    manager->cfCkRepDisHeights[i] = 0;
    manager->cfCkRepDisValues[i]  = UINT256_ZERO;
    return i;
}

// An answer from `peer` that agrees with our chain through `matched` withdraws a dispute it raised at or below that.
static void _cfCkWithdraw(BRPeerManager *manager, const BRPeer *peer, uint32_t matched)
{
    int i = _cfCkFind(manager, peer->address, peer->port);
    if (i >= 0 && manager->cfCkRepDisputes[i] && manager->cfCkRepDisHeights[i] <= matched) {
        manager->cfCkRepDisputes[i] = 0;
    }
}

#ifndef CF_CORROBORATE_ACT_UNFIXED
// The G5-QUORUM rebuild decision for a mismatch at (h, value). INVARIANTS:
//  * Only voters whose peer is Connected now count, on either side (a departed or Connecting peer is inert).
//  * Counting is per HOST (network group, see IDENTITY above), numerator and denominator alike. A host is "for" only
//    if EVERY one of its live voters disputes exactly (h, value); a split host counts against, and every host with
//    a live voter is in the denominator. A wrong "for" is the unsafe direction (it can rebuild the chain), a wrong
//    "against" only delays a rebuild, so a group never lends its vote to a newcomer placed inside it. Many ports, or
//    many addresses in one group, can neither manufacture a quorum nor out-vote one.
//  * The source is excluded by address (a voter at cfHeadersPeerAddr) AND by its network group: the source's
//    operator can neither vouch for its own chain nor dispute it, so peers in that group are neither for nor against.
//    Decided deliberately: the cost is that an honest node sharing the source's group cannot vote while that peer is
//    the source -- never a false rebuild, at worst a later one.
// Acts only when at least CF_CKPT_QUORUM_MIN hosts dispute exactly (h, value) and they are a strict majority of the
// hosts with a live voter.
static int _cfCkQuorumMet(BRPeerManager *manager, uint32_t h, UInt256 value, uint8_t *agreeOut, uint8_t *ofOut)
{
    uint8_t i, j, agree = 0, of = 0;
#ifdef CF_CKPT_QUORUM_UNFIXED
    // Reference arm for cf_corroboration_kat only: the 4.1.3 rule -- every recorded dispute, connected or not, per
    // address and port, over a denominator of every connected filter peer.
    (void)j;
    for (i = 0; i < manager->cfCkRepCount; i++) {
        if (manager->cfCkRepDisputes[i] && manager->cfCkRepDisHeights[i] == h &&
            UInt256Eq(manager->cfCkRepDisValues[i], value)) agree++;
    }
    of = (uint8_t)_BRPeerManagerConnectedFilterPeerCount(manager);
    *agreeOut = agree; *ofOut = of;
    return agree >= 2 && agree > of / 2;
#elif defined(CF_CKPT_G5R2_UNFIXED)
    // Reference arm for cf_corroboration_kat only: the f795f60 rule -- votes and denominator per address and port,
    // distinct hosts by exact address among the "for" side only, source excluded by address only.
    uint8_t hosts = 0;
    for (i = 0; i < manager->cfCkRepCount; i++) {
        if (UInt128Eq(manager->cfCkRepPeers[i], manager->cfHeadersPeerAddr)) continue;
        if (! _cfCkPeerIsConnected(manager, manager->cfCkRepPeers[i], manager->cfCkRepPorts[i])) continue;
        of++;
        if (! manager->cfCkRepDisputes[i] || manager->cfCkRepDisHeights[i] != h ||
            ! UInt256Eq(manager->cfCkRepDisValues[i], value)) continue;
        agree++;
        int seen = 0;
        for (j = 0; j < i && ! seen; j++) {
            seen = UInt128Eq(manager->cfCkRepPeers[j], manager->cfCkRepPeers[i]) && manager->cfCkRepDisputes[j] &&
                   manager->cfCkRepDisHeights[j] == h && UInt256Eq(manager->cfCkRepDisValues[j], value) &&
                   _cfCkPeerIsConnected(manager, manager->cfCkRepPeers[j], manager->cfCkRepPorts[j]);
        }
        if (! seen) hosts++;
    }
    *agreeOut = agree; *ofOut = of;
    return agree >= CF_CKPT_QUORUM_MIN && hosts >= CF_CKPT_QUORUM_MIN && 2u * agree > of;
#else
    int haveSource = ! UInt128IsZero(manager->cfHeadersPeerAddr);
    uint64_t sourceGroup = _BRAddressNetGroup(manager->cfHeadersPeerAddr);
    uint64_t groups[CF_CKPT_PEER_CAP];
    uint8_t  isFor[CF_CKPT_PEER_CAP];
    for (i = 0; i < manager->cfCkRepCount; i++) {
        if (UInt128Eq(manager->cfCkRepPeers[i], manager->cfHeadersPeerAddr)) continue;
        uint64_t g = _BRAddressNetGroup(manager->cfCkRepPeers[i]);
        if (haveSource && g == sourceGroup) continue;
        if (! _cfCkPeerIsConnected(manager, manager->cfCkRepPeers[i], manager->cfCkRepPorts[i])) continue;
        int dispute = manager->cfCkRepDisputes[i] && manager->cfCkRepDisHeights[i] == h &&
                      UInt256Eq(manager->cfCkRepDisValues[i], value);
        for (j = 0; j < of && groups[j] != g; j++);
        if (j == of) { groups[of] = g; isFor[of] = (uint8_t)dispute; of++; }
#ifdef CF_CKPT_G5R3_UNFIXED
        else if (dispute) isFor[j] = 1;   // reference arm (dbce2b5): any disputing voter makes its group "for"
#else
        else if (! dispute) isFor[j] = 0; // one live voter not disputing exactly (h, value) makes its group "against"
#endif
    }
    for (j = 0; j < of; j++) agree += isFor[j];
    *agreeOut = agree; *ofOut = of;
    return agree >= CF_CKPT_QUORUM_MIN && 2u * agree > of;
#endif
}

// A peer other than the cfheaders source reported `value` at 1000-multiple `h` where our chain disagrees (4.1.3 G5).
// Record it as that peer's dispute (one per peer, its latest first mismatch). When the G5-QUORUM rule holds
// (_cfCkQuorumMet: a strict majority of the live answering hosts, at least CF_CKPT_QUORUM_MIN, none in the source's
// network group, report the same value at the same height), our chain -- anchored on the source's word above the
// compiled table -- is the outlier: the source is banned and the chain is rebuilt from the first height that can
// hold the disagreement (the majority matched us at h - 1000, or the chain's start is where it lies), so the blocks
// the disputed filters "cleared" are scanned again; never above the scan frontier, so no height the scan has not
// reached reads as scanned (CF-LEDGER-GAPS). Below the block floor that range cannot be refetched and is
// surfaced instead. Charged to the re-anchor budget. Caller holds manager->lock and has already counted `peer` as a
// voter (_cfCkRecordReplier).
static void _BRPeerManagerCFCheckptDisagreedLocked(BRPeerManager *manager, BRPeer *peer, uint32_t h, UInt256 value)
{
    int k = _cfCkFind(manager, peer->address, peer->port);
    if (k < 0) return;
#ifdef CF_CKPT_G5R2_UNFIXED
    // Reference arm: the f795f60 dispute table held at most CF_DISAGREED_CAP disputes and dropped any new one.
    if (! manager->cfCkRepDisputes[k] && _cfCkDisputeCount(manager) >= CF_DISAGREED_CAP) return;
#endif
    manager->cfCkRepDisputes[k]   = 1;
    manager->cfCkRepDisHeights[k] = h;
    manager->cfCkRepDisValues[k]  = value;

    uint8_t agree = 0, of = 0;
    if (! _cfCkQuorumMet(manager, h, value, &agree, &of)) {
        peer_log(peer, "cf-corroborate: %u of %u answering non-source peer(s) report height %u differently — "
                 "below the quorum, chain kept", agree, of, h);
        return;
    }
    if (manager->cfReanchorCount >= CF_CONTINUITY_REANCHOR_MAX || ! manager->compactFilterChain) return;

    uint32_t chainStart = BRCompactFilterChainStartHeight(manager->compactFilterChain);
    uint32_t from = (h > 999u && h - 999u > chainStart) ? h - 999u : chainStart;
    uint32_t floor = _BRPeerManagerBlockFloor(manager);
#ifndef CF_WINDOW_RESCAN_UNFIXED
    // CF-WINDOW-RESCAN: h - 999 holds only if someone compared h - 1000. A re-check asks for one height, the newest
    // 1000-multiple, and a batch can cross two, so the disagreement may begin lower: go back to the first height that
    // no pin and no second host stood behind. [h - 999 ..] itself is always scanned again: several hosts dispute it.
    _cfRewindUnbackedLocked(manager, from);
#endif
#ifndef CF_REBUILD_FRONTIER_UNFIXED
    // CF-LEDGER-GAPS (c): scannedThrough never advances over a height that was never requested and
    // evaluated. `from` comes from the disputed height, not from the scan, and the convoy lets the
    // filter-header chain run up to CF_CONVOY_WINDOW ahead of the scan frontier, so a re-Init at
    // h - 999 would read [frontier .. from - 1] as scanned. Start no higher than the frontier (as the
    // floor snap and the floor re-anchor do); what then lies below the block floor is surfaced just
    // below. The chain is dropped either way, so a frontier below the old chain's start is fine:
    // the new chain is built from wherever the scan resumes.
    {
        uint32_t lowestBefore = _cfConvoyScanArmed(manager)
                                ? BRCFScanLedgerLowestNeededHeight(&manager->cfLedger) : 0;
        if (lowestBefore > 0 && lowestBefore < from) from = lowestBefore;
    }
#endif

    peer_log(peer, "cf-corroborate: %u of %u answering non-source peers report height %u differently from our chain — "
             "our chain is the outlier: banning its source, rebuilding from %u (attempt %u/%u)",
             agree, of, h, from, manager->cfReanchorCount + 1, CF_CONTINUITY_REANCHOR_MAX);
    for (size_t j = array_count(manager->connectedPeers); j > 0; j--) {
        BRPeer *src = manager->connectedPeers[j - 1];
        if (src != peer && UInt128Eq(src->address, manager->cfHeadersPeerAddr)) {
            _BRPeerManagerPeerMisbehavin(manager, src);
            break;
        }
    }
    manager->cfReanchorCount++;
    if (floor > 0 && from < floor) {
        _BRPeerManagerSurfaceUnscannableLocked(manager, from, floor, "CF chain rebuilt below the block floor");
        from = floor;
    }

    BRCompactFilterChainFree(manager->compactFilterChain);
    manager->compactFilterChain = NULL;
    manager->autoFetchCFiltersEnabled  = 1;
    manager->autoFetchCFiltersStart    = from;
    manager->autoFetchCFiltersThrough  = from > 0 ? from - 1 : 0;
    _cfHeadersAskForgetLocked(manager, NULL);
    _cfBackCutLocked(manager, 0);
    _BRPeerManagerReinitCFLedgerLocked(manager, from);   // keeps a band at or below `from`; one `from` lands inside stays below it
    _BRPeerManagerClearSolicitedBlocksLocked(manager);
#if CF_LEDGER_DRIVE_REREQUEST
    BRCFScanLedgerClearFilterBuffer(&manager->cfLedger);
#endif
    manager->cfHeadersRequestedThrough = 0;
    manager->cfDisagreedCount          = 0;
    manager->cfSingleDisagreeRounds    = 0;
    manager->cfCleanAppendsSinceReanchor = 0;
    manager->cfCkRepCount              = 0;   // G5-QUORUM: a fresh window of voters for the new chain
    manager->cfCkAskCount              = 0;   // ...and every peer is asked again once the new chain can compare
    atomic_store_explicit(&manager->cfCorroboratedThrough, 0, memory_order_relaxed);
    // the new chain's first batch comes from a peer of the majority, never the banned source
    _BRPeerManagerRequestNextCFHeaders(manager, peer, /*isConvoyAdvance=*/0);
}
#endif

// cfcheckpt: a peer's filter headers at every 1000-multiple up to the stop block,
// requested once per filter-capable connect (see the connect hook below) with a
// 1000-multiple block we hold and the peer has announced as the stop. Corroboration of the range above the top
// compiled checkpoint: each returned header that lies inside our chain is compared
// with BRCompactFilterChainHeader. A match from a peer whose address differs from
// the current cfheaders source (cfHeadersPeerAddr — the peer whose batches are
// building the chain) raises cfCorroboratedThrough; a mismatch raises
// cfCheckptDisagreeCount and is logged. A mismatch from a non-source peer is also
// recorded, and a strict majority agreeing on it rebuilds the chain without its source
// (4.1.3 G5, _BRPeerManagerCFCheckptDisagreedLocked); short of that nothing else moves.
//
// Bounds: the stop block must be one we hold (we asked for a block from our own
// set; anything else is unsolicited) and the count may not exceed the number of 1000-multiples at or
// below that height (BRPeer.c already caps the wire count at MAX_CFCHECKPT_RESULTS).
// Headers at or below the top compiled checkpoint are skipped — that region is
// pinned by the table, not by peers. Comparison stops at the first mismatch, so a
// reply can advance corroboration only through a contiguous agreeing prefix.
static void _peerRelayedCFCheckpt(void *info, uint8_t filterType, UInt256 stopHash,
                                  const UInt256 *filterHeaders, size_t count)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    peer_log(peer, "cfcheckpt: received %zu header(s) for filter type %u, stop %s",
             count, (unsigned)filterType, log_u256_hex_encode(stopHash));
#ifdef CF_CORROBORATION_UNFIXED
    (void)manager; (void)filterHeaders;   // pre-corroboration shape: informational only
#else
    MGR_LOCK(manager);
    BRMerkleBlock *stopBlock = BRSetGet(manager->blocks, &stopHash);
    if (! stopBlock) {
        peer_log(peer, "cf-corroborate: stop block unknown — ignoring cfcheckpt");
        MGR_UNLOCK(manager);
        return;
    }
    if (count > (size_t)(stopBlock->height / 1000u)) {
        peer_log(peer, "cf-corroborate: %zu header(s) exceeds the %u expected for stop height %u — refusing cfcheckpt",
                 count, stopBlock->height / 1000u, stopBlock->height);
        MGR_UNLOCK(manager);
        return;
    }
    if (! manager->compactFilterChain || BRCompactFilterChainCount(manager->compactFilterChain) == 0 ||
        filterType != BRCompactFilterChainType(manager->compactFilterChain)) {
        MGR_UNLOCK(manager);
        return;
    }

    const BRCompactFilterChain *chain = manager->compactFilterChain;
    uint32_t topCompiled = (manager->params->standardPort == BRMainNetParams.standardPort)
                           ? BRCFTopCheckpointHeight() : 0;
    uint32_t start = BRCompactFilterChainStartHeight(chain);
    uint32_t tip = BRCompactFilterChainNextHeight(chain) - 1;
    int fromSource = UInt128Eq(peer->address, manager->cfHeadersPeerAddr);
    uint32_t matched = 0, compared = 0;
    int mismatched = 0, votes = 0;

    for (size_t i = 0; i < count; i++) {
        uint32_t h = (uint32_t)(i + 1) * 1000u;
        if (h <= topCompiled || h < start) continue;
        if (h > tip) break;
        compared++;
#ifndef CF_CORROBORATE_ACT_UNFIXED
        // G5-QUORUM: a non-source peer that compared at least one height has answered, and joins the denominator.
        if (compared == 1 && ! fromSource) votes = (_cfCkRecordReplier(manager, peer) >= 0);
#endif
        if (UInt256Eq(BRCompactFilterChainHeader(chain, h), filterHeaders[i])) {
            matched = h;
            _cfBackNoteLocked(manager, peer, h);
            continue;
        }
        atomic_store_explicit(&manager->cfCheckptDisagreeCount,
                              atomic_load_explicit(&manager->cfCheckptDisagreeCount, memory_order_relaxed) + 1u,
                              memory_order_relaxed);
        peer_log(peer, "cf-corroborate: height %u MISMATCH ours=%s peer=%s (disagreements %u)", h,
                 log_u256_hex_encode(BRCompactFilterChainHeader(chain, h)), log_u256_hex_encode(filterHeaders[i]),
                 atomic_load_explicit(&manager->cfCheckptDisagreeCount, memory_order_relaxed));
        mismatched = 1;
#ifndef CF_CORROBORATE_ACT_UNFIXED
        if (! fromSource && votes) {
            _BRPeerManagerCFCheckptDisagreedLocked(manager, peer, h, filterHeaders[i]);
            if (! manager->compactFilterChain) { MGR_UNLOCK(manager); return; }   // rebuilt: nothing left to compare
        }
#endif
        break;
    }
#ifndef CF_CORROBORATE_ACT_UNFIXED
    // G5-QUORUM: a later reply that agrees with our chain at or above the height this peer once disputed withdraws
    // that dispute (re-checks are continuous, so an old mismatch must not outlive the peer's current answer).
    if (! fromSource && ! mismatched && matched > 0) _cfCkWithdraw(manager, peer, matched);
#else
    (void)mismatched; (void)votes;
#endif

    if (matched > 0 && ! fromSource &&
        matched > atomic_load_explicit(&manager->cfCorroboratedThrough, memory_order_relaxed)) {
        atomic_store_explicit(&manager->cfCorroboratedThrough, matched, memory_order_relaxed);
    }
    peer_log(peer, "cf-corroborate: compared %u height(s) above %u, matched through %u%s; corroborated through %u",
             compared, topCompiled, matched, fromSource ? " (cfheaders source — not counted)" : "",
             atomic_load_explicit(&manager->cfCorroboratedThrough, memory_order_relaxed));
    MGR_UNLOCK(manager);
#endif
}

// Blocks kept between the cfcheckpt stop and min(our tip, the peer's announced
// tip) — the peer must hold the stop block or it closes the connection; the
// margin covers a tip that is still settling. See the hook below.
#define CF_CORROBORATE_STOP_MARGIN 6u

// G5-QUORUM: the re-check cursor slot for peer (address and port); creates one when `create` (reusing a slot held
// by a peer no longer connected once the table is full). -1 when there is none. Caller holds manager->lock.
static int _cfCkAskSlot(BRPeerManager *manager, const BRPeer *peer, int create)
{
    uint8_t i;
    for (i = 0; i < manager->cfCkAskCount; i++) {
        if (UInt128Eq(manager->cfCkAskPeers[i], peer->address) && manager->cfCkAskPorts[i] == peer->port) return i;
    }
    if (! create) return -1;
    if (manager->cfCkAskCount < CF_CKPT_PEER_CAP) i = manager->cfCkAskCount++;
    else {
        for (i = 0; i < manager->cfCkAskCount; i++) {
            int live = 0;
            for (size_t j = array_count(manager->connectedPeers); j > 0 && ! live; j--) {
                BRPeer *p = manager->connectedPeers[j - 1];
                live = (UInt128Eq(p->address, manager->cfCkAskPeers[i]) && p->port == manager->cfCkAskPorts[i] &&
                        BRPeerConnectStatus(p) != BRPeerStatusDisconnected);
            }
            if (! live) break;
        }
        if (i == manager->cfCkAskCount) return -1;
    }
    manager->cfCkAskPeers[i]   = peer->address;
    manager->cfCkAskPorts[i]   = peer->port;
    manager->cfCkAskThrough[i] = 0;
    manager->cfCkAskSeen[i]    = 0;
    manager->cfCkProbeStop[i]  = UINT256_ZERO;
    manager->cfCkProbeHeight[i] = 0;
    return i;
}

// G5-QUORUM: remember that `peer` relayed a block at `height`. BRPeerLastBlock is the tip a peer announced at its
// handshake and never moves, so without this a long-lived connection's re-check stop would stay at that height
// forever; with it, the stop follows a block the peer has itself shown it holds. Filter peers only. Caller holds
// manager->lock.
static void _cfCkNotePeerHeightLocked(BRPeerManager *manager, BRPeer *peer, uint32_t height)
{
    if (! _BRPeerManagerPeerSupportsCompactFilters(manager, peer)) return;
    int k = _cfCkAskSlot(manager, peer, 1);
    if (k >= 0 && height > manager->cfCkAskSeen[k]) manager->cfCkAskSeen[k] = height;
}

// Ask `peer` for its filter-header checkpoints (getcfcheckpt) so the range above the compiled table gets a second
// opinion (see _peerRelayedCFCheckpt).
//
// The stop must be a block the PEER holds: a node that lacks the stop block closes the connection, which would turn
// this probe into a peer drop (the connect gate admits peers up to 10 blocks behind us). So the stop is the highest
// 1000-multiple at or below min(our tip, the peer's height) less a small margin -- cfcheckpt carries only
// 1000-multiples, so this loses at most one step against our own tip -- resolved through our own block set and
// skipped when that height is below the blocks we hold. Also skipped once the reply would exceed the entry count the
// parser accepts (MAX_CFCHECKPT_RESULTS): soliciting a reply we would refuse would make us hang up on every honest
// filter peer. A reply that never comes costs nothing and nothing waits on it.
//
// On connect (`recheck` 0) the peer's height is the tip it announced at the handshake, the request is sent as
// before, and the peer's re-check cursor is reset to what that request lets us compare. A re-check (`recheck` 1,
// G5-QUORUM) uses the highest block the peer has since relayed, and is sent only when (a) the stop lies above the
// compiled table, (b) our filter-header chain already reaches the stop, so the whole answer can be compared (none
// goes out while the chain is still catching up), and (c) the stop is above the peer's cursor -- at most one request
// per peer per 1000-multiple crossed. Caller holds manager->lock.
static void _BRPeerManagerRequestCFCheckptLocked(BRPeerManager *manager, BRPeer *peer, int recheck)
{
    if (! manager->lastBlock) return;
    int k = _cfCkAskSlot(manager, peer, 1);
    if (recheck && k < 0) return;   // no cursor, no bound: do not ask
    if (! recheck && k >= 0) manager->cfCkAskSeen[k] = 0;   // a new connection: forget the last one's blocks
    uint32_t peerHeight = BRPeerLastBlock(peer);
    if (recheck && manager->cfCkAskSeen[k] > peerHeight) peerHeight = manager->cfCkAskSeen[k];
    uint32_t ceiling = manager->lastBlock->height;
    if (peerHeight < ceiling) ceiling = peerHeight;
    uint32_t stopHeight = (ceiling > CF_CORROBORATE_STOP_MARGIN)
                          ? ((ceiling - CF_CORROBORATE_STOP_MARGIN) / 1000u) * 1000u : 0;
    if (stopHeight == 0 || stopHeight / 1000u > MAX_CFCHECKPT_RESULTS) return;

    uint32_t cfTip = (manager->compactFilterChain && BRCompactFilterChainCount(manager->compactFilterChain) > 0)
                     ? BRCompactFilterChainNextHeight(manager->compactFilterChain) - 1 : 0;
    uint32_t comparable = cfTip < stopHeight ? (cfTip / 1000u) * 1000u : stopHeight;
    if (recheck) {
        uint32_t topCompiled = (manager->params->standardPort == BRMainNetParams.standardPort)
                               ? BRCFTopCheckpointHeight() : 0;
        if (stopHeight <= topCompiled || comparable < stopHeight || stopHeight <= manager->cfCkAskThrough[k]) return;
    }

    UInt256 stopHash = _BRPeerManagerBlockHashAtHeight(manager, stopHeight);
    if (UInt256IsZero(stopHash)) {
        if (! recheck) peer_log(peer, "cf-corroborate: no held block at stop height %u — not requesting cfcheckpt", stopHeight);
        return;
    }
    uint8_t filterType = manager->compactFilterChain ? BRCompactFilterChainType(manager->compactFilterChain)
                                                     : FILTER_TYPE_BASIC;
#ifndef CF_CKPT_PROBE_UNFIXED
    if (recheck) {
        // G5-QUORUM: the re-check needs ONE value, the filter header at the crossed 1000-multiple h. A single-height
        // getcfheaders (start h, stop = our block at h) answers with the header at h - 1 and one filter hash, about
        // 100 bytes, instead of a cfcheckpt reply that carries every 1000-multiple since genesis. The probe is
        // tagged per peer so its answer is told apart from a sync batch (_cfCkTakeProbeAnswerLocked).
        peer_log(peer, "cf-corroborate: re-checking height %u by single-height probe (last checked through %u)",
                 stopHeight, manager->cfCkAskThrough[k]);
        manager->cfCkProbeStop[k]   = stopHash;
        manager->cfCkProbeHeight[k] = stopHeight;
        manager->cfCkAskThrough[k]  = stopHeight;   // once per crossing, answered or not
        BRPeerSendGetCFHeaders(peer, filterType, stopHeight, stopHash);
        return;
    }
#endif
    if (recheck) peer_log(peer, "cf-corroborate: re-checking at stop height %u (last checked through %u)",
                          stopHeight, manager->cfCkAskThrough[k]);
    BRPeerSendGetCFCheckpt(peer, filterType, stopHash);
    if (k >= 0) manager->cfCkAskThrough[k] = comparable;
}

// G5-QUORUM: if this cfheaders reply is the answer to `peer`'s outstanding single-height probe (same peer, same stop
// block, exactly one filter hash), consume it: clear the tag, fold the peer's header at h (dSHA256(filterHash ||
// prevFilterHeader)) and judge it against our chain at h with the same (height, value) semantics, and the same
// voter table, as a cfcheckpt entry. A single-hash reply with no live tag (its tag was dropped by a rebuild, a
// re-anchor or a slot eviction) whose stop is a block on our best chain at least CF_CORROBORATE_STOP_MARGIN deep, and
// whose one header is NOT the height the sync path expects next (the chain's next height, or the armed restart
// height when there is no chain), is consumed unjudged: it cannot be a sync batch, which always starts there, so
// handing it to the sync path would only reset the in-flight marker. Returns 1 when
// consumed (the caller must not treat the reply as a batch), 0 otherwise. Nothing here appends, re-anchors on its
// own, or touches the sync driver. Caller holds manager->lock.
static int _cfCkTakeProbeAnswerLocked(BRPeerManager *manager, BRPeer *peer, uint8_t filterType, UInt256 stopHash,
                                      UInt256 prevFilterHeader, const UInt256 *filterHashes, size_t count)
{
    if (count != 1 || UInt256IsZero(stopHash)) return 0;
    const BRCompactFilterChain *chain = manager->compactFilterChain;
    int k = _cfCkAskSlot(manager, peer, 0);
    if (k < 0 || ! UInt256Eq(manager->cfCkProbeStop[k], stopHash)) {
#ifndef CF_CKPT_G5R2_UNFIXED
        BRMerkleBlock *stopBlock = BRSetGet(manager->blocks, &stopHash);
        uint32_t expected = chain ? BRCompactFilterChainNextHeight(chain)
                                  : (manager->autoFetchCFiltersEnabled ? manager->autoFetchCFiltersStart : 0);
        if (manager->lastBlock && stopBlock && stopBlock->height != BLOCK_UNKNOWN_HEIGHT &&
            stopBlock->height + CF_CORROBORATE_STOP_MARGIN <= manager->lastBlock->height &&
            stopBlock->height != expected &&
            UInt256Eq(_BRPeerManagerBlockHashAtHeight(manager, stopBlock->height), stopHash)) {
            peer_log(peer, "cf-corroborate: late single-height answer for %u (no live probe) — consumed, not judged",
                     stopBlock->height);
            return 1;
        }
#endif
        return 0;
    }
    uint32_t h = manager->cfCkProbeHeight[k];
    manager->cfCkProbeStop[k] = UINT256_ZERO;
    manager->cfCkProbeHeight[k] = 0;

    uint32_t topCompiled = (manager->params->standardPort == BRMainNetParams.standardPort)
                           ? BRCFTopCheckpointHeight() : 0;
    if (! chain || BRCompactFilterChainCount(chain) == 0 || h <= topCompiled ||
#ifndef CF_CKPT_G5R2_UNFIXED
        filterType != BRCompactFilterChainType(chain) ||
#endif
        h < BRCompactFilterChainStartHeight(chain) || h >= BRCompactFilterChainNextHeight(chain) ||
        ! UInt256Eq(_BRPeerManagerBlockHashAtHeight(manager, h), stopHash)) {
        peer_log(peer, "cf-corroborate: probe answer for height %u no longer comparable — consumed, not judged", h);
        return 1;
    }
    if (UInt128Eq(peer->address, manager->cfHeadersPeerAddr)) {
        peer_log(peer, "cf-corroborate: probe answer from the cfheaders source — not counted");
        return 1;
    }

    UInt256 theirs = BRGCSFilterHeader(filterHashes[0], prevFilterHeader);
    UInt256 ours = BRCompactFilterChainHeader(chain, h);
#ifndef CF_CORROBORATE_ACT_UNFIXED
    int votes = (_cfCkRecordReplier(manager, peer) >= 0);
#endif
    if (UInt256Eq(theirs, ours)) {
        _cfBackNoteLocked(manager, peer, h);
#ifndef CF_CORROBORATE_ACT_UNFIXED
        _cfCkWithdraw(manager, peer, h);   // an agreeing answer withdraws an older dispute
#endif
        if (h > atomic_load_explicit(&manager->cfCorroboratedThrough, memory_order_relaxed)) {
            atomic_store_explicit(&manager->cfCorroboratedThrough, h, memory_order_relaxed);
        }
        peer_log(peer, "cf-corroborate: probe height %u agrees; corroborated through %u", h,
                 atomic_load_explicit(&manager->cfCorroboratedThrough, memory_order_relaxed));
        return 1;
    }
    atomic_store_explicit(&manager->cfCheckptDisagreeCount,
                          atomic_load_explicit(&manager->cfCheckptDisagreeCount, memory_order_relaxed) + 1u,
                          memory_order_relaxed);
    peer_log(peer, "cf-corroborate: probe height %u MISMATCH ours=%s peer=%s (disagreements %u)", h,
             log_u256_hex_encode(ours), log_u256_hex_encode(theirs),
             atomic_load_explicit(&manager->cfCheckptDisagreeCount, memory_order_relaxed));
#ifndef CF_CORROBORATE_ACT_UNFIXED
    if (votes) _BRPeerManagerCFCheckptDisagreedLocked(manager, peer, h, theirs);
#endif
    return 1;
}

// G5-QUORUM: continuous checking. Re-ask each connected filter peer, other than those at the cfheaders source's
// address (whose answer is never a vote), once our chain has crossed past the height it last checked
// (_BRPeerManagerRequestCFCheckptLocked holds the rate limit). Called after a clean cfheaders append. At most one
// request per peer per call, bounded by the connection cap. Caller holds manager->lock.
static void _BRPeerManagerCFCheckptRecheckLocked(BRPeerManager *manager)
{
#if !defined(CF_CORROBORATION_UNFIXED) && !defined(CF_CKPT_RECHECK_UNFIXED)
    if (manager->syncMode == BR_SYNC_MODE_BLOOM_ONLY) return;
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (! _BRPeerManagerPeerSupportsCompactFilters(manager, p)) continue;
        if (UInt128Eq(p->address, manager->cfHeadersPeerAddr)) continue;
        _BRPeerManagerRequestCFCheckptLocked(manager, p, /*recheck=*/1);
    }
#else
    (void)manager;
#endif
}

// Public-facing hook called from _peerConnected when a filter-capable peer
// finishes handshake.
static void _BRPeerManagerOnFilterCapablePeerConnected(BRPeerManager *manager, void *peerCbInfo,
                                                       BRPeer *peer)
{
    if (manager->syncMode == BR_SYNC_MODE_BLOOM_ONLY) return;
    if (!_BRPeerManagerPeerSupportsCompactFilters(manager, peer)) return;

    BRPeerSetCompactFilterCallbacks(peer, _peerRelayedCFHeaders, _peerRelayedCFilter, _peerRelayedCFCheckpt);
    // G5-QUORUM: a lone-peer stall holds the cfheaders driver back; another filter peer arriving is what it waits
    // for, so release the hold and let this peer be asked the contested batch now.
    if (manager->cfLoneStallHeld && ! UInt128Eq(peer->address, manager->cfHeadersPeerAddr)) {
        manager->cfLoneStallHeld = 0;
        manager->cfHeadersRequestedThrough = 0;
    }
    // Maintain the gap+100 look-ahead window on the compact-filter path — the bloom
    // path does this in _BRPeerManagerLoadBloomFilter, which early-returns in
    // CF-only. Without it the cfilter match set decays to the bare gap limit as
    // addresses are used and a look-ahead receive would be missed. Follows the same
    // manager->wallet lock ordering as the bloom path's pregen.
    _BRPeerManagerPregenAddrWindow(manager);
    // isConvoyAdvance=0: SYNC-START. This is the only thing that gets cfheaders
    // moving when a filter-capable peer connects (including the first peer of a
    // fresh restore, and the first filter peer after a fleet-wide drop). Gating
    // it would leave the convoy with no starter — a permanent 0-progress wedge.
    _BRPeerManagerRequestNextCFHeaders(manager, peer, /*isConvoyAdvance=*/0);
#ifndef CF_CORROBORATION_UNFIXED
#if !defined(CF_CORROBORATE_ACT_UNFIXED) && !defined(CF_CKPT_G5R2_UNFIXED)
    // G5-QUORUM: a vote belongs to the connection that cast it. A peer (re)connecting at an address and port we hold
    // a vote or a probe tag for starts over: it is asked again just below.
    _cfCkForgetPeer(manager, peer->address, peer->port);
    {
        int k = _cfCkAskSlot(manager, peer, 0);
        if (k >= 0) { manager->cfCkProbeStop[k] = UINT256_ZERO; manager->cfCkProbeHeight[k] = 0; }
    }
#endif
    // Ask this peer for its filter-header checkpoints so the range above the compiled
    // table gets a second opinion (see _peerRelayedCFCheckpt). Once per connect here;
    // afterwards once per 1000-multiple crossed (G5-QUORUM, _BRPeerManagerCFCheckptRecheckLocked).
    _BRPeerManagerRequestCFCheckptLocked(manager, peer, /*recheck=*/0);
#endif
}

// not thread-safe, set callbacks once before calling BRPeerManagerConnect()
// info is a void pointer that will be passed along with each callback call
// void syncStarted(void *) - called when blockchain syncing starts
// void syncStopped(void *, int) - called when blockchain syncing stops, error is an errno.h code
// void txStatusUpdate(void *) - called when transaction status may have changed such as when a new block arrives
// void saveBlocks(void *, int, const uint8_t *bytes, size_t len) - called when blocks should be saved to the
//   persistent store. The core serializes the blocks to `bytes` UNDER its lock and hands the immutable buffer
//   here (NOT live block pointers), so the callback is free to do a slow JNI upcall without racing a reorg free.
// - if replace is true, remove any previously saved blocks first
// void savePeers(void *, int, const BRPeer[], size_t) - called when peers should be saved to the persistent store
// - if replace is true, remove any previously saved peers first
// int networkIsReachable(void *) - must return true when networking is available, false otherwise
// void threadCleanup(void *) - called before a thread terminates to faciliate any needed cleanup
void BRPeerManagerSetCallbacks(BRPeerManager *manager, void *info,
                               void (*syncStarted)(void *info),
                               void (*syncStopped)(void *info, int error),
                               void (*txStatusUpdate)(void *info),
                               void (*saveBlocks)(void *info, int replace, const uint8_t *bytes, size_t len, uint64_t* memIntegrityCheck),
                               void (*savePeers)(void *info, int replace, const BRPeer peers[], size_t peersCount),
                               int (*networkIsReachable)(void *info),
                               void (*threadCleanup)(void *info))
{
    assert(manager != NULL);
    manager->info = info;
    manager->syncStarted = syncStarted;
    manager->syncStopped = syncStopped;
    manager->txStatusUpdate = txStatusUpdate;
    manager->saveBlocks = saveBlocks;
    manager->savePeers = savePeers;
    manager->networkIsReachable = networkIsReachable;
    manager->threadCleanup = (threadCleanup) ? threadCleanup : _dummyThreadCleanup;
}

// specifies a single fixed peer to use when connecting to the bitcoin network
// set address to UINT128_ZERO to revert to default behavior
void BRPeerManagerSetFixedPeer(BRPeerManager *manager, UInt128 address, uint16_t port)
{
    assert(manager != NULL);
    BRPeerManagerDisconnect(manager);
    MGR_LOCK(manager);
    manager->maxConnectCount = UInt128IsZero(address) ? PEER_MAX_CONNECTIONS : 1;
    manager->fixedPeer = ((BRPeer) { address, port, 0, 0, 0 });
    array_clear(manager->peers);
    MGR_UNLOCK(manager);
}

// Dynamically set the target connection count (demand-side load-spread): the wallet holds the
// full PEER_MAX_CONNECTIONS while CATCHING UP (fast sync + wedge buffer), then drops to a small
// count once SYNCED so thousands of idle wallets stop each pinning 8 slots on the shared
// filter-node fleet. Reducing gently schedule-disconnects the excess via the SAME async path
// idle-eviction uses (BRPeerScheduleDisconnect) — NEVER the download peer (it drives the sync)
// or the pinned own-node. maxConnectCount then gates re-dials so the reduced set is maintained.
// Every application also repairs an underfilled pool, even when the target itself is unchanged.
void BRPeerManagerSetMaxConnectCount(BRPeerManager *manager, size_t count)
{
    assert(manager != NULL);
    if (count < 1) count = 1;
    MGR_LOCK(manager);
    size_t prev = manager->maxConnectCount;
    manager->maxConnectCount = count;
    int needsTopUp = BRPeerManagerNeedsTopUp(prev, count, array_count(manager->connectedPeers));
    if (count < prev) {
        size_t keeping = array_count(manager->connectedPeers);
        for (size_t i = array_count(manager->connectedPeers); i > 0 && keeping > count; i--) {
            BRPeer *p = manager->connectedPeers[i - 1];
            if (p == manager->downloadPeer) continue;                 // keep the sync driver
            if (BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort,
                               p->address, p->port)) continue;        // keep the pinned own-node
            if (BRPeerConnectStatus(p) == BRPeerStatusDisconnected) continue;
            BRPeerScheduleDisconnectTagged(p, 0, BR_DISC_TAG_MAXCONN_TRIM);
            keeping--;
        }
    }
    MGR_UNLOCK(manager);
    if (needsTopUp) BRPeerManagerConnect(manager);                    // maintain the requested target
}

// current connect status
BRPeerStatus BRPeerManagerConnectStatus(BRPeerManager *manager)
{
    BRPeerStatus status = BRPeerStatusDisconnected;
    
    assert(manager != NULL);
    MGR_LOCK(manager);
    if (manager->isConnected != 0) status = BRPeerStatusConnected;

    for (size_t i = array_count(manager->connectedPeers); i > 0 && status == BRPeerStatusDisconnected; i--) {
        if (BRPeerConnectStatus(manager->connectedPeers[i - 1]) == BRPeerStatusDisconnected) continue;
        status = BRPeerStatusConnecting;
    }

    MGR_UNLOCK(manager);
    return status;
}

// While only the pinned node is allowed, hang up on every other peer, dialling or connected. Their
// disconnects run on their own threads as usual. A no-op otherwise. Caller holds manager->lock.
static void _BRPeerManagerDropUnpinnedLocked(BRPeerManager *manager)
{
    if (! _BRPeerManagerPinnedOnly(manager)) return;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (_BRPeerManagerMayDial(manager, p->address, p->port)) continue;
        // The deadline too: a dial whose thread has not opened its socket yet has nothing to close.
        BRPeerScheduleDisconnectTagged(p, 0, BR_DISC_TAG_PINNED_ONLY);
        BRPeerDisconnectTagged(p, BR_DISC_TAG_PINNED_ONLY);
    }
}

// Say whether the pinned node is the only peer this wallet may use (declaration in BRPeerManager.h).
void BRPeerManagerSetPinnedOnly(BRPeerManager *manager, int only)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->pinnedOnly = only ? 1 : 0;
    _BRPeerManagerDropUnpinnedLocked(manager);
    MGR_UNLOCK(manager);
}

// Pin a user-paired own-node as a reserved, never-churn-evicted CF peer. exclusive
// != 0 makes the dialer contact ONLY this node. Takes manager->lock itself (the JNI
// caller holds the separate PEER_GUARD, not this lock). port == 0 clears the pin.
void BRPeerManagerSetPinnedPeer(BRPeerManager *manager, UInt128 addr, uint16_t port, int exclusive)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->pinnedAddr = addr;
    manager->pinnedPort = port;
    manager->pinnedExclusive = exclusive ? 1 : 0;
    _BRPeerManagerDropUnpinnedLocked(manager);
    MGR_UNLOCK(manager);
}

// Clear any pinned own-node (reverts to normal dial/eviction behavior). Takes
// manager->lock itself.
void BRPeerManagerClearPinnedPeer(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->pinnedAddr = UINT128_ZERO;
    manager->pinnedPort = 0;
    manager->pinnedExclusive = 0;
    _BRPeerManagerDropUnpinnedLocked(manager);
    MGR_UNLOCK(manager);
}

// Compact-filter status of the peer at addr:port for the own-node connectivity UI:
// UNKNOWN (not in pool) / CONNECTING (in pool, not connected) / CONNECTED_NOT_SERVING
// / SERVING (has answered a cfheaders/cfilter this session, and -- OWNNODE-LIVE -- no request of ours
// to it has stalled since: a node that served, then let a request stall, reads CONNECTED_NOT_SERVING;
// scope in BRCFServedClock, BRPeerCFStatus.h). Takes manager->lock
// itself. manager->peers is a BRPeer value array; connectedPeers a BRPeer* array —
// both store addr/port as plain fields (no BRPeerAddress accessor exists).
int BRPeerManagerCompactFilterPeerStatus(BRPeerManager *manager, UInt128 addr, uint16_t port)
{
    assert(manager != NULL);
    int inPool = 0, connected = 0, served = 0;
    MGR_LOCK(manager);
    for (size_t i = 0; i < array_count(manager->peers); i++) {
        if (! UInt128Eq(manager->peers[i].address, addr) || manager->peers[i].port != port) continue;
        inPool = 1; break;
    }
    for (size_t i = 0; inPool && i < array_count(manager->connectedPeers); i++) {
        BRPeer *p = manager->connectedPeers[i];
        if (! UInt128Eq(p->address, addr) || p->port != port) continue;
        connected = (BRPeerConnectStatus(p) == BRPeerStatusConnected && BRPeerIsSocketOpen(p)) ? 1 : 0;
        break;
    }
#ifdef OWNNODE_LIVE_UNFIXED
    // RED ARM SEAM (ownnode_live_kat): "served" as "answered once this session".
    served = _cfServedContains(manager, addr, port);
#else
    // OWNNODE-LIVE: serving NOW -- answered, and no cfheaders/cfilter request of ours stalled since.
    {
        long at = _cfServedIndex(manager, addr, port);
        int64_t now = (int64_t)time(NULL), retry = (int64_t)CF_REQUEST_TIMEOUT_SECS();
        served = at >= 0 &&
                 ! BRCFServedClockStalled(&manager->cfServedClock[at][CF_SERVED_HDR], now, retry) &&
                 ! BRCFServedClockStalled(&manager->cfServedClock[at][CF_SERVED_FLT], now, retry);
    }
#endif
    MGR_UNLOCK(manager);
    return BRComputeCFPeerStatus(inPool, connected, served);
}

// Begin an async connect to a copy of `tmpl`, wiring all manager callbacks and
// adding it to connectedPeers. Caller must hold manager->lock. Mirrors the inline
// A dial whose peer thread could not be started (BRPeerConnect returned 0). No thread will run the
// disconnect path or the thread cleanup for this peer, so they run here, exactly once: the peer's
// disconnect, the thread count taken for it, and its callback info. Only BRPeerConnect's answer says
// a thread did not start; the peer's status cannot, since a started thread that failed fast has
// already marked it disconnected and is about to run the same path itself. Caller holds
// manager->lock; it is released around the disconnect path, as a peer thread would hold it.
static void _BRPeerManagerDialNotStarted(BRPeerManager *manager, BRPeerCallbackInfo *info)
{
    MGR_UNLOCK(manager);
    _peerDisconnected(info, ENOTCONN);
    MGR_LOCK(manager);
    manager->peerThreadCount--;
    free(info);
}

// connect block in BRPeerManagerConnect so the BIP158 filter-first pre-pass and the
// regular bloom selection share identical setup.
static void _BRPeerManagerBeginConnect(BRPeerManager *manager, const BRPeer *tmpl)
{
    BRPeerCallbackInfo *info = calloc(1, sizeof(*info));
    assert(info != NULL);
    info->manager = manager;
    info->peer = BRPeerNew(manager->params->magicNumber);
    *info->peer = *tmpl;
    manager->peerThreadCount++;
    array_add(manager->connectedPeers, info->peer);
    BRPeerSetCallbacks(info->peer, info, _peerConnected, _peerDisconnected, _peerRelayedPeers,
                       _peerRelayedTx, _peerHasTx, _peerRejectedTx, _peerRelayedBlock, _peerRelayedBlockTxns,
                       _peerRelayedBlockInv, _peerDataNotfound, _peerSetFeePerKb, _peerRequestedTx,
                       _peerNetworkIsReachable, _peerThreadCleanup);
    BRPeerSetEarliestKeyTime(info->peer, manager->earliestKeyTime);
    BRPeerSetCompactFiltersOnly(info->peer, manager->syncMode == BR_SYNC_MODE_COMPACT_FILTERS_ONLY);
#ifndef PEER_DIAL_DISCONNECT_ONCE_UNFIXED
    if (! BRPeerConnect(info->peer)) _BRPeerManagerDialNotStarted(manager, info);
#else
    // Comparison arm only (peer_dial_disconnect_once_kat); never defined in a production build. The
    // earlier shape read "no thread started" from the peer's status.
    BRPeerConnect(info->peer);

    if (BRPeerConnectStatus(info->peer) == BRPeerStatusDisconnected) {
        MGR_UNLOCK(manager);
        _peerDisconnected(info, ENOTCONN);
        MGR_LOCK(manager);
        manager->peerThreadCount--;
    }
#endif
}

// Count peers in the candidate pool (manager->peers) that are compact-filter capable, NOT already
// connected, and NOT penalized — exactly the set the filter-first pre-pass will dial. Read-only;
// caller holds manager->lock. Never peer_log's a bare manager->peers element.
static size_t _BRPeerManagerCountDialableFilterPeers(BRPeerManager *manager, time_t now)
{
    size_t n = 0;
    for (size_t k = 0; k < array_count(manager->peers); k++) {
        if ((manager->peers[k].services & SERVICES_NODE_COMPACT_FILTERS) != SERVICES_NODE_COMPACT_FILTERS)
            continue;
        int already = 0;
        for (size_t j = array_count(manager->connectedPeers); j > 0; j--) {
            if (BRPeerEq(&manager->peers[k], manager->connectedPeers[j - 1])) { already = 1; break; }
        }
        if (already) continue;
        if (BRPeerPenaltyContains(manager->penaltyAddr, manager->penaltyPort, manager->penaltyUntil,
                                  manager->penaltyCount < PEER_PENALTY_MAX ? manager->penaltyCount : PEER_PENALTY_MAX,
                                  manager->peers[k].address, manager->peers[k].port, now))
            continue;
        n++;
    }
    return n;
}

// PEER-PENALTY-SHOTGUN: may the shotgun fallback dial `p` now? The fallback honours the penalty
// set as the filter-first pass does, with one deliberate difference for filter peers:
//   - a NON-filter candidate inside any penalty window (a 10-minute ban or a 30-second redial
//     cooldown) is not dialed, exactly as in the filter-first pass;
//   - a FILTER-capable candidate is left out only while a penalty runs past the redial cooldown,
//     i.e. while it holds a ban for cause ("node isn't synced", "doesn't support SPV mode"). A
//     filter peer that merely dropped (every disconnect, clean or not, gives a peer a
//     PEER_REDIAL_COOLDOWN_SECONDS cooldown, see _peerDisconnected) stays dialable here.
// Why the difference: the shotgun runs only once the known filter set is exhausted, and the
// filter-first pass counts a cooling-down filter peer as not dialable. After a mass disconnect (a
// network handoff, a Doze resume) every canon filter peer (the hardcoded priority set and the
// seeder's filter peers) is cooling down at once. Honouring those cooldowns here would leave every
// canon peer out and fill the slots from the non-filter pool, the junk pool the wallet must not
// roam. Redialing them at once, ahead of non-filter peers, is what the shotgun always did. The
// cost: a ban in its last PEER_REDIAL_COOLDOWN_SECONDS no longer keeps a filter peer out of the
// shotgun (the ring stores a deadline, not the penalty's kind); a still-behind peer is rejected
// and banned again at the handshake.
// Two peers are exempt from every penalty, because the wallet must never be starved of them:
//   - the pinned own-node: the reserved slot dials it with no penalty check, and the shotgun keeps
//     that rule (it is never _penalize'd while pinned, but a ban it took before it was pinned can
//     still be in the set, and every disconnect gives it a redial cooldown). The reserved slot runs
//     first and normally dials it; this is the second line behind it;
//   - the fixed peer (BRPeerManagerSetFixedPeer, the rescan's pinned priority peer): it is the
//     whole candidate set while set, so honouring a ban on it here would leave a rescan with
//     nothing to dial. The shotgun has always redialed it.
// Caller holds manager->lock.
static int _BRPeerManagerShotgunPenalized(BRPeerManager *manager, const BRPeer *p, time_t now)
{
#ifdef PEER_PENALTY_SHOTGUN_UNFIXED
    // Comparison arm only (peer_penalty_shotgun_kat); never defined in a production build. The
    // earlier shape: the shotgun never read the penalty set.
    (void)manager; (void)p; (void)now;
    return 0;
#else
#ifndef PEER_PENALTY_SHOTGUN_NO_PINNED_EXEMPT  // comparison arm only (peer_penalty_shotgun_kat)
    if (BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort, p->address, p->port)) return 0;
#endif
#ifndef PEER_PENALTY_SHOTGUN_NO_FIXED_EXEMPT   // comparison arm only (peer_penalty_shotgun_kat)
    if (! UInt128IsZero(manager->fixedPeer.address) &&
        UInt128Eq(manager->fixedPeer.address, p->address) && manager->fixedPeer.port == p->port) return 0;
#endif
    time_t at = now;
#ifdef PEER_PENALTY_SHOTGUN_STALE_CLOCK        // comparison arm only: windows read against time 0
    at = 0;
#endif
#ifndef PEER_PENALTY_SHOTGUN_HONOUR_COOLDOWN    // comparison arm only: filter peers' cooldowns honoured
    if ((p->services & SERVICES_NODE_COMPACT_FILTERS) == SERVICES_NODE_COMPACT_FILTERS)
        at += PEER_REDIAL_COOLDOWN_SECONDS;     // in the set iff the penalty outlasts a cooldown
#endif
    return BRPeerPenaltyContains(manager->penaltyAddr, manager->penaltyPort, manager->penaltyUntil,
                                 manager->penaltyCount < PEER_PENALTY_MAX ? manager->penaltyCount : PEER_PENALTY_MAX,
                                 p->address, p->port, at);
#endif
}

// Count connected filter peers whose socket is still LIVE (excludes dead-socket zombies). Combined
// with the dialable count this answers "do we have any real filter peer to work with" — so the
// wallet only falls back to the discovery/own-node path when the known filter set is truly
// exhausted. Read-only; caller holds manager->lock.
static size_t _BRPeerManagerCountLiveFilterPeers(BRPeerManager *manager)
{
    size_t n = 0;
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) == BRPeerStatusDisconnected) continue;
        if (! BRPeerIsSocketOpen(p)) continue; // dead-socket zombie is not a live filter peer
        if ((p->services & SERVICES_NODE_COMPACT_FILTERS) == SERVICES_NODE_COMPACT_FILTERS) n++;
    }
    return n;
}

// connect to bitcoin peer-to-peer network (also call this whenever networkIsReachable() status changes)
void BRPeerManagerConnect(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    if (manager->connectFailureCount >= MAX_CONNECT_FAILURES) manager->connectFailureCount = 0; //this is a manual retry
    
    if ((! manager->downloadPeer || manager->lastBlock->height < manager->estimatedHeight) &&
        manager->syncStartHeight == 0) {
        manager->syncStartHeight = manager->lastBlock->height + 1;
        MGR_UNLOCK(manager);
        if (manager->syncStarted) manager->syncStarted(manager->info);
        MGR_LOCK(manager);
    }
    
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (_BRPeerManagerPinnedOnly(manager) && ! _BRPeerManagerMayDial(manager, p->address, p->port)) continue;
        if (BRPeerConnectStatus(p) == BRPeerStatusConnecting) BRPeerConnect(p);
    }
    
    if (array_count(manager->connectedPeers) < manager->maxConnectCount) {
        time_t now = time(NULL);
        BRPeer *peers;

        // CF-first (COMPACT_FILTERS_ONLY): dial the KNOWN validated filter peers as the primary
        // set and SUPPRESS the random DNS/bloom shotgun while we have any filter peer to work with
        // (a dialable candidate OR one already connected/connecting). The keepalive ping keeps
        // those known peers up, so this rarely trips to exhaustion. Only when the known filter set
        // is TRULY exhausted (all down) do we fall back to discovery — which is the point at which
        // the app should nudge the user toward their own-node option (the sovereignty upgrade)
        // rather than shotgunning bloom-off nodes. The fallback leaves penalized candidates out
        // (PEER-PENALTY-SHOTGUN, see _BRPeerManagerShotgunPenalized): non-filter peers inside any
        // window, filter peers only while banned for cause, so filter peers that merely dropped
        // are redialed ahead of the non-filter pool. If un-penalized non-filter peers remain once
        // the filter candidates are used up, they are dialed. If no candidate is left, nothing is
        // dialed this pass: the tail below reports syncStopped(ENETUNREACH) (which clears the
        // bridge's rescan latch and resets syncStartHeight), and the next pass (the keepalive's
        // reconnect or the Kotlin 0-peer recreate) retries.
        int cfOnly = (manager->syncMode == BR_SYNC_MODE_COMPACT_FILTERS_ONLY);
        int cfExhausted = 1;
        if (cfOnly) {
            cfExhausted = (_BRPeerManagerCountDialableFilterPeers(manager, now) == 0 &&
                           _BRPeerManagerCountLiveFilterPeers(manager) == 0);
        }

        // No discovery while only the pinned node is allowed: a seed's answer could not be dialled.
		if (cfExhausted && ! _BRPeerManagerPinnedOnly(manager) &&
		    ((array_count(manager->peers) < (4 * manager->maxConnectCount)) ||
			((manager->peers[manager->maxConnectCount - 1].timestamp + 3*24*60*60) < now))) {
            _BRPeerManagerFindPeers(manager);
        }

        // Reserved slot: always dial the pinned own-node first if it's set, not
        // already connected, and a slot is free. Timestamp-ordered qsort/dial cutoffs
        // in the loops below can otherwise bury it past the cutoff. _BRPeerManagerBeginConnect
        // array_add's it to connectedPeers, so the count checks below see it filled.
        // No penalty check: the pinned node is the never-churn reserved slot (it is
        // also exempt from _penalize, see _peerConnected).
        // PEER_PENALTY_SHOTGUN_NO_RESERVED_SLOT: comparison arm only (peer_penalty_shotgun_kat), so
        // the KAT can show the shotgun's own pinned exemption is the second line it claims to be.
#ifndef PEER_PENALTY_SHOTGUN_NO_RESERVED_SLOT
        if (manager->pinnedPort != 0 &&
#else
        if (0 &&
#endif
            array_count(manager->connectedPeers) < manager->maxConnectCount) {
            int already = 0;
            for (size_t i = 0; i < array_count(manager->connectedPeers); i++) {
                if (UInt128Eq(manager->connectedPeers[i]->address, manager->pinnedAddr) &&
                    manager->connectedPeers[i]->port == manager->pinnedPort) { already = 1; break; }
            }
            if (! already) {
                for (size_t k = 0; k < array_count(manager->peers); k++) {
                    if (! UInt128Eq(manager->peers[k].address, manager->pinnedAddr) ||
                        manager->peers[k].port != manager->pinnedPort) continue;
                    _BRPeerManagerBeginConnect(manager, &manager->peers[k]);
                    break;
                }
            }
        }

        // BIP 158: filter-first. The cfheaders driver only runs once a
        // NODE_COMPACT_FILTERS peer is connected, but those are a tiny minority
        // of the candidate pool (a few seeder nodes among hundreds of random
        // bloom peers). The random bloom selection below almost never picks one
        // inside the watchdog's fallback window, so connect the filter-capable
        // peers up front. Skips any already connected; the bloom pass fills any
        // slots left over (filter peers are full nodes, so block download still
        // works either way). Inert in BLOOM_ONLY mode (failsafe fallback).
        if (manager->syncMode != BR_SYNC_MODE_BLOOM_ONLY) {
            for (size_t k = 0; k < array_count(manager->peers) &&
                               array_count(manager->connectedPeers) < manager->maxConnectCount; k++) {
                // Exclusive-pin mode: contact ONLY the pinned own-node (it is dialed
                // by the reserved-slot block above); skip every other candidate.
                if (! _BRPeerManagerMayDial(manager, manager->peers[k].address, manager->peers[k].port)) continue;
                if ((manager->peers[k].services & SERVICES_NODE_COMPACT_FILTERS) != SERVICES_NODE_COMPACT_FILTERS)
                    continue;

                int alreadyConnected = 0;
                for (size_t j = array_count(manager->connectedPeers); j > 0; j--) {
                    if (BRPeerEq(&manager->peers[k], manager->connectedPeers[j - 1])) { alreadyConnected = 1; break; }
                }
                if (alreadyConnected) continue;

                // Churn fix: skip a candidate we rejected as "not synced" (or
                // otherwise penalized) within the last PEER_PENALTY_SECONDS,
                // instead of re-dialing it every single connect pass. See
                // BRPeerPenalty.h / _penalize.
                if (BRPeerPenaltyContains(manager->penaltyAddr, manager->penaltyPort, manager->penaltyUntil,
                                          manager->penaltyCount < PEER_PENALTY_MAX ? manager->penaltyCount : PEER_PENALTY_MAX,
                                          manager->peers[k].address, manager->peers[k].port, now))
                    continue;

                // NOTE: manager->peers holds plain BRPeer structs, NOT BRPeerContext.
                // peer_log() -> BRPeerHost() casts the arg to BRPeerContext* and writes
                // the formatted host string into ctx->host, which lives PAST the end of a
                // bare BRPeer (host is after {BRPeer peer; uint32_t magicNumber;}). On a
                // candidate-array element that write lands in the NEXT array slot,
                // corrupting peers[k+1]'s address (and compounding down the loop). Format
                // the IPv4 octets from a LOCAL copy instead so the log is memory-safe.
                // Render IPv4 and IPv6 candidates CORRECTLY. This printed
                // address.u32[3] as four octets unconditionally, so every NATIVE IPv6
                // peer showed as its interface-identifier tail — commonly "0.0.0.1".
                // Ten distinct IPv6 peers rendered as that same string, which reads like
                // one malformed entry being dialled hundreds of times; it sent a whole
                // investigation after a peer that did not exist (2026-08-02, Note 8).
                //
                // Formatted from a LOCAL copy, never peer_log()/BRPeerHost() on a bare
                // manager->peers element: BRPeerHost casts to BRPeerContext* and writes
                // into ctx->host, which on a bare BRPeer lands in the NEXT array slot and
                // corrupts peers[k+1]'s address.
                {
                    const UInt128 a = manager->peers[k].address;
                    const uint16_t prt = manager->peers[k].port;
                    if (a.u64[0] == 0 && a.u16[4] == 0 && a.u16[5] == 0xffff) {
                        const uint8_t *ip = (const uint8_t *)&a.u32[3];
                        _peer_log("%u.%u.%u.%u:%"PRIu16" BIP158: connecting filter-capable peer first\n",
                                  ip[0], ip[1], ip[2], ip[3], prt);
                    }
                    else {
                        char h[INET6_ADDRSTRLEN] = "";
                        inet_ntop(AF_INET6, &a, h, sizeof(h));
                        _peer_log("[%s]:%"PRIu16" BIP158: connecting filter-capable peer first\n",
                                  h[0] ? h : "?", prt);
                    }
                }
                _BRPeerManagerBeginConnect(manager, &manager->peers[k]);
            }
        }

        // Shotgun fallback: the random-peer dial pass. In COMPACT_FILTERS_ONLY this runs
        // ONLY when the known filter set is exhausted (cfExhausted) — otherwise the filter-first
        // pre-pass above is the sole dialer. Prioritizes CF-capable candidates so filter peers
        // aren't sorted to the back of a shotgun pass full of non-CF nodes (risk: modern nodes
        // ship bloom OFF by default, so a bloom-keyed prioritization here would starve the exact
        // peers CF-only needs).
        // Penalized candidates are left out of the list as it is built (PEER-PENALTY-SHOTGUN, see
        // _BRPeerManagerShotgunPenalized), before the 100-entry cap, so penalized peers can neither
        // be redialed inside their window nor crowd dialable ones out of the list. A filter peer
        // under only a redial cooldown is not penalized for this list.
        if (cfExhausted) {
        array_new(peers, 100);

        // Prioritize CF-capable peers: add them to the candidate list first,
        // then fill remaining slots with other peers. This ensures all 5
        // connection slots go to filter-capable peers when enough are available.
        {
            size_t totalAvail = array_count(manager->peers);
            size_t added = 0;

            // First pass: CF-capable peers only
            for (size_t k = 0; k < totalAvail && added < 100; k++) {
                // Exclusive-pin mode: only the pinned own-node may enter the shotgun list.
                if (! _BRPeerManagerMayDial(manager, manager->peers[k].address, manager->peers[k].port)) continue;
                if (_BRPeerManagerShotgunPenalized(manager, &manager->peers[k], now)) continue;
                if ((manager->peers[k].services & SERVICES_NODE_COMPACT_FILTERS) == SERVICES_NODE_COMPACT_FILTERS) {
                    array_add(peers, manager->peers[k]);
                    added++;
                }
            }
            // Second pass: fill remaining slots with any peer
            for (size_t k = 0; k < totalAvail && added < 100; k++) {
                if (! _BRPeerManagerMayDial(manager, manager->peers[k].address, manager->peers[k].port)) continue;
                if (_BRPeerManagerShotgunPenalized(manager, &manager->peers[k], now)) continue;
                if ((manager->peers[k].services & SERVICES_NODE_COMPACT_FILTERS) != SERVICES_NODE_COMPACT_FILTERS) {
                    array_add(peers, manager->peers[k]);
                    added++;
                }
            }
        }

        while ((array_count(peers) > 0) && (array_count(manager->connectedPeers) < manager->maxConnectCount)) {
            size_t filterCount = 0;
            for (size_t bc = 0; bc < array_count(peers); bc++) {
                if ((peers[bc].services & SERVICES_NODE_COMPACT_FILTERS) == SERVICES_NODE_COMPACT_FILTERS) filterCount++;
            }

            size_t i;
            BRPeerCallbackInfo *info;

            if (filterCount > 0) {
                // Pick randomly from CF-capable peers only (they're at the front)
                i = BRRand((uint32_t)filterCount);
            } else {
                // No CF-capable peers left, fall back to random from full list
                i = BRRand((uint32_t)array_count(peers));
                i = i*i/array_count(peers); // bias toward recent timestamp
            }
        
            for (size_t j = array_count(manager->connectedPeers); i != SIZE_MAX && j > 0; j--) {
                if (! BRPeerEq(&peers[i], manager->connectedPeers[j - 1])) continue;
                array_rm(peers, i); // already in connectedPeers
                i = SIZE_MAX;
            }

            // The list was built before this loop, and a dial that could not start gives the lock up
            // (_BRPeerManagerDialNotStarted), so "only the pinned node" may have been turned on since.
            if (i != SIZE_MAX && _BRPeerManagerPinnedOnly(manager) &&
                ! _BRPeerManagerMayDial(manager, peers[i].address, peers[i].port)) {
                array_rm(peers, i);
                i = SIZE_MAX;
            }
            
            if (i != SIZE_MAX) {
                info = calloc(1, sizeof(*info));
                assert(info != NULL);
                info->manager = manager;
                info->peer = BRPeerNew(manager->params->magicNumber);
                *info->peer = peers[i];
                array_rm(peers, i);
                array_add(manager->connectedPeers, info->peer);
                manager->peerThreadCount++;
                BRPeerSetCallbacks(info->peer, info, _peerConnected, _peerDisconnected, _peerRelayedPeers,
                                   _peerRelayedTx, _peerHasTx, _peerRejectedTx, _peerRelayedBlock,
                                   _peerRelayedBlockTxns, _peerRelayedBlockInv, _peerDataNotfound, _peerSetFeePerKb,
                                   _peerRequestedTx, _peerNetworkIsReachable, _peerThreadCleanup);
                BRPeerSetEarliestKeyTime(info->peer, manager->earliestKeyTime);
                BRPeerSetCompactFiltersOnly(info->peer, manager->syncMode == BR_SYNC_MODE_COMPACT_FILTERS_ONLY);
#ifndef PEER_DIAL_DISCONNECT_ONCE_UNFIXED
                if (! BRPeerConnect(info->peer)) _BRPeerManagerDialNotStarted(manager, info);
#else
                // Comparison arm only (peer_dial_disconnect_once_kat): the earlier shape.
                BRPeerConnect(info->peer);
                
                if (BRPeerConnectStatus(info->peer) == BRPeerStatusDisconnected) {
                    MGR_UNLOCK(manager);
                    _peerDisconnected(info, ENOTCONN);
                    MGR_LOCK(manager);
                    manager->peerThreadCount--;
                }
#endif
            }
        }

        array_free(peers);
        } // end cfExhausted shotgun-fallback gate
    }

    if (array_count(manager->connectedPeers) == 0) {
        // Was peer_log(&BR_PEER_NONE, ...) — peer_log casts to BRPeerContext* and writes the host
        // past the bare sentinel (OOB). Use the peer-less _peer_log.
        _peer_log("sync failed — no peers connected\n");
        _BRPeerManagerSyncStopped(manager);
        MGR_UNLOCK(manager);
        if (manager->syncStopped) manager->syncStopped(manager->info, ENETUNREACH);
    }
    else MGR_UNLOCK(manager);
}

// Send a keepalive PING to every connected peer. Bloom sync keeps its single download peer hot
// via continuous merkleblock traffic; CF sync juggles multiple filter peers, only one of which is
// actively serving cfheaders at a time, so the others go idle and the remote node (or a NAT) drops
// them ("Connection reset" / dead-socket zombies) — then the cfheaders driver rotates onto those
// dead sockets. A periodic ping keeps every connection active so filter peers stay available.
// Fire-and-forget (NULL pong callback — the pong just refreshes pingTime). Call periodically
// (the app's ~10s keepalive tick). Safe anytime; no-op if not connected.
//
// ANR fix #2 (.superpowers/sdd/anr-fix2-native-design.md): this runs under
// manager->lock, which is nested inside the JNI PEER_GUARD, and manager->lock is NOT
// released between peers (releasing it would let a peer's own read thread free it out
// from under this loop -- BRPeer has no refcount, see the design doc's UAF analysis).
// Previously each BRPeerSendPing could block up to MESSAGE_TIMEOUT (10s) on a
// half-dead socket, so K wedged peers could pin manager->lock/PEER_GUARD for up to
// K*10s -- long enough to ANR any other PEER_GUARD-taking JNI entry point. Two bounds
// now cap that instead of touching lock order or duration-vs-safety tradeoffs:
//   1. BRPeerSendPingProbe caps the send itself at KEEPALIVE_SEND_TIMEOUT (~1.5s) --
//      a wedged socket hits BRPeerDisconnect (existing error path, unchanged) fast
//      instead of after 10s.
//   2. A per-tick wall-clock budget bounds the WHOLE sweep at KEEPALIVE_TICK_BUDGET
//      regardless of connectedPeers count; any peers not reached this tick are picked
//      up on the next ~10s tick.
// Dead-socket zombies (BRPeerIsSocketOpen false) are skipped so budget isn't burned on
// already-dead sockets, matching the existing zombie-skip selectors elsewhere in this
// file. Idle-but-not-currently-wedged peers (e.g. a dropped NAT mapping with no
// outbound stall to trigger #1) get a real disconnectTime via BRPeerScheduleDisconnect
// once BRPeerLastRecvTime shows no inbound read in PEER_INBOUND_IDLE_LIMIT -- this
// replaces the DBL_MAX idle sentinel with the real deadline the read loop's existing
// `time >= ctx->disconnectTime` check was already built to honor, reaping the peer
// within ~1s via the single existing _peerDisconnected free path. Neither mechanism
// frees or array_rm's anything itself; both are idempotent no-ops on an
// already-evicted peer.
// ---------------------------------------------------------------------------
// Phase 2 (Task 5): buffered header-race filter drain.
//
// BRCFScanLedgerDrainConnected (BRCFScanLedger.c, pure module) reaches this
// BRPeerManager-aware logic only through the two function pointers below, so
// the ledger module itself stays BRPeerManager-free / host-KAT-testable.
//
// THE crux invariant: on a wallet HIT, the block is fetched via getdata
// (BRPeerSendGetdataBlocks) BEFORE MarkEvaluated -- that fetch is what
// actually credits the receive. Marking the height evaluated before the full
// block is delivered would silently lose a payment if the process dies after
// getdata. A hit with no CF-capable peer connected KEEPS the entry buffered
// (returns 0, not 1) so the very next drive tick retries instead of the payment
// being lost. Like the live match path, a dispatched hit stays outstanding
// until _peerRelayedBlockTxns has parsed and registered the full block.
#if CF_LEDGER_DRIVE_REREQUEST
struct _cfDrainCtx { BRPeerManager *m; BRWalletFilterElements *elems; };  // elems fetched ONCE per drain batch (perf)

// isReady: both the block header (in manager->blocks) AND its cfheader (the
// compact-filter chain must have advanced past this height) must be present.
// Buffered bytes are raw/unverified -- BRCompactFilterChainVerifyFilter below
// needs the cfheader at this height to exist or it can never succeed.
static int _cfBufIsReady(void *vctx, UInt256 h, uint32_t *outH)
{
    BRPeerManager *m = ((struct _cfDrainCtx *)vctx)->m;
    BRMerkleBlock *b = BRSetGet(m->blocks, &h);
    if (! b || b->height == BLOCK_UNKNOWN_HEIGHT) return 0;                 // block header not connected
    if (BRCompactFilterChainNextHeight(m->compactFilterChain) <= b->height) return 0; // cfheader not yet present
    *outH = b->height;
    return 1;
}

static int _cfBufEval(void *vctx, uint32_t height, UInt256 blockHash, const uint8_t *bytes, size_t len)
{
    struct _cfDrainCtx *c = vctx;
    BRPeerManager *m = c->m;

    if (! BRCompactFilterChainVerifyFilter(m->compactFilterChain, height, bytes, len)) return 1; // bad bytes: drop, leave outstanding (re-request)
#ifndef INT_2026_10_09_D_UNFIXED
    // INT-2026-10-09-D: a filter is evaluated only for the block our main chain holds at this height (see
    // _peerRelayedCFilter). Otherwise drop the bytes; the height is not marked scanned and stays outstanding.
    if (! UInt256Eq(_BRPeerManagerMainHashAtHeightLocked(m, height), blockHash)) {
        _peer_log("cf-ledger: buffered filter for block %s @ %u, which our main chain does not hold there — not "
                  "evaluated, left outstanding\n", log_u256_hex_encode(blockHash), height);
        return 1;
    }
#endif
    BRGCSFilter *gcs = BRGCSFilterBasicParse(bytes, len, blockHash);        // blockHash is the SipHash key (3-arg)
    if (! gcs) return 1;                                                   // unparseable: drop, leave outstanding

    int hit = (c->elems && c->elems->count > 0)
              ? BRGCSFilterMatchAny(gcs, c->elems->elements, c->elems->elementLens, c->elems->count) // real match (see _peerRelayedCFilter)
              : 0;
    BRGCSFilterFree(gcs);

    if (hit) {
        BRPeer *p = NULL;                                                  // a connected CF-capable peer for the getdata
        for (size_t i = array_count(m->connectedPeers); i > 0; i--) {
            if (_BRPeerManagerPeerCanServeFilters(m->connectedPeers[i - 1])) { p = m->connectedPeers[i - 1]; break; }
        }
        if (! p) return 0;                                                 // hit but no peer -> KEEP buffered, stay outstanding, retry
        _BRPeerManagerRecordSolicitedBlockLocked(m, blockHash, height);    // C1: record BEFORE the send (see _peerRelayedBlockTxns)
        BRPeerSendGetdataBlocks(p, &blockHash, 1);                         // credit: fetch the block -> tx registered on arrival
#ifdef CF_MATCH_MARK_ON_REQUEST_UNFIXED
        BRCFScanLedgerMarkEvaluated(&m->cfLedger, height);
#else
        peer_log(p, "cf-ledger: buffered matched block height %u left outstanding until full block delivery",
                 height);
#endif
        return 1;                                                          // request dispatched; remove bytes, retain ledger hole
    }

    BRCFScanLedgerMarkEvaluated(&m->cfLedger, height);                     // clean verified miss is complete immediately
    return 1;                                                              // remove from buffer
}
#endif // CF_LEDGER_DRIVE_REREQUEST

void BRPeerManagerKeepAlive(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);

#ifdef CF_RECV_DIAG
    // ---- RECEIVE-PATH LEDGER (diagnostic build only) -------------------------
    // recvTotal is every cfilter that reached _peerRelayedCFilter. The exits below
    // must sum to it exactly; `unaccounted` being non-zero means a drop path exists
    // that this instrumentation does not know about, which is itself the finding.
    //
    // Compare recvTotal against the peer-side "got cfilter" log count: a shortfall
    // there means the loss is BELOW the manager (socket read / dispatch), not here.
    {
        uint32_t acc = manager->cfExitNoChain + manager->cfExitUnknownBuf +
                       manager->cfExitUnknownDrop + manager->cfExitVerifyFail +
                       manager->cfExitParseFail + manager->cfExitEvaluated;
        debug_log("[CF-RECV] recv=%u evaluated=%u | noChain=%u unknownBuf=%u unknownDrop=%u "
                  "verifyFail=%u parseFail=%u | unaccounted=%d\n",
                  manager->cfRecvTotal, manager->cfExitEvaluated,
                  manager->cfExitNoChain, manager->cfExitUnknownBuf,
                  manager->cfExitUnknownDrop, manager->cfExitVerifyFail,
                  manager->cfExitParseFail, (int)manager->cfRecvTotal - (int)acc);
        // WHERE THE WALL CLOCK GOES. gap dominating => we are NETWORK/idle bound and
        // the constraint is upstream of this function. lock dominating => contention
        // with KeepAlive / block-add is throttling the drain. eval dominating => the
        // GCS match against the wallet element set is the constraint.
        if (manager->cfTimedSamples > 0) {
            uint32_t n = manager->cfTimedSamples;
            debug_log("[CF-TIME] n=%u | lockWait=%llu us/filter | eval=%llu us/filter | "
                      "gapBetweenArrivals=%llu us/filter | totals(ms) lock=%llu eval=%llu gap=%llu\n",
                      n,
                      (unsigned long long)(manager->cfLockWaitNanos / n / 1000),
                      (unsigned long long)(manager->cfEvalNanos     / n / 1000),
                      (unsigned long long)(manager->cfGapNanos      / n / 1000),
                      (unsigned long long)(manager->cfLockWaitNanos / 1000000),
                      (unsigned long long)(manager->cfEvalNanos     / 1000000),
                      (unsigned long long)(manager->cfGapNanos      / 1000000));
        }
    }
#endif

    struct timeval tv;
    gettimeofday(&tv, NULL);
    double t0 = tv.tv_sec + (double)tv.tv_usec/1000000;

    // Paced-convoy: re-stamp the header-window verdict on every connected peer.
    // _peerRelayedBlock pushes on each block-add; this is the periodic backstop
    // that covers every OTHER way the window can move — the scan frontier
    // climbing (which no block-add signals), an abandonment jumping
    // abandonedBelow, a reorg, and peers that connected since the last push.
    // Without it a peer that went gated during the descent would never be told
    // the window re-opened. Not inside the tick-budget loop below: this is a
    // plain int store per peer, no I/O, and it must reach ALL peers every tick.
    _BRPeerManagerPushConvoyHdrGate(manager);

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (! BRPeerIsSocketOpen(p)) continue; // dead-socket zombie -- don't burn tick budget pinging it

        gettimeofday(&tv, NULL);
        double now = tv.tv_sec + (double)tv.tv_usec/1000000;
        if (now - t0 > KEEPALIVE_TICK_BUDGET) break; // bounded hold; remaining peers get the next tick

        BRPeerSendPingProbe(p, NULL, NULL);

        gettimeofday(&tv, NULL);
        now = tv.tv_sec + (double)tv.tv_usec/1000000;
        // Never idle-evict the pinned own-node (it still got pinged above to stay hot).
        // A genuinely dead pinned socket is reaped by the read loop / _peerDisconnected
        // and re-dialed by BRPeerManagerConnect's reserved slot — the intended dark→recover.
        if (now - BRPeerLastRecvTime(p) > PEER_INBOUND_IDLE_LIMIT &&
            ! BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort, p->address, p->port)) {
            BRPeerScheduleDisconnectTagged(p, 0, BR_DISC_TAG_IDLE_REAPER); // real deadline instead of the DBL_MAX idle sentinel
        }
    }

#ifndef ESTIMATED_HEIGHT_QUORUM_UNFIXED
    // Agreed sync target, once per tick: the growth bound tightens as lastBlock->timestamp advances
    // even when no peer comes or goes, and the convoy legs below read estimatedHeight. Mirror it,
    // since nothing else on this tick refreshes the lock-free status the UI polls.
    _BRPeerManagerRecomputeEstimatedHeight(manager);
    _BRPeerManagerRefreshCachedStatus(manager);
#endif

#ifndef CONVOY_C1_UNFIXED
    // ---- UNSERVABLE-HOLE backstop (paced-convoy fix wave, C-1 variant) ------
    //
    // Runs BEFORE the residual driver and the B2 valve, because a HOLE below the
    // in-memory block floor is exactly the hole neither of them can ever act on:
    // its getcfilters stop hash cannot resolve, so
    // _BRPeerManagerRequestCFiltersWithStopHashLocked returns 0, Pass C commits
    // only on `sent > 0`, `attempts` never increments, RetireCapped never fires —
    // so it can never reach gaveUp and the B2 valve is structurally BLIND to it.
    // Meanwhile _cfLedgerAdvance caps scannedThrough at min(outstanding[0],
    // gaveUp[0]) - 1, so that one hole pins the scan frontier the whole convoy
    // keys on, FOREVER and INVISIBLY. (Even a volunteered cfilter would not help:
    // _peerRelayedCFilter drops a response whose block is not in manager->blocks.)
    //
    // SCOPE, deliberately narrow. This covers the PIN — a hole that exists and can
    // never be served. The other half of C-1, a resumed frontier below the floor
    // with NO hole at all, is owned by BRPeerManagerSnapAutoFetchThroughToScanFrontier
    // (which SyncService calls on every sync start, right after the ledger restore
    // — the only moment that state can be created), and the two re-Init-at-a-new-
    // floor sites surface their own skipped band. Keeping this predicate keyed on a
    // real hole also keeps it silent through the steady state, where holes sit
    // comfortably above the retention floor (min(cfNext, LowestNeededHeight) - 144).
    if (_cfConvoyScanArmed(manager)) {
        uint32_t pinH = UINT32_MAX;
        if (manager->cfLedger.outstandingCount > 0) pinH = manager->cfLedger.outstanding[0].height;
        if (manager->cfLedger.gaveUpCount > 0 && manager->cfLedger.gaveUp[0] < pinH) {
            pinH = manager->cfLedger.gaveUp[0];
        }
        if (pinH != UINT32_MAX) {
            uint32_t c1Floor = _BRPeerManagerBlockFloor(manager);
            if (c1Floor > 0 && pinH < c1Floor) {
                uint32_t c1Lowest = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
                _BRPeerManagerSurfaceUnscannableLocked(manager, c1Lowest, c1Floor,
                                                       "KeepAlive: a hole below the in-memory block floor "
                                                       "that no retry could ever serve");
                // RECONCILE THE FORWARD-FETCH CURSOR TO THE SURFACED FRONTIER —
                // the same Step-2 reconciliation BRPeerManagerSnapAutoFetchThrough-
                // ToScanFrontier does, and for the same reason. The other three
                // surfacing sites (the arming clamp, the cfheaders floor snap and
                // the floor re-anchor) all set start/cursor to the new floor
                // THEMSELVES; this one did not, and left alone it re-opens the very
                // silent skip the surfacing exists to close: the cursor can sit
                // ABOVE the frontier (e.g. armed at the saved tip by the
                // EnableAutoCompactFilterFetch clamp), so the next forward fetch
                // starts above it and RecordRequested raises requestedThrough
                // NON-CONTIGUOUSLY over the gap — and _cfLedgerAdvance then sails
                // scannedThrough across heights that were never requested and are
                // NOT below abandonedBelow. Before fix-wave R2 that gap was zero by
                // coincidence (the resume floor WAS the clamped cursor + 1); with
                // the floor now SAVE_BLOCK_COUNT-1 lower it is a real 299-height
                // hole, so the reconciliation has to be explicit.
                //
                // Order matters, exactly as in the snap: clamp DOWN to what was
                // actually requested (cfLedger.requestedThrough is the persisted
                // truth — a cursor above it means the range in between was never on
                // the wire), then UP to frontier-1, so the result is always >= the
                // frontier and the next reqStart == the frontier itself.
                uint32_t c1After = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
#ifdef CONVOY_C1_NO_CURSOR_RECONCILE
                c1After = 0;   // RED-before-green shape ONLY: the surfacing still runs,
                               // only the cursor reconciliation is compiled out.
#endif
                if (c1After > 0) {
                    if (manager->autoFetchCFiltersStart > c1After) manager->autoFetchCFiltersStart = c1After;
                    if (manager->autoFetchCFiltersThrough > manager->cfLedger.requestedThrough) {
                        manager->autoFetchCFiltersThrough = manager->cfLedger.requestedThrough;
                    }
                    if ((c1After - 1) > manager->autoFetchCFiltersThrough) {
                        manager->autoFetchCFiltersThrough = c1After - 1;
                    }
                }
            }
        }
    }
#endif

#if CF_LEDGER_DRIVE_REREQUEST
    // Phase 2 driver: (1) drain any buffered header-race filters whose block
    // header + cfheader have since connected (the crux credit path above) and
    // age out stale buffered bytes, then (2) best-effort re-request the RESIDUAL
    // drop set (verify/parse/disconnect holes) via peek/commit EVERY tick. The
    // old global `if (BufferedCount == 0)` gate is DELETED (Task 4): a header
    // re-sync can orphan buffered hashes, and those stale entries kept
    // BufferedCount>0 forever, starving residual re-request for every height
    // (the production livelock). Instead a per-height O(1) reverse-map suppressor
    // skips only heights whose canonical block is currently buffered (in-flight),
    // so undrained header-race heights are still not duplicate-requested — without
    // any single stale buffered hash being able to wedge the whole path shut.
    {
        uint32_t nowSec = (uint32_t)time(NULL);
        uint8_t scratch[2048];                              // >= max cfilter (675 B observed); 3x headroom vs a
                                                            // protocol change / unusually dense block making
                                                            // ~675 B history. A filter beyond this still self-heals
                                                            // via the residual re-request path (no loss), but this
                                                            // keeps the fast buffer-drain covering all realistic sizes.
        struct _cfDrainCtx dctx = { manager, BRWalletGetFilterElements(manager->wallet) }; // elements ONCE per batch
        BRCFScanLedgerDrainConnected(&manager->cfLedger, _cfBufIsReady, &dctx,
                                     scratch, sizeof scratch, _cfBufEval, CF_FILTER_DRAIN_PER_TICK);
        BRWalletFilterElementsFree(dctx.elems);             // free once (accepts NULL)

        // Task 3 byte-reclamation backstop, once per tick: age out any pruned/
        // orphaned buffered filter a peer keeps re-serving (BufferFilter's de-dup
        // resets `at`, so an `at`-keyed age-out never fires; this keys off the
        // immutable firstAt). Now that the buffer no longer gates the residual
        // path, this must run every tick so those bytes are eventually reclaimed.
        BRCFScanLedgerEvictAgedFilters(&manager->cfLedger, nowSec);

        BRCFScanLedgerRetireCapped(&manager->cfLedger);


        // ---- B2: THE ABANDONMENT VALVE (spec Part B2) -----------------------
        //
        // WHY IT EXISTS. RetireCapped (immediately above) is the ONLY thing that
        // creates gaveUp entries, and once a height is in gaveUp NO driver ever
        // re-requests it: both BRCFScanLedgerNextRerequest and
        // BRCFScanLedgerPeekRerequestRange iterate `outstanding` only. Because
        // _cfLedgerAdvance caps scannedThrough at min(outstanding[0], gaveUp[0])-1,
        // that single hole pins BRCFScanLedgerLowestNeededHeight — the frontier the
        // whole paced convoy keys its windows on — FOREVER. An un-retired gaveUp
        // hole is a permanent, silent sync wedge.
        //
        // WHY IT IS NOT "gaveUp => abandon". gaveUp means only "5 retries elapsed",
        // which is a HEURISTIC for unservable. During a convoy climb retries can
        // exhaust for transient, convoy-induced reasons — the peer set rotated, the
        // fleet was momentarily saturated, the range was briefly unavailable. A
        // gaveUp on a canonical in-chain height during a healthy convoy is a PACING
        // BUG SIGNAL, not a licence to abandon; abandoning there silently drops a
        // real wallet receive. So the valve proves CONNECTED-CF-SUBSET REFUSAL:
        //   1. If NO connected CF-capable peer exists, do NOTHING — this stall is
        //      not the height's fault and not this valve's to own. Wait for a peer.
        //   2. Otherwise RE-ARM the hole against the CURRENT (possibly healed) peer
        //      set: back to `outstanding`, attempts = 0, removed from gaveUp so it
        //      has exactly one home. The residual driver above then rotates it
        //      across every connected CF peer over a full 30/60/120/120/120 cycle.
        //   3. Abandon ONLY on re-exhaustion that was provably OFFERED AND REFUSED:
        //      rearmCycles >= CF_CONVOY_REARM_MAX (=2, so one unlucky peer-rotation
        //      cycle cannot false-positive) AND every offer in the deciding cycle
        //      actually reached a connected CF peer (the offersReachedLivePeer
        //      latch) AND >= 1 CF peer is connected right now.
        //
        // ---- F4 Part B: TWO DEFECTS IN THE ABOVE, BOTH FIXED HERE ---------------
        //
        // (B-i) THE ARM PREDICATE WAS BLIND TO A CAPPED OUTSTANDING HOLE. It read
        // "gaveUp[0] < outstanding[0].height", i.e. it treated every outstanding
        // entry as recoverable-and-being-retried. An outstanding entry at
        // CF_REREQ_MAX_ATTEMPTS is not: NextRerequest skips it and
        // PeekRerequestRange never selects it, so no driver will ever offer it
        // again. It is a parked hole that merely failed to reach gaveUp (because
        // _cfLedgerMoveToGaveUp found gaveUp full), and it pins the frontier
        // forever while the valve reads its own predicate as FALSE. That is exactly
        // the state the frozen-frontier field trace terminated in
        // (outstanding[0] = F+1 at attempts 5, gaveUp[0] = F+2, gaveUp at its
        // ceiling). F4 Part A removes the easy route in by sizing CF_GAVEUP_MAX to
        // CF_OUTSTANDING_MAX; this removes the last one. The valve now asks
        // BRCFScanLedgerPinningHole for the lowest hole in EITHER list and acts iff
        // that hole is not OFFERABLE — so a capped outstanding hole and a gaveUp
        // hole get the same treatment, which is the only honest reading of "no
        // driver will ever touch this again".
        //
        // (B-ii) IT ACTED ON ONE HEIGHT PER CYCLE. Holes arrive in runs — Peek
        // coalesces up to CF_REREQ_MAX_RANGE (1000) contiguous heights into ONE
        // getcfilters, and a dead range that size retires as a block. Re-arming and
        // abandoning ONE height per (1 + CF_CONVOY_REARM_MAX) x 7.5-min sequence
        // would take ~15 DAYS to clear a 1000-height band: an escape that exists on
        // paper and not in the field. Both halves now act on the contiguous parked
        // RUN at the pin, bounded by CF_REREQ_MAX_RANGE — the same unit the driver
        // already re-requests as one message, so the whole run shares one retry
        // cycle and one offered-and-refused verdict, and the band clears in one
        // ~22.5-min sequence. The DECISION is unchanged and still per-run-member:
        // BRCFScanLedgerAbandonableRunFrom only extends the abandonment run across
        // heights that individually satisfy rearmCycles >= rearmMax AND
        // offersReachedLivePeer — the first that does not ends the run and becomes
        // the next tick's pin.
        //
        // THE INVARIANT (outranks liveness, unchanged by any of this): NOTHING here
        // advances scannedThrough over a height that never received MarkEvaluated.
        // Both abandonment primitives raise abandonedBelow FIRST and only then let
        // _cfLedgerAdvance climb, and both report the count so the WARN below is
        // exactly a WARN on any advance — the band is SURFACED (abandonedBelow →
        // CfAbandonmentStore → banner → rescan / node-reconcile), never silently
        // skipped. AbandonGaveUpBelow additionally clamps its target at the lowest
        // still-OUTSTANDING hole, so it can never pass a height that is still being
        // retried.
        //
        // HONEST SCOPE — do NOT widen this claim. What is proven is refusal by the
        // CURRENTLY-CONNECTED CF-peer subset, NOT fleet-wide unservability. Under
        // fleet saturation (a canon oracle that HAS the filter sitting at
        // maxconnections, so we never connect to it) a SERVABLE height can still be
        // abandoned here. That residual is deliberately accepted because the
        // abandoned band stays surfaced and recoverable (node-reconcile covers any
        // height CF-independently; a full rescan re-covers it) — a recoverable
        // inconvenience, never a silent loss. It is bounded, not eliminated.
        //
        // LOCKING: manager->lock is NON-recursive and is HELD here, so every read
        // goes through the lock-free BRCFScanLedger* API — NEVER the public
        // BRPeerManagerLowestNeededHeight/AbandonedBelow accessors, which take this
        // same lock and would self-deadlock.
#ifndef CONVOY_NO_B2_VALVE
        {
            uint32_t gvH = 0;
            uint8_t  gvCycles = 0, gvOffersLive = 0;
            int      pinArmed = 0;    // is the pinning hole the valve's business this tick?

            // Only the hole that actually PINS the scan frontier is the valve's
            // business. _cfLedgerAdvance caps scannedThrough at
            // min(outstanding[0], gaveUp[0]) - 1, so the pinning hole is exactly the
            // LOWEST hole of either kind — and the valve acts iff NO DRIVER WILL EVER
            // OFFER IT AGAIN (a gaveUp hole, or a capped outstanding one: see F4
            // Part B-i above). A hole sitting ABOVE a still-retrying one is NOT what
            // blocks the convoy, and abandoning it would drop coverage nothing was
            // waiting on.
            //
            // Deliberately NOT written as `pin == LowestNeededHeight`: that reads
            // scannedThrough, which only ever moves in MarkEvaluated, so a floor gap
            // that has not been evaluated yet (a fresh/resumed scan whose lowest
            // heights were never requested) would leave LowestNeededHeight below the
            // hole and the valve permanently inert — the wedge, back again.
#ifdef CONVOY_B2_ARM_PREDICATE_UNFIXED
            // RED-before-green shape ONLY (never in a production build): the PRE-F4
            // predicate. It reads outstanding[0] as recoverable regardless of its
            // attempt count, so a CAPPED outstanding hole below gaveUp[0] — one no
            // driver will ever offer again — reads as "being retried" and the valve
            // stays inert while that hole pins the frontier forever.
            pinArmed = (BRCFScanLedgerLowestGaveUp(&manager->cfLedger, &gvH, &gvCycles, &gvOffersLive) &&
                        (manager->cfLedger.outstandingCount == 0 ||
                         gvH < manager->cfLedger.outstanding[0].height));
#else
            {
                int pinOfferable = 1;
                pinArmed = BRCFScanLedgerPinningHole(&manager->cfLedger, &gvH, &pinOfferable,
                                                     &gvCycles, &gvOffersLive) && ! pinOfferable;
            }
#endif
            if (pinArmed) {
                // Where the pin LIVES decides which abandonment primitive can reach
                // it. AbandonGaveUpBelow only drops gaveUp entries; a capped
                // OUTSTANDING pin needs the surfacing path
                // (_BRPeerManagerSurfaceUnscannableLocked → AbandonUnscannableBelow),
                // which drops from both lists. Both raise abandonedBelow and WARN, so
                // either way the band is surfaced, never silently skipped. Read
                // through the lock-free struct fields — manager->lock is HELD.
                const int pinInGaveUp = (manager->cfLedger.gaveUpCount > 0 &&
                                         manager->cfLedger.gaveUp[0] == gvH);

                // Count with the SAME predicate the residual driver's Pass A uses to
                // pick `chosen`, so "a CF peer is connected" means exactly "the
                // driver could have offered this hole to somebody". Counted in FULL
                // (no early break): the number goes in the abandonment WARN, and
                // "refused across 1 connected peer" vs "across 8" is exactly the
                // evidence the REARM_MAX tuning signal is read from.
                int cfPeers = 0;
                for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
                    if (_BRPeerManagerPeerCanServeFilters(manager->connectedPeers[i - 1])) cfPeers++;
                }

#ifdef CONVOY_B2_PEER_BLIND
                // RED-before-green shape ONLY (never in a production build): the
                // valve stops caring whether any CF peer is connected, so a hole
                // that was never offered to ANYONE gets abandoned.
                cfPeers = 1;
#endif
#ifdef CONVOY_B2_IGNORE_OFFER_LATCH
                // RED-before-green shape ONLY: the valve checks CF-peer presence at
                // the abandon INSTANT instead of THROUGHOUT the deciding cycle, so a
                // mid-cycle peer flap reads identically to five live refusals.
                gvOffersLive = 1;
#endif
#ifdef CONVOY_B2_REARM_ONCE
                const uint32_t rearmMax = 1;   // RED-before-green shape ONLY: pins the =2 tuning
#else
                const uint32_t rearmMax = CF_CONVOY_REARM_MAX;
#endif
#ifdef CONVOY_B2_SINGLE_HEIGHT_STEP
                // RED-before-green shape ONLY: the PRE-F4 one-height-per-cycle valve.
                // Correct per height, but ~15 days to clear one CF_REREQ_MAX_RANGE
                // dead band — an escape that exists on paper only (F4 Part B-ii).
                const size_t runCap = 1;
#else
                const size_t runCap = CF_REREQ_MAX_RANGE;
#endif

                if (cfPeers > 0) {
                    if (gvCycles >= rearmMax && gvOffersLive) {
                        // ---- ABANDON: offered-and-refused by live CF peers across a
                        // full deciding cycle, with a CF peer connected right now.
                        // Extend across the contiguous parked run whose EVERY member
                        // individually carries the same proof; the first that does not
                        // ends the run and becomes the next tick's pin.
                        uint32_t runHi = gvH;
                        size_t   runN  = BRCFScanLedgerAbandonableRunFrom(&manager->cfLedger, gvH, runCap,
                                                                          (uint8_t)rearmMax, &runHi);
                        if (runN > 0) {
                            uint32_t cnt = 0, lo = 0, hi = 0;
                            if (pinInGaveUp) {
                                BRCFScanLedgerAbandonGaveUpBelow(&manager->cfLedger, runHi + 1u,
                                                                 &cnt, &lo, &hi);
                                // Determinism guard (retained): abandonedBelow advances IFF
                                // gaveUp was actually dropped, so cnt>0 <=> advance <=> WARN.
                                if (cnt > 0) {
                                    CF_RETENTION_WLOG("[CF-SCAN] ABANDONED %u height(s) [%u..%u] — refused by every "
                                                      "connected CF peer across %u re-arm cycle(s) (%d CF peer(s) "
                                                      "connected); abandonedBelow=%u — reconcile or rescan to recover",
                                                      cnt, lo, hi, (unsigned)gvCycles, cfPeers,
                                                      BRCFScanLedgerAbandonedBelow(&manager->cfLedger));
                                }
                            }
                            else {
                                // The capped-OUTSTANDING pin (gaveUp was full when it
                                // re-exhausted). Same evidence, same surfacing contract —
                                // abandonedBelow + WARN — via the primitive that can
                                // actually drop an outstanding entry. It warns internally
                                // on cnt>0, so the determinism shape is identical.
                                _BRPeerManagerSurfaceUnscannableLocked(manager, gvH, runHi + 1u,
                                        "B2: retry-exhausted and un-parkable (gaveUp at its ceiling), "
                                        "offered and refused by every connected CF peer");
                            }
                        }
                    }
                    else {
                        // ---- RE-ARM: give it a fresh full retry cycle against the
                        // CURRENT peer set. Also the path a TAINTED deciding cycle
                        // takes (gvOffersLive == 0) — a cycle whose offers did not all
                        // reach a live peer can never be the one that abandons, so the
                        // hole keeps being worked instead. Run-wide (bounded by
                        // CF_REREQ_MAX_RANGE) so the whole band shares ONE cycle and
                        // Peek coalesces it back into ONE getcfilters.
                        size_t n = BRCFScanLedgerReArmParkedRun(&manager->cfLedger, gvH, runCap);
                        if (n > 0) {
                            // Peer-less log: passing the bare BR_PEER_NONE sentinel to
                            // peer_log casts it to BRPeerContext* and writes inet_ntop's
                            // host string past the end of the stack temporary (see the
                            // "sync failed — no peers connected" site). Use _peer_log.
                            _peer_log("cf-ledger: B2 re-armed %zu parked hole(s) from %u for a fresh retry "
                                      "cycle (cycle %u, %d CF peer(s) connected, prev cycle %s, pin was %s)\n",
                                      n, gvH, (unsigned)(gvCycles + 1), cfPeers,
                                      gvOffersLive ? "fully offered to live peers"
                                                   : "TAINTED (an offer missed a live peer)",
                                      pinInGaveUp ? "parked in gaveUp"
                                                  : "CAPPED in outstanding (gaveUp at its ceiling)");
                        }
                    }
                }
                // cfPeers == 0 -> deliberately nothing at all (step 1).
            }
        }
#endif // CONVOY_NO_B2_VALVE

        // Build the reverse-map skip set ONCE per tick (before the peek loop):
        // enumerate the SMALL buffered hash set and resolve each to its main-chain
        // height via manager->blocks (BRSetGet, O(1) per hash). This is the whole
        // point of the reverse map — NEVER compute canonical(H) by a forward
        // prevBlock walk (thousands of derefs deep in the floor/recovery regime,
        // under manager->lock, would ANR). An orphaned/pruned/header-not-connected
        // hash resolves to NULL and contributes no skip height (correct: its
        // outstanding height is still re-requested). Heap-sized to the ACTUAL
        // buffered count (not the CF_FILTER_BUF_SLOTS=2048 worst case), so
        // KeepAlive's stack frame carries no ~72 KiB fixed reservation --
        // KeepAlive runs ~every 10s under the lock, so a per-tick malloc/free is
        // negligible. If the buffer is empty or a malloc fails, nSkip stays 0 ->
        // no suppression this tick (the bounded, harmless redundant re-fetch the
        // volume analysis already accepts), never a crash.
        size_t nBuf = BRCFScanLedgerBufferedCount(&manager->cfLedger);
        UInt256  *bufHashes   = nBuf ? malloc(nBuf * sizeof(*bufHashes))   : NULL;
        uint32_t *skipHeights = nBuf ? malloc(nBuf * sizeof(*skipHeights)) : NULL;
        size_t nSkip = 0;
        if (bufHashes && skipHeights) {
            size_t got = BRCFScanLedgerBufferedHashes(&manager->cfLedger, bufHashes, nBuf);
            for (size_t i = 0; i < got; i++) {
                BRMerkleBlock *b = BRSetGet(manager->blocks, &bufHashes[i]);
                if (b && b->height != BLOCK_UNKNOWN_HEIGHT) skipHeights[nSkip++] = b->height;
            }
        }

        // Task 3 — single-descent residual tick, restructured into three passes
        // so all stop hashes resolve in ONE O(chainLen) descent (Pass B) instead
        // of up to CF_REREQ_BATCH_PER_TICK deep _BRPeerManagerBlockHashAtHeight
        // walks under manager->lock (the raised-floor ANR class). The passes are
        // behaviour-identical to the old fused peek->send->commit loop:
        //   Pass A collects the SAME (rs,cap,chosen) tuples the fused loop would
        //          have sent — same suppressor skip, same tip-clip, same rotate-
        //          away peer selection, same minH advance, same break conditions;
        //   Pass B resolves every collected stop height to its hash in one descent;
        //   Pass C sends each range with its pre-resolved stop hash and commits
        //          ONLY on a real send (sent>0), exactly as before.
        // Per-tick fixed-size scratch (no malloc), bounded by CF_REREQ_BATCH_PER_TICK.
        struct { uint32_t rs; uint32_t cap; BRPeer *chosen; } collected[CF_REREQ_BATCH_PER_TICK];
        size_t nCollected = 0;

        uint32_t tipH = manager->lastBlock ? manager->lastBlock->height : 0, minH = 0;

#ifdef CF_PIN_DIAG
        // ---- DIAGNOSTIC ONLY (never a production build): why is the PIN not sent? -----
        // The B2 valve arms only on a PARKED pin, parked means attempts >= MAX, and attempts
        // only advance on a SEND that reaches the wire. So a pin that can never be sent can
        // never park and the valve is permanently inert. This dumps the pin's full state and
        // is followed by a marker in Pass A recording whether Peek actually offered it, which
        // together name which of the six skip reasons applies.
        uint32_t diagPinH = 0; int diagPinOfferable = 1;
        uint8_t  diagCycles = 0, diagOffersLive = 0;
        int      diagHavePin = BRCFScanLedgerPinningHole(&manager->cfLedger, &diagPinH,
                                                         &diagPinOfferable, &diagCycles, &diagOffersLive);
        if (diagHavePin) {
            const BRCFOutstanding *pe = NULL;
            for (size_t i = 0; i < manager->cfLedger.outstandingCount; i++) {
                if (manager->cfLedger.outstanding[i].height == diagPinH) { pe = &manager->cfLedger.outstanding[i]; break; }
            }
            int inGaveUp = (manager->cfLedger.gaveUpCount > 0 && manager->cfLedger.gaveUp[0] == diagPinH);
            uint32_t floorH = _BRPeerManagerBlockFloor(manager);
            UInt256  pinHash = _BRPeerManagerBlockHashAtHeight(manager, diagPinH);
            int cfp = 0;
            for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
                if (_BRPeerManagerPeerCanServeFilters(manager->connectedPeers[i - 1])) cfp++;
            }
            debug_log("[CF-PIN] h=%u where=%s offerable=%d attempts=%u/%u cycles=%u offersLive=%u "
                      "due=%d(reqAt=%u now=%u) blockFloor=%u belowFloor=%d hashResolvable=%d "
                      "cfPeers=%d tip=%u scanned=%u outstanding=%zu gaveUp=%zu\n",
                      diagPinH, inGaveUp ? "gaveUp" : (pe ? "outstanding" : "NEITHER"),
                      diagPinOfferable,
                      (unsigned)(pe ? pe->attempts : 0), (unsigned)CF_REREQ_MAX_ATTEMPTS,
                      (unsigned)diagCycles, (unsigned)diagOffersLive,
                      pe ? (int)(nowSec >= pe->requestedAt) : -1,
                      (unsigned)(pe ? pe->requestedAt : 0), (unsigned)nowSec,
                      floorH, (int)(diagPinH < floorH), (int)(! UInt256IsZero(pinHash)),
                      cfp, tipH,
                      BRCFScanLedgerScannedThrough(&manager->cfLedger),
                      BRCFScanLedgerOutstandingCount(&manager->cfLedger),
                      BRCFScanLedgerGaveUpCount(&manager->cfLedger));
        }
        int diagPinOffered = 0;
#endif

        // ---- Pass A: collect (no resolve, no send, no commit) ----
        for (unsigned n = 0; n < CF_REREQ_BATCH_PER_TICK; n++) {
            uint32_t rs = 0, re = 0;
            if (! BRCFScanLedgerPeekRerequestRange(&manager->cfLedger, nowSec, minH, &rs, &re)) break;
#ifdef CF_PIN_DIAG
            if (diagHavePin && rs <= diagPinH && diagPinH <= re) diagPinOffered = 1;
#endif

            // Reverse-map suppressor: rs's canonical block is currently buffered
            // (in-flight via the buffer-drain path) -- skip past just rs so the
            // next peek can still offer rs+1..re, the same skip-past idiom as the
            // tip clip below. A buffered height sparse mid-run may ride along in a
            // coalesced range: the accepted, bounded (backoff x 5-cap) redundant
            // fetch -- deliberately NOT prevented here (no per-candidate walk).
            int rsInFlight = 0;
            for (size_t i = 0; i < nSkip; i++) { if (skipHeights[i] == rs) { rsInFlight = 1; break; } }
            if (rsInFlight) {
#ifdef CF_PIN_DIAG
                if (diagHavePin && rs == diagPinH) debug_log("[CF-PIN] skip=reverse-map-suppressed h=%u\n", rs);
#endif
                minH = rs + 1; continue;
            }

            uint32_t cap = (re <= tipH) ? re : tipH;
            if (cap < rs) {
#ifdef CF_PIN_DIAG
                if (diagHavePin && rs == diagPinH) debug_log("[CF-PIN] skip=beyond-tip h=%u re=%u tip=%u\n", rs, re, tipH);
#endif
                minH = re + 1; continue;   // whole offered run is beyond the tip -- skip past it
            }

            // Rotate away from whichever peer this hole's lowest height was last
            // sent to (if any) -- same "don't re-dial the peer that just dropped
            // it" intent as the forward driver's peer selection.
            UInt128 avoidA = UINT128_ZERO;
            uint16_t avoidP = 0;
            for (size_t i = 0; i < manager->cfLedger.outstandingCount; i++) {
                if (manager->cfLedger.outstanding[i].height == rs) {
                    avoidA = manager->cfLedger.outstanding[i].peer;
                    avoidP = manager->cfLedger.outstanding[i].port;
                    break;
                }
            }

            BRPeer *chosen = NULL, *any = NULL;
            for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
                BRPeer *p = manager->connectedPeers[i - 1];
                if (! _BRPeerManagerPeerCanServeFilters(p)) continue;
                if (! any) any = p;
                if (avoidP != 0 && p->port == avoidP && UInt128Eq(p->address, avoidA)) continue;
                chosen = p;
                break;
            }
            if (! chosen) chosen = any;
            if (! chosen) {
                // No CF-capable peer connected at all -- nothing to do this tick.
                // B2 latch: this run was DUE and got no offer, so the elapsed backoff
                // was NOT productive retry time against a live peer. Taint the cycle
                // so it can never be the deciding (abandoning) one -- an un-offered
                // height must never read as an offered-and-refused one.
                BRCFScanLedgerMarkOffersMissedLivePeer(&manager->cfLedger, rs, re);
                break;
            }

            collected[nCollected].rs     = rs;
            collected[nCollected].cap    = cap;
            collected[nCollected].chosen = chosen;
            nCollected++;
            minH = re + 1;
        }

#ifdef CF_PIN_DIAG
        if (diagHavePin && ! diagPinOffered) {
            debug_log("[CF-PIN] NOT OFFERED by Peek this tick (h=%u) — Peek skipped it: not due, "
                      "attempts>=MAX, or not a candidate\n", diagPinH);
        }
#endif

        // ---- Pass B: resolve every collected stop height in ONE descent ----
        // The getcfilters wire message carries startHeight as an integer and the
        // STOP as a hash, so only the cap heights need resolving (resolving the
        // start too would be dead work — and gating on a start-hash miss would
        // suppress a send the fused loop makes, breaking send-set identity). n is
        // bounded by CF_REREQ_BATCH_PER_TICK (<= 2*CF_REREQ_BATCH_PER_TICK).
        uint32_t stopHeights[CF_REREQ_BATCH_PER_TICK];
        UInt256  stopHashes[CF_REREQ_BATCH_PER_TICK];
        for (size_t c = 0; c < nCollected; c++) stopHeights[c] = collected[c].cap;
        _BRPeerManagerResolveHashesAtHeightsLocked(manager, stopHeights, nCollected, stopHashes);

        // ---- Pass C: send each range with its pre-resolved stop hash + commit ----
        for (size_t c = 0; c < nCollected; c++) {
            uint32_t rs = collected[c].rs, cap = collected[c].cap;
            BRPeer  *chosen = collected[c].chosen;

            // Between-pass staleness guard (defensive operator condition): a
            // height collected in Pass A may have DRAINED (MarkEvaluated) before
            // Pass C reaches it. Nothing drains between passes within one locked
            // tick today, but re-check the range's LOWEST height (rs) is still
            // outstanding so a future change can't silently double-request or
            // mis-commit a resolved height. If rs is gone, skip both the send
            // and the commit — no getcfilters, no attempt bump.
            int rsStillOutstanding = 0;
            for (size_t i = 0; i < manager->cfLedger.outstandingCount; i++) {
                if (manager->cfLedger.outstanding[i].height == rs) { rsStillOutstanding = 1; break; }
            }
            if (! rsStillOutstanding) continue;

            size_t sent = _BRPeerManagerRequestCFiltersWithStopHashLocked(manager, rs, cap, stopHashes[c], chosen);
            if (sent > 0) {
                BRCFScanLedgerCommitRerequest(&manager->cfLedger, rs, cap, chosen->address, chosen->port, nowSec);
                peer_log(chosen, "cf-ledger: re-requested residual holes [%u..%u]", rs, cap);
            }
            else {
                // Nothing went on the wire (unresolvable stop hash, dead socket, ...).
                // No attempt was burned, but the retry opportunity passed WITHOUT
                // reaching a live CF peer -- taint the cycle for the same reason as
                // the no-peer break in Pass A.
#ifdef CF_PIN_DIAG
                if (diagHavePin && rs <= diagPinH && diagPinH <= cap) {
                    debug_log("[CF-PIN] send FAILED for range [%u..%u] containing pin %u — "
                              "stopHashResolved=%d\n", rs, cap, diagPinH,
                              (int)(! UInt256IsZero(stopHashes[c])));
                }
#endif
                BRCFScanLedgerMarkOffersMissedLivePeer(&manager->cfLedger, rs, cap);
            }
        }
        free(bufHashes);      // per-tick heap skip-set (free(NULL) is safe)
        free(skipHeights);
        manager->cfLedger.lastDriveAt = nowSec;
    }
#endif // CF_LEDGER_DRIVE_REREQUEST

    // ---- PACED-CONVOY DRIVER B1 (spec Part B1) -----------------------------
    //
    // WHY THIS EXISTS AT ALL — read before touching either half. The Part-A gate
    // suppresses the two TIP-RACING continuations, and suppressing a continuation
    // REMOVES THE ONLY THING THAT RE-FIRES IT. Worse, the forward getcfilters
    // auto-fetch has exactly ONE production trigger anywhere in this file: a
    // cfheaders arrival (_peerRelayedCFHeaders). So the gate alone is a silent
    // permanent wedge, and this block is its un-suppressor — they ship together.
    //
    // The sharpest case is the DRAIN TROUGH: a wallet killed and resumed
    // mid-descent at the moment the ledger had drained EMPTY — outstanding == 0,
    // gaveUp == 0 — while the restored cfheader frontier still sits above
    // scannedThrough+1. There is no hole for the residual driver above (both
    // NextRerequest and PeekRerequestRange iterate `outstanding` only) and no
    // cfheaders arrival for the forward fetch. Nothing can create the first
    // outstanding entry, the scan never advances, the window never re-opens, and
    // deep history is silently never scanned while the wallet reports itself
    // progressing. B1.1 below is what breaks that.
    //
    // LOCKING: manager->lock is NON-recursive and is HELD here. Every ledger read
    // below goes through the lock-free ledger-level API (BRCFScanLedger*), never
    // the public BRPeerManager* accessors, which take this same lock (self-deadlock).
    //
    // NO ELIGIBLE PEER == DO NOTHING THIS TICK. Every leg selects its own peer and
    // silently skips when none is connected; that stall is the connect path's, not
    // this driver's.
#ifndef CONVOY_NO_B1_DRIVER
    if (_cfConvoyScanArmed(manager)) {
        uint32_t blockTip = manager->lastBlock ? manager->lastBlock->height : 0;
        uint32_t cfhNext  = manager->compactFilterChain
                            ? BRCompactFilterChainNextHeight(manager->compactFilterChain) : 0;

        // ---- B1.1: forward cfilter drive (THE load-bearing fix) -------------
        // Deliberately NOT window-gated: the forward cfilter fetch ADVANCES the
        // scan frontier the whole convoy is keyed on — gating it would deadlock
        // the convoy from the other side. Its back-pressure is CF_OUTSTANDING_LOWWATER,
        // which is orthogonal to the window (spec Part A, "never gated").
        //
        // This MIRRORS the caller-side steps of the cfheaders-arrival path in
        // _peerRelayedCFHeaders (the `autoFetchCFiltersEnabled` block there),
        // because _BRPeerManagerRequestCFiltersLocked does NEITHER of them
        // internally — it only resolves the stop hash and sends:
        //   (1) advance autoFetchCFiltersThrough to reqStop on a REAL send. Omit
        //       it and this drive re-requests the same batch every 10 s forever.
        //   (2) BRCFScanLedgerRecordRequested(Dropped) the range. Omit it and the
        //       in-flight heights are untracked, so _cfLedgerAdvance sails
        //       scannedThrough PAST an unscanned height — a silent missed receive,
        //       the exact bug class this subsystem exists to prevent.
        // Keep the two paths byte-comparable; if one changes, change both.
        if (cfhNext > 0
#if CF_LEDGER_DRIVE_REREQUEST
            && _cfForwardFetchAllowed(manager)
#endif
            ) {
            uint32_t cfhFrontier = cfhNext - 1;   // NextHeight is one PAST the last appended cfheader

            // ---- REMOVED: the forward-gap gate (CF_FORWARD_GAP_MAX) ------------------
            //
            // It used to hold the forward fetch whenever the cursor led scannedThrough by
            // >= 2 * MAX_CFILTERS_RESULTS, on the theory that the budget was better spent
            // letting the residual driver close the contiguous prefix (measured: 89.3% of
            // arrivals landing outside the pinning hole's window).
            //
            // Its comment claimed "Not a deadlock: if the prefix is genuinely unservable the
            // B2 valve raises abandonedBelow, which reopens this gate." That is FALSE when
            // the pin is not yet PARKED. Reproduced on a Note 8, 2026-08-02, fresh wallet:
            //
            //   cf-ledger: scannedThrough=23899999 outstanding=2000 gaveUp=0 pending=0
            //   paced convoy: holding forward cfilters — cursor 23901999 is 2000 ahead of
            //                 the scan frontier 23899999 (cap 2000)
            //
            // Height 23,900,000 (the filter-chain anchor) was never served by any peer, so
            // scannedThrough could not advance; the gap sat at EXACTLY the cap, so the gate
            // held; the valve never armed because `attempts` stayed at 2/5 and gaveUp was
            // empty. Ten minutes, 733 filters delivered, frontier moved zero blocks. The
            // escape the comment relied on requires the valve to have PARKED the pin first,
            // which the gate itself helps prevent by starving the drive.
            //
            // AND IT WAS REDUNDANT. Back-pressure on a runaway cursor already exists two
            // lines above, in the forward driver's own precondition:
            //     BRCFScanLedgerOutstandingCount(&manager->cfLedger) < CF_OUTSTANDING_LOWWATER
            // That brake keys on the OUTSTANDING COUNT, which drains on every arrival, so it
            // always releases itself. The gate keyed on the SCAN FRONTIER, which can freeze —
            // and a frozen frontier latches it shut permanently. Same goal, but one is
            // self-releasing and the other is not. Measured on the Note 8 after removal:
            // outstanding oscillated 2716 -> 3328 -> 3050 -> 3729 around LOWWATER (3072)
            // while the frontier climbed ~580 blocks/min, i.e. the surviving brake does the
            // job the gate was added for.
            //
            // The waste it targeted is real but self-correcting; this converted it into a
            // hard stop. If a cursor brake is ever wanted again, key it on something that
            // drains (outstanding count, in-flight bytes) — never on the frontier.

            uint32_t reqStart = manager->autoFetchCFiltersThrough + 1;
            if (reqStart < manager->autoFetchCFiltersStart) reqStart = manager->autoFetchCFiltersStart;
            if (reqStart <= cfhFrontier) {        // == "autoFetchCFiltersThrough < cfHeadersFrontier", post-clamp
                uint32_t reqStop = cfhFrontier;
                if (reqStop > reqStart + (MAX_CFILTERS_RESULTS - 1)) {
                    reqStop = reqStart + (MAX_CFILTERS_RESULTS - 1);
                }
                // Select with the SAME predicate _BRPeerManagerRequestCFiltersLocked
                // uses for its own fallback, so the peer recorded in the ledger is
                // provably the peer the getcfilters went to (the residual driver's
                // rotate-away logic keys on that record).
                BRPeer *fp = NULL;
                for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
                    if (_BRPeerManagerPeerCanServeFilters(manager->connectedPeers[i - 1])) {
                        fp = manager->connectedPeers[i - 1];
                        break;
                    }
                }
                if (fp) {
                    size_t n = _BRPeerManagerRequestCFiltersLocked(manager, reqStart, reqStop, fp);
                    if (n > 0) {
                        manager->autoFetchCFiltersThrough = reqStop;
#if CF_LEDGER_DRIVE_REREQUEST
                        // Never silent about CF_OUTSTANDING_MAX overflow (Phase 2):
                        // log the dropped-oldest-holes range so a hole caused by
                        // hitting the hard cap is loud instead of a silent missed-scan.
                        uint32_t dLo = CF_LEDGER_NO_DROP, dHi = CF_LEDGER_NO_DROP;
                        int nDropReq = BRCFScanLedgerRecordRequestedDropped(&manager->cfLedger, reqStart, reqStop,
                                                      fp->address, fp->port, (uint32_t)time(NULL), &dLo, &dHi);
                        if (nDropReq > 0) {
                            peer_log(fp, "cf-ledger: OUTSTANDING OVERFLOW — dropped %d oldest holes [%u..%u]",
                                     nDropReq, dLo, dHi);
                        }
#else
                        BRCFScanLedgerRecordRequested(&manager->cfLedger, reqStart, reqStop,
                                                      fp->address, fp->port, (uint32_t)time(NULL));
#endif
                        peer_log(fp, "paced convoy: forward cfilters [%u..%u] (%zu blocks) — KeepAlive drive "
                                 "(no cfheaders arrival needed)", reqStart, reqStop, n);
                    }
                }
            }
        }

        // ---- B1.2: cfheaders advance re-kick --------------------------------
        // The window predicate is recomputed LIVE (B1.1 above may have moved the
        // scan frontier's accounting, and the ledger is the single source). The
        // "more work exists" bound is the BLOCK-HEADER tip, not estimatedHeight:
        // _BRPeerManagerRequestNextCFHeaders clamps its own batchEnd to
        // lastBlock->height (so cfheaders can never overtake the header frontier)
        // and returns early once `next > tip`. cfhNext == 0 means NULL/empty chain,
        // where the FIRST batch is still owed. No extra throttle is needed or wanted:
        // that function's cfHeadersRequestedThrough/cfHeadersRequestTime guard
        // already serializes one batch in flight, so a per-tick call self-no-ops.
        if (! CF_CONVOY_CFH_GATED(manager) && manager->lastBlock &&
            (cfhNext == 0 || cfhNext <= blockTip)) {
            BRPeer *fp = _BRPeerManagerAnyFilterCapablePeer(manager);
            if (fp) _BRPeerManagerRequestNextCFHeaders(manager, fp, /*isConvoyAdvance=*/1);
        }

        // ---- B1.3: getheaders advance re-kick -------------------------------
        // Re-issues the CF-only header continuation BRPeer.c holds while the window
        // is full. Full exponential locators (same primitive as the orphan re-anchor
        // and the tip-stall watchdog) so a walk-back is possible, not just a forward
        // pull. Prefer the download peer; fall back to any live peer, since a
        // resumed manager can have downloadPeer == NULL while peers are connected.
        //
        // TWO conditions, both load-bearing (see CF_CONVOY_HDR_REKICK_BASE_SECS in
        // BRPeerManager.h for the full cost argument):
        //   (i)  an OBSERVED FROZEN TIP (convoyLastHdrTip) -- BRPeerSendGetheaders
        //        has no in-flight guard of its own and BRPeer.c's own continuation
        //        is already running while the window is open, so firing on an
        //        ADVANCING tip would duplicate every 2000-header batch;
        //   (ii) a RATE LIMIT on top, because "frozen" cannot tell "nothing is in
        //        flight" from "a ~440 KB reply is in flight and not parsed yet"
        //        (BRPeer.c issues its continuation BEFORE the relay loop). Without
        //        it a slow link gets one injected getheaders per ~10 s tick, each
        //        reply spawning its own persistent lockstep continuation chain
        //        (N x ~2.2 MB of duplicate headers per window-open period), and an
        //        estimatedHeight above every reachable header -- it is recomputed
        //        from the connected peers' agreed height on peer events and once per
        //        tick, but the high-water line in _peerRelayedBlock only ever raises
        //        it -- leaves a fully-synced wallet "below the network tip" with the
        //        window open until the next recompute lowers it, i.e. 0-header round
        //        trips meanwhile. The interval doubles while
        //        unproductive and RESETS on real tip progress below, so an ordinary
        //        descent always pays only BASE.
        uint32_t hdrTip    = manager->lastBlock ? manager->lastBlock->height : 0;
        int      hdrFrozen = (hdrTip <= manager->convoyLastHdrTip);
        // ONE evaluation of the window verdict, reused by both the episode reset and
        // the send condition, so the two can never disagree within a tick. Read AFTER
        // B1.2 deliberately: a floor-snap/re-anchor there has already moved the scan
        // frontier, and this must see the post-snap verdict.
        int      hdrGated  = CF_CONVOY_HDR_GATED(manager);

        if (! hdrFrozen) {
            // The continuation chain is demonstrably alive: forget the backoff so the
            // NEXT stall is re-kicked at BASE rather than at the ceiling.
            manager->convoyHdrKickBackoff = CF_CONVOY_HDR_REKICK_BASE_SECS;
        }
        // GATED -> OPEN: end of episode (fix round 2). The backoff is a penalty for
        // UNPRODUCTIVE RE-KICKS, and a gated period issues none, so it can neither
        // earn one nor carry one across. Crucially this is NOT covered by the
        // !hdrFrozen reset above: hdrFrozen and hdrGated are INDEPENDENT --
        // _cfConvoyHdrGated can flip open->full->open purely from scanFrontier
        // movement (B1.2's floor-snap/re-anchor, or the scan simply falling a full
        // window behind) with lastBlock->height never advancing, so a genuinely
        // stalled tip that had already escalated to the ceiling would make the reopen
        // wait out up to CF_CONVOY_HDR_REKICK_MAX_SECS -- in exactly the resume-a-
        // held-continuation case B1.3 exists to serve. Clearing the stamp too (rather
        // than only resetting the backoff) restores the pre-throttle behaviour that a
        // reopen is served on the VERY NEXT tick.
        //
        // NOT A BYPASS: the reopen re-kick immediately re-arms the interval at BASE
        // and the backoff resumes doubling from there, so a pathological gate flap
        // costs at most one ~1.2 KB getheaders per full open->gated->open cycle -- and
        // a cycle requires the header frontier to actually cross CF_CONVOY_WINDOW
        // (10 000 blocks) in both directions, which cannot happen per-tick. Round-1's
        // property is untouched: a permanently OPEN window never transitions, so a
        // permanently frozen tip still decays to the 600 s ceiling.
        if (CF_CONVOY_HDR_REKICK_GATE_RESET && ! hdrGated && manager->convoyHdrWasGated) {
            manager->convoyHdrKickBackoff = CF_CONVOY_HDR_REKICK_BASE_SECS;
            manager->convoyLastHdrKickAt  = 0;   // == "never re-kicked" -> immediately due
        }
        manager->convoyHdrWasGated = (uint8_t)(hdrGated ? 1 : 0);

        if (hdrFrozen && ! hdrGated && manager->lastBlock &&
            hdrTip < manager->estimatedHeight) {
            uint32_t backoff = manager->convoyHdrKickBackoff
                               ? manager->convoyHdrKickBackoff : CF_CONVOY_HDR_REKICK_BASE_SECS;
            if (CF_CONVOY_HDR_REKICK_DUE(manager, backoff)) {
                BRPeer *dp = _BRPeerManagerHeaderSyncPeer(manager);
                if (dp) {
                    UInt256 locators[BR_VLA_LEN(_BRPeerManagerBlockLocators(manager, NULL, 0))];
                    size_t locatorsCount = _BRPeerManagerBlockLocators(manager, locators,
                                                                       sizeof(locators)/sizeof(*locators));
                    peer_log(dp, "paced convoy: re-kicking held header continuation from tip %"PRIu32
                             " (window open, header frontier frozen; next re-kick in >=%us)",
                             hdrTip, backoff);
                    BRPeerSendGetheaders(dp, locators, locatorsCount, UINT256_ZERO);
                    // Stamp + back off ONLY on a real send, so a tick with no eligible
                    // peer neither consumes the interval nor escalates the backoff.
                    manager->convoyLastHdrKickAt  = time(NULL);
                    manager->convoyHdrKickBackoff = (backoff >= CF_CONVOY_HDR_REKICK_MAX_SECS / 2)
                                                    ? CF_CONVOY_HDR_REKICK_MAX_SECS : backoff * 2;
                }
            }
        }
        manager->convoyLastHdrTip = hdrTip;

        // B1.2 can floor-snap/re-anchor (BRCFScanLedgerInit at a new floor +
        // compactFilterChain freed), which moves the scan frontier and therefore the
        // HEADER window verdict pushed at the top of this tick. Recompute + re-push
        // so BRPeer.c's continuation reads this tick's truth, not the pre-drive one.
        _BRPeerManagerPushConvoyHdrGate(manager);
    }
#endif // CONVOY_NO_B1_DRIVER

#ifdef CF_AGE_DIAG
    // ---- WHY IS `outstanding` PINNED NEAR ITS CEILING? (diagnostic build only) ----
    //
    // Measured 2026-08-03, armed Phase-2 deep restore: outstanding sat at 3300-4044
    // against CF_OUTSTANDING_MAX 4096, so the forward back-pressure gates
    // (BRCFScanLedgerOutstandingCount < CF_OUTSTANDING_LOWWATER, which exist ONLY when
    // armed) stayed shut and only 49 getcfilters went out in 10 minutes -- scan rate
    // 1418 blk/min against ~5250 blk/min of headers.
    //
    // TWO EXPLANATIONS, OPPOSITE FIXES, and the logs cannot tell them apart:
    //   (A) the entries are mostly YOUNG -- a normal in-flight pipeline that is simply
    //       deeper than a 4096 buffer. Fix: bigger buffer / paced issuance.
    //   (B) the entries are mostly OLD -- heights stuck mid-ladder occupying slots for
    //       the full 30/60/120/120/120 = 7.5 min. Fix: the retry ladder, not the buffer.
    // Guessing between them is how four designs died this session. So: measure.
    //
    // Buckets are age since the LAST request (requestedAt, unix secs), plus the attempts
    // histogram, which separates "waiting on a first answer" from "deep in the ladder".
    {
        BRCFScanLedger *_l = &manager->cfLedger;
        time_t _now = time(NULL);
        unsigned _a5 = 0, _a30 = 0, _a120 = 0, _a300 = 0, _aOld = 0, _aNever = 0;
        unsigned _att[CF_REREQ_MAX_ATTEMPTS + 1];
        memset(_att, 0, sizeof(_att));
        for (size_t _i = 0; _i < _l->outstandingCount; _i++) {
            uint8_t _n = _l->outstanding[_i].attempts;
            if (_n <= CF_REREQ_MAX_ATTEMPTS) _att[_n]++;
            uint32_t _ra = _l->outstanding[_i].requestedAt;
            if (_ra == 0) { _aNever++; continue; }
            long _age = (long)_now - (long)_ra;
            if (_age < 5)        _a5++;
            else if (_age < 30)  _a30++;
            else if (_age < 120) _a120++;
            else if (_age < 300) _a300++;
            else                 _aOld++;
        }
        _peer_log("[CF-AGE] outstanding=%zu (max %u, lowwater %u) | age: <5s=%u <30s=%u "
                  "<2m=%u <5m=%u older=%u never-requested=%u | attempts: 0=%u 1=%u 2=%u "
                  "3=%u 4=%u 5=%u\n",
                  _l->outstandingCount, (unsigned)CF_OUTSTANDING_MAX,
                  (unsigned)CF_OUTSTANDING_LOWWATER,
                  _a5, _a30, _a120, _a300, _aOld, _aNever,
                  _att[0], _att[1], _att[2], _att[3], _att[4], _att[5]);
    }
#endif // CF_AGE_DIAG

    MGR_UNLOCK(manager);
}

int BRPeerManagerDisconnect(BRPeerManager *manager)
{
    struct timespec ts;
    int drained = 1;
    // SIGNED, matching the struct fields (BRPeerManagerStruct declares peerThreadCount,
    // dnsThreadCount and maxConnectCount as `int`). These were `size_t` locals, which turned a
    // transient NEGATIVE count into an infinite wait: copying int -1 into a size_t yields
    // 18,446,744,073,709,551,615, so `peerThreadCount > 0` is true forever and this function
    // never returns — while startSync holds PEER_GUARD, wedging the whole wallet.
    //
    // A negative count is reachable. There are five decrement sites, and the one below at the
    // "waiting for network" branch decrements on the ASSUMPTION that a Connecting peer's thread
    // will not also decrement on its way out. If it does, the count goes to -1. One double
    // decrement is enough to hang the process permanently.
    //
    // The bounded wait added alongside this makes the hang survivable; signed types make it
    // unreachable by this route. Both are wanted: the bound is containment, this is the fix.
    int peerThreadCount, dnsThreadCount, maxConnectCount;
    BRPeer *p;
    
    assert(manager != NULL);
    MGR_LOCK(manager);
    
    // prevent new peers from being spawned
    maxConnectCount = manager->maxConnectCount;
    manager->maxConnectCount = 0;
    // C1: every in-flight getdata dies with these connections. A block arriving after a
    // reconnect was not solicited by the reconnected session, so it must not complete a height.
    _BRPeerManagerClearSolicitedBlocksLocked(manager);
    
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        p = manager->connectedPeers[i - 1];
        manager->connectFailureCount = MAX_CONNECT_FAILURES; // prevent futher automatic reconnect attempts
        BRPeerDisconnectTagged(p, BR_DISC_TAG_MANAGER_STOP);
        // NO pre-decrement for peers still in Connecting. This used to knock peerThreadCount down
        // for each such peer on the theory that a thread parked in connect() never exits on its
        // own. It does: BRPeerDisconnect close()s the socket, _BRPeerWaitConnect's poll() returns,
        // and the thread runs _peerThreadCleanup -- which decrements AGAIN. That double count was
        // merely a negative number under the old unbounded wait (the size_t hang); under the
        // deferred free in BRPeerManagerFree it is an UNDERCOUNT of live threads, i.e. a free
        // under a running thread -- exactly the crash the deferral exists to prevent.
    }

    // Defensive: if any other path has already driven these negative, treat them as drained rather
    // than waiting on a count that can never be satisfied.
    if (manager->peerThreadCount < 0) manager->peerThreadCount = 0;
    if (manager->dnsThreadCount < 0)  manager->dnsThreadCount = 0;

    peerThreadCount = manager->peerThreadCount;
    dnsThreadCount = manager->dnsThreadCount;
    MGR_UNLOCK(manager);
    // BOUNDED WAIT. This loop previously had NO exit condition -- it spun until the counts hit
    // zero, on a ONE-NANOSECOND nanosleep, i.e. a busy-wait re-acquiring manager->lock thousands
    // of times a second.
    //
    // That is fatal because of WHO CALLS IT: startSync runs BRPeerManagerDisconnect +
    // BRPeerManagerFree while holding PEER_GUARD, the global JNI mutex every bridge entry point
    // needs. If a peer thread never decrements peerThreadCount, this spins forever with that
    // guard held and the ENTIRE wallet stops -- keepalive, CF scan, status reads, all of it.
    // Measured on a Note 8, 2026-08-06:
    //
    //     07:57:45  startSync: recreating peer manager
    //     08:02:53  PEER_GUARD=308.7s startSync:762    <- still climbing, never released
    //
    // ...while peer threads were STILL RELAYING BLOCKS (#23012500, #23036000) five minutes in,
    // so the count was never going to reach zero. One thread had burned ~900s of CPU in this
    // spin and 93 of 103 threads sat queued behind the guard. The wallet also never persisted
    // its CF ledger while wedged, so the NEXT launch abandoned 333,701 blocks from the birth
    // height instead of resuming.
    //
    // A teardown that cannot complete must not be able to hold the process hostage. Give up
    // after PEER_DISCONNECT_WAIT_SECS and say so with the counts, so the underlying
    // "thread never exits" defect stays visible instead of being silently absorbed.
    //
    // 1 ms rather than 1 ns: the old value turned this into a lock-contention generator that
    // starved the very threads it was waiting on.
    ts.tv_sec = 0;
    ts.tv_nsec = 1000000; // 1 ms

    double _discStart = _cfNowMs();
    while (peerThreadCount > 0 || dnsThreadCount > 0) {
#ifdef DISCONNECT_WAIT_UNBOUNDED
        // RED ARM ONLY (peer_disconnect_bounded_kat) — never defined in a production build.
        // Restores the pre-fix shape: no deadline, so a thread that never exits hangs here
        // forever with PEER_GUARD held by the caller.
        if (0) {
#else
        if (_cfNowMs() - _discStart >= (double)PEER_DISCONNECT_WAIT_SECS * 1000.0) {
#endif
            CF_SLOW_WLOG("[CF-SLOW] BRPeerManagerDisconnect gave up after %us waiting for %d "
                         "peer thread(s) and %d dns thread(s) to exit — proceeding rather than "
                         "holding the peer-manager guard forever",
                         (unsigned)PEER_DISCONNECT_WAIT_SECS,
                         peerThreadCount, dnsThreadCount);
            drained = 0;

            // WHERE are they stuck?
            //
            // The first on-device sighting (2026-08-07) answered the previous version of this
            // question and REFUTED the hypothesis written here: all 8 threads reported
            // status=Connected with socketOpen=**0**, not open. That combination cannot occur in
            // the read loop — BRPeerDisconnect sets socket=-1, both loops in _peerThreadRoutine
            // re-read ctx->socket every iteration and exit, and the routine then sets
            // status=Disconnected. So the threads are in message DISPATCH, which reaches the
            // manager callbacks below and takes THIS lock. The remaining unknown is which message
            // and for how long, which BRPeerCurrentMessageType/Secs now report.
            //
            // TRYLOCK, not MGR_LOCK. The suspected wedge is a thread holding manager->lock, and
            // blocking here would hang inside the very bounded wait that exists to stop this
            // function hanging — the diagnostic would become the outage. If the lock is held we
            // say so and report what can be read lock-free, which for the dispatch fields is
            // everything that matters.
            // BOUNDED RETRY, not a single try. The first cut used one trylock and lost to
            // ordinary contention on its very first on-device firing: it reported the holder as
            // _peerRelayedBlock held for 0.0s — i.e. a momentary, healthy hold — and skipped the
            // peer census, which is the entire reason this block exists. One attempt answers
            // "was the lock free at this instant", which is not a question anyone asked.
            //
            // Retrying for DIAG_LOCK_WAIT_MS keeps the useful case (transient contention: we get
            // the census) without reintroducing the unbounded wait this whole function exists to
            // avoid. If it is still unavailable after the budget, the lock really is being held
            // or convoyed, and THAT is the finding — reported with the holder, not silently.
            enum { DIAG_LOCK_WAIT_MS = 500, DIAG_LOCK_STEP_MS = 10 };
            int _diagLocked = 0;
            for (int _w = 0; _w < DIAG_LOCK_WAIT_MS / DIAG_LOCK_STEP_MS; _w++) {
                if (pthread_mutex_trylock(&manager->lock) == 0) { _diagLocked = 1; break; }
                struct timespec _dts = { 0, DIAG_LOCK_STEP_MS * 1000000L };
                nanosleep(&_dts, NULL);
            }
            if (! _diagLocked) {
                const char *_hf = NULL;
                int         _hl = 0;
                double      _hms = BRPeerManagerLockHeldMs(&_hf, &_hl);
                CF_SLOW_WLOG("[CF-SLOW]   manager->lock UNAVAILABLE for %dms (holder now %s:%d, "
                             "held %.1fs) — peer census skipped. A holder that keeps changing with "
                             "a small held-time is a CONVOY (many short holds starving the "
                             "dispatchers), not one long hold",
                             (int)DIAG_LOCK_WAIT_MS, _hf ? _hf : "?", _hl, _hms / 1000.0);
            }
            for (size_t i = _diagLocked ? array_count(manager->connectedPeers) : 0; i > 0; i--) {
                BRPeer *sp = manager->connectedPeers[i - 1];
                const char *inMsg = BRPeerCurrentMessageType(sp);
                double      inFor = BRPeerCurrentMessageSecs(sp);
                CF_SLOW_WLOG("[CF-SLOW]   stuck peer %s:%u status=%d socketOpen=%d lastRecv=%.0fs ago "
                             "dispatching=%s for %.1fs",
                             BRPeerHost(sp), (unsigned)sp->port,
                             (int)BRPeerConnectStatus(sp), BRPeerIsSocketOpen(sp) ? 1 : 0,
                             (double)time(NULL) - BRPeerLastRecvTime(sp),
                             (inMsg && inMsg[0]) ? inMsg : "(not in dispatch)", inFor);
            }
            if (_diagLocked) pthread_mutex_unlock(&manager->lock);
            break;
        }
        nanosleep(&ts, NULL); // pthread_yield() isn't POSIX standard :(
        MGR_LOCK(manager);
        peerThreadCount = manager->peerThreadCount;
        dnsThreadCount = manager->dnsThreadCount;
        MGR_UNLOCK(manager);
    }
    
    MGR_LOCK(manager);
    manager->maxConnectCount = maxConnectCount;
    MGR_UNLOCK(manager);
    return drained;
}

// rescans blocks and transactions after earliestKeyTime (a new random download peer is also selected due to the
// possibility that a malicious node might lie by omitting transactions that match the bloom filter)
void BRPeerManagerRescan(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->cfBackfillQuietBelow = 0;   // a rescan ends every backfill run; real forks log again
    
    if (manager->isConnected) {
        // start the chain download from the most recent checkpoint that's at least a week older than earliestKeyTime
        
        if (manager->startSyncFrom != NULL) {
            // There is a block, from which we want to start the sync
            // startSyncFrom must be added in initialization
            manager->lastBlock = manager->startSyncFrom;
            BRSetAdd(manager->blocks, manager->lastBlock);
        } else {
            for (size_t i = manager->params->checkpointsCount; i > 0; i--) {
                if (i - 1 == 0 || manager->params->checkpoints[i - 1].timestamp + 7*24*60*60 < manager->earliestKeyTime) {
                    UInt256 hash = UInt256Reverse(manager->params->checkpoints[i - 1].hash);

                    BRMerkleBlock* temp = BRSetGet(manager->blocks, &hash);
                    if (temp != NULL)
                        manager->lastBlock = temp;
                    break;
                }
            }
        }

        BRWalletSetBlockHeight(manager->wallet, manager->lastBlock->height);   // the tip moved back; the wallet follows
#ifndef SEND_GATE_RED_MANAGER_MARK
        // The send gate's mark follows it down: the chain fetched again from here need not be the one the old tip
        // was on. A send confirmed above this height counts no confirmation until the headers pass it again.
        BRWalletLowerVerifiedMark(manager->wallet, manager->lastBlock->height);
#endif
        
        // Disconnect the current download peer so a new random one will be selected, unless it is the pinned peer,
        // which stays connected, a candidate and the download peer, and fetches the chain again from the moved-back
        // tip. The core cannot tell who set a pin: the slot holds the user's own node, or a filter peer that a
        // platform watchdog chose from the seeder's pool to hold through a stall. Keeping it is right for the own
        // node only, so the platform must release any other pin before it calls this (the Android bridge does,
        // bridge/rescan_pin_policy.h, before both of its rescans); a pin left set here is then the own node. Why
        // keep the own node:
        //  - the pinned redial dials only an address still in manager->peers, so dropping it lost the own node until
        //    the app injected it again at the next sync start; with an exclusive pin the wallet then had no peer at all
        //    (isConnected 0, no peers, nothing connected);
        //  - a new random download peer from the public pool is what pinning the own node is meant to avoid, and with
        //    an exclusive pin there is no other peer to choose;
        //  - the reason given above, a node lying by omitting transactions, is about a stranger; the own node is one
        //    the user paired, their choice of whom to trust.
        // This covers the rescan only. Other paths still drop the pinned node's address: a peer that ends in a timeout
        // or network error is array_rm'd from manager->peers in _peerDisconnected, and a sync that fails clears them
        // all, so the pinned redial can lose it there too.
        // A rescan still moves the tip back and lowers the verified mark (above) either way.
        // RESCAN_PIN_UNFIXED: red arm only (rescan_pinned_peer_kat), the old drop of a pinned download peer.
#ifndef RESCAN_PIN_UNFIXED
        int keepPinned = manager->downloadPeer &&
                         BRPeerIsPinned(manager->pinnedAddr, manager->pinnedPort,
                                        manager->downloadPeer->address, manager->downloadPeer->port);
#else
        int keepPinned = 0;
#endif
        if (manager->downloadPeer && ! keepPinned) {
            for (size_t i = array_count(manager->peers); i > 0; i--) {
                if (BRPeerEq(&manager->peers[i - 1], manager->downloadPeer)) array_rm(manager->peers, i - 1);
            }
            
            BRPeerDisconnectTagged(manager->downloadPeer, BR_DISC_TAG_DOWNLOAD_SWAP);
        }
        else if (keepPinned) {
            // No new download peer will come to request the headers from the moved-back tip, so ask the kept one,
            // as a newly adopted download peer is asked (_BRPeerManagerAdoptDownloadPeer).
            BRPeer *peer = manager->downloadPeer;

            BRPeerSetCurrentBlockHeight(peer, manager->lastBlock->height);
            if (manager->lastBlock->height < BRPeerLastBlock(peer) && _cfConvoyCanStartHeaderRequest(manager)) {
                UInt256 locators[BR_VLA_LEN(_BRPeerManagerBlockLocators(manager, NULL, 0))];
                size_t count = _BRPeerManagerBlockLocators(manager, locators, sizeof(locators)/sizeof(*locators));

                peer_log(peer, "rescan: the pinned download peer stays; fetching the chain again from it");
                BRPeerScheduleDisconnectTagged(peer, PROTOCOL_TIMEOUT, BR_DISC_TAG_SYNC); // schedule sync timeout
                BRPeerSendGetheaders(peer, locators, count, UINT256_ZERO);
            }
        }

        manager->syncStartHeight = 0; // a syncStartHeight of 0 indicates that syncing hasn't started yet
        MGR_UNLOCK(manager);
        BRPeerManagerConnect(manager);
    }
    else MGR_UNLOCK(manager);
}

// the (unverified) best block height reported by connected peers
uint32_t BRPeerManagerEstimatedBlockHeight(BRPeerManager *manager)
{
    assert(manager != NULL);
    // Lock-free read of the cached mirrors (_BRPeerManagerRefreshCachedStatus keeps
    // them current under the lock). Avoids blocking the UI thread behind a heavy sync.
    uint32_t last = atomic_load_explicit(&manager->cachedLastHeight, memory_order_relaxed);
    uint32_t est  = atomic_load_explicit(&manager->cachedEstimatedHeight, memory_order_relaxed);
    return (last < est) ? est : last;
}

// current proof-of-work verified best block height
uint32_t BRPeerManagerLastBlockHeight(BRPeerManager *manager)
{
    assert(manager != NULL);
    return atomic_load_explicit(&manager->cachedLastHeight, memory_order_relaxed);
}

// current proof-of-work verified best block timestamp (time interval since unix epoch)
uint32_t BRPeerManagerLastBlockTimestamp(BRPeerManager *manager)
{
    assert(manager != NULL);
    return atomic_load_explicit(&manager->cachedLastTimestamp, memory_order_relaxed);
}

uint32_t BRPeerManagerLastBlockInfo(BRPeerManager *manager, UInt256 *hash)
{
    uint32_t height = 0;
    UInt256 h = UINT256_ZERO;

    assert(manager != NULL);
    MGR_LOCK(manager);
    if (manager->lastBlock) {
        height = manager->lastBlock->height;
        h = manager->lastBlock->blockHash;
    }
    MGR_UNLOCK(manager);
    if (hash) *hash = h;
    return height;
}

// current network sync progress from 0 to 1
// startHeight is the block height of the most recent fully completed sync
double  BRPeerManagerSyncProgress(BRPeerManager *manager, uint32_t startHeight)
{
    assert(manager != NULL);
    // Lock-free: recompute from the cached mirrors so the overlay poll can't block
    // behind a heavy compact-filter sync holding manager->lock.
    uint32_t last      = atomic_load_explicit(&manager->cachedLastHeight, memory_order_relaxed);
    uint32_t est       = atomic_load_explicit(&manager->cachedEstimatedHeight, memory_order_relaxed);
    uint32_t syncStart = atomic_load_explicit(&manager->cachedSyncStartHeight, memory_order_relaxed);
    int hasDownloadPeer = atomic_load_explicit(&manager->cachedHasDownloadPeer, memory_order_relaxed);
    double progress;

    if (startHeight == 0) startHeight = syncStart;

    if (! hasDownloadPeer && syncStart == 0) {
        progress = 0.0;
    }
    else if (! hasDownloadPeer || last < est) {
        if (last > startHeight && est > startHeight) {
            progress = 0.001 + 0.999 * (last - startHeight)/(double)(est - startHeight);
        }
        else progress = 0.001;
    }
    else progress = 1.0;

    return progress;
}

// returns the number of peers that are connecting or connected (see BRPeerManager.h)
size_t BRPeerManagerPeerCount(BRPeerManager *manager)
{
    assert(manager != NULL);
    int c = atomic_load_explicit(&manager->cachedPeerCount, memory_order_relaxed);
    return (c > 0) ? (size_t)c : 0;
}

// returns the number of peers that have completed the version/verack handshake (see BRPeerManager.h)
size_t BRPeerManagerHandshakedPeerCount(BRPeerManager *manager)
{
    assert(manager != NULL);
    int c = atomic_load_explicit(&manager->cachedHandshakedPeerCount, memory_order_relaxed);
    return (c > 0) ? (size_t)c : 0;
}

// description of the peer most recently used to sync blockchain data
const char *BRPeerManagerDownloadPeerName(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);

    if (manager->downloadPeer) {
        sprintf(manager->downloadPeerName, "%s:%d", BRPeerHost(manager->downloadPeer), manager->downloadPeer->port);
    }
    else manager->downloadPeerName[0] = '\0';
    
    MGR_UNLOCK(manager);
    return manager->downloadPeerName;
}

static void _publishTxInvDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    
    free(info);
    MGR_LOCK(manager);
    _BRPeerManagerRequestUnrelayedTx(manager, peer);
    MGR_UNLOCK(manager);
}

// publishes tx to bitcoin network (do not call BRTransactionFree() on tx afterward)
void BRPeerManagerSetDandelionEnabled(BRPeerManager *manager, int enabled)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->dandelionEnabled = (enabled != 0);
    MGR_UNLOCK(manager);
}

void BRPeerManagerAddDandelionPeer(BRPeerManager *manager, UInt128 address)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    int known = 0;
    for (size_t i = array_count(manager->dandelionPeers); i > 0; i--) {
        if (UInt128Eq(manager->dandelionPeers[i - 1], address)) { known = 1; break; }
    }
    if (! known) array_add(manager->dandelionPeers, address);
    MGR_UNLOCK(manager);
}

// caller must hold manager->lock
static int _BRPeerManagerPeerIsDandelionCapable(BRPeerManager *manager, BRPeer *peer)
{
    for (size_t i = array_count(manager->dandelionPeers); i > 0; i--) {
        if (UInt128Eq(manager->dandelionPeers[i - 1], peer->address)) return 1;
    }
    return 0;
}

// caller must hold manager->lock; returns first connected Dandelion-capable peer or NULL
static BRPeer *_BRPeerManagerAnyDandelionPeer(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (_BRPeerManagerPeerIsDandelionCapable(manager, p)) return p;
    }
    return NULL;
}

int BRPeerManagerHasDandelionPeer(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    int r = manager->dandelionEnabled && _BRPeerManagerAnyDandelionPeer(manager) != NULL;
    MGR_UNLOCK(manager);
    return r;
}

#ifdef SEND_GATE_KAT_REFUSAL_HOOK
void send_gate_kat_refusal_hook(BRPeerManager *manager);   // host KAT only; never defined in a production build
#endif

int BRPeerManagerStemPublishTx(BRPeerManager *manager, BRTransaction *tx, void *info,
                               void (*callback)(void *info, int error))
{
    assert(manager != NULL && tx != NULL);
    if (! BRTransactionIsSigned(tx)) return 0;   // let the flood path report EINVAL
    MGR_LOCK(manager);

#ifndef SEND_GATE_RED_PUBLISH
    // The send gate (G3, BRSendGate.h): a transaction that spends a wallet coin and that the wallet does not
    // hold as valid is not listed and not announced. It is taken and released like a duplicate (never the
    // wallet's own record), and answered with the gate's code, so the caller does not flood it instead.
    // Whether tx is the wallet's own record is the gate's answer, taken under the wallet's lock while this lock
    // still keeps a manager-routed removal out. After the unlock a wallet-owned tx may be freed at any moment,
    // so it is not read again: not for its hash, not for a lookup.
    int gateOwn = 0;
    if (! BRWalletSendGatePublishAllows(manager->wallet, tx, &gateOwn)) {
        MGR_UNLOCK(manager);
#ifdef SEND_GATE_KAT_REFUSAL_HOOK
        send_gate_kat_refusal_hook(manager);   // host KAT only: acts where another thread could
#endif
#ifdef SEND_GATE_RED_PUBLISH_DEREF
        if (BRWalletTransactionForHash(manager->wallet, tx->txHash) != tx) BRTransactionFree(tx);   // comparison arm only
        (void)gateOwn;
#else
        if (! gateOwn) BRTransactionFree(tx);
#endif
        if (callback) callback(info, BR_SEND_GATE_EPUBLISH);
        return 1;
    }
#endif

    if (! manager->isConnected) { MGR_UNLOCK(manager); return 0; }

    BRPeer *stem = manager->dandelionEnabled ? _BRPeerManagerAnyDandelionPeer(manager) : NULL;
    if (! stem) { MGR_UNLOCK(manager); return 0; }   // caller floods instead

    UInt256 txHash = tx->txHash;
    // This function owns `tx`. When an equal transaction is already listed the list keeps the
    // object it has and ours has no owner left: release it. If the earlier publish is still
    // pending, this publish is answered EALREADY (after the unlock) and the earlier one carries
    // the verdict — in the mode it was published in: the live entry is neither re-marked as a stem
    // nor re-announced. Otherwise the stem phase is marked on the entry by hash, whichever object
    // it holds. The message type a getdata is answered with is stamped on the served copy
    // (_peerRequestedTx) from that mark; the handed object is not written. The publish-time
    // timestamp is written only on an object the list took as its own distinct copy: an object
    // the wallet already holds keeps the timestamp its owner gave it.
    int added = _BRPeerManagerAddTxToPublishList(manager, tx, info, callback);
#ifdef PUBLISH_STEM_TYPE_UNFIXED
    // Comparison arm only: the shape that wrote the type on the handed object and ignored the
    // add's answer, so a duplicate's object had no owner.
    tx->timestamp = (uint32_t)time(NULL);
    tx->is_dandelion = 1;
    (void)added;
#else
    // A duplicate that is the wallet's own record is the wallet's to release, never ours.
    if (added != PUBLISH_ADD_TAKEN && BRWalletTransactionForHash(manager->wallet, txHash) != tx) BRTransactionFree(tx);
    if (added == PUBLISH_ADD_PENDING) {
#ifndef PUBLISH_ANSWER_ONCE_UNFIXED
        _BRPeerManagerQueueAnswer(manager, info, callback, EALREADY);
#endif
        MGR_UNLOCK(manager);
        _BRPeerManagerFlushAnswers(manager);
        return 1;   // taken (and released) — the earlier publish carries the verdict
    }
    if (added == PUBLISH_ADD_TAKEN && BRWalletTransactionForHash(manager->wallet, txHash) != tx) {
        tx->timestamp = (uint32_t)time(NULL);
    }
#endif
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (! UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) continue;
        manager->publishedTx[i - 1].stemming = 1;
        manager->publishedTx[i - 1].stemAddress = stem->address;
        manager->publishedTx[i - 1].stemPort = stem->port;
        break;
    }

    BRPeerCallbackInfo *peerInfo = calloc(1, sizeof(*peerInfo));
    assert(peerInfo != NULL);
    peerInfo->peer = stem;
    peerInfo->manager = manager;
    _BRPeerManagerPublishPendingTx(manager, stem);      // inv(inv_tx) to the stem peer only
    BRPeerSendPing(stem, peerInfo, _publishTxInvDone);  // ping→pong confirms the inv was sent

    peer_log(stem, "dandelion: stem-submitted tx %s to single peer", BR_LOG_TX(txHash));
    MGR_UNLOCK(manager);
    _BRPeerManagerFlushAnswers(manager);
    return 1;
}

void BRPeerManagerFluffTx(BRPeerManager *manager, UInt256 txHash)
{
    assert(manager != NULL);
    MGR_LOCK(manager);

    // Found by the cached hash, never by reading a listed object. Ending the stem phase is a
    // change to the entry alone: a getdata from here on is answered with an ordinary tx.
    int listed = 0;
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (! UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) continue;
        manager->publishedTx[i - 1].stemming = 0;
#ifdef PUBLISH_STEM_TYPE_UNFIXED
        manager->publishedTx[i - 1].tx->is_dandelion = 0;   // comparison arm only: written on the listed object
#endif
        listed = 1;
    }
    if (! listed) { MGR_UNLOCK(manager); return; }

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *peer = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(peer) != BRPeerStatusConnected) continue;
        _BRPeerManagerPublishPendingTx(manager, peer);
        BRPeerCallbackInfo *peerInfo = calloc(1, sizeof(*peerInfo));
        assert(peerInfo != NULL);
        peerInfo->peer = peer;
        peerInfo->manager = manager;
        BRPeerSendPing(peer, peerInfo, _publishTxInvDone);
    }
    // Peer-less log (see the _peer_log note at the "sync failed" site above): passing
    // the bare BR_PEER_NONE sentinel to peer_log casts it to BRPeerContext* and writes
    // inet_ntop's host string past the end of the ~40-byte stack temporary — a stack
    // buffer overflow (-fstack-protector abort). Use the peer-less _peer_log.
    _peer_log("dandelion: embargo fluff — flooded tx %s to all peers\n", BR_LOG_TX(txHash));
    MGR_UNLOCK(manager);
}

void BRPeerManagerPublishTx(BRPeerManager *manager, BRTransaction *tx, void *info,
                            void (*callback)(void *info, int error))
{
    assert(manager != NULL);
    assert(tx != NULL && BRTransactionIsSigned(tx));
    int gateOwn = 0;   // G3: tx is the wallet's own record (the gate's answer; see the refusal branch)
    if (tx) MGR_LOCK(manager);
    
    if (tx && ! BRTransactionIsSigned(tx)) {
        MGR_UNLOCK(manager);
        // Ours to release unless the caller handed us the very object it registered with the
        // wallet (the classic register-then-publish caller): that one is the wallet's.
        if (BRWalletTransactionForHash(manager->wallet, tx->txHash) != tx) BRTransactionFree(tx);
        tx = NULL;
        if (callback) callback(info, EINVAL); // transaction not signed
    }
#ifndef SEND_GATE_RED_PUBLISH
    else if (tx && ! BRWalletSendGatePublishAllows(manager->wallet, tx, &gateOwn)) {
        // The send gate (G3, BRSendGate.h): a transaction that spends a wallet coin and that the wallet does
        // not hold as valid is not listed and not announced, connected or not. Ours to release unless it is
        // the wallet's own record. Which it is comes from the gate's answer, taken under the wallet's lock
        // while this lock still keeps a manager-routed removal out; after the unlock a wallet-owned tx may be
        // freed at any moment, so it is not read again: not for its hash, not for a lookup.
        MGR_UNLOCK(manager);
#ifdef SEND_GATE_KAT_REFUSAL_HOOK
        send_gate_kat_refusal_hook(manager);   // host KAT only: acts where another thread could
#endif
#ifdef SEND_GATE_RED_PUBLISH_DEREF
        if (BRWalletTransactionForHash(manager->wallet, tx->txHash) != tx) BRTransactionFree(tx);   // comparison arm only
#else
        if (! gateOwn) BRTransactionFree(tx);
#endif
        tx = NULL;
        if (callback) callback(info, BR_SEND_GATE_EPUBLISH);
    }
#endif
    else if (tx && ! manager->isConnected) {
        int connectFailureCount = manager->connectFailureCount;

        MGR_UNLOCK(manager);

        if (connectFailureCount >= MAX_CONNECT_FAILURES ||
            (manager->networkIsReachable && ! manager->networkIsReachable(manager->info))) {
            if (BRWalletTransactionForHash(manager->wallet, tx->txHash) != tx) BRTransactionFree(tx);   // see above
            tx = NULL;
            if (callback) callback(info, ENOTCONN); // not connected to bitcoin network
        }
        else MGR_LOCK(manager);
    }
    
    if (tx) {
        size_t i, count = 0;
        
        // An explicit flood (e.g. the wallet recovering a stranded send) ends any stem phase of
        // this tx: from here it is announced to every peer and served as an ordinary tx.
        for (i = array_count(manager->publishedTx); i > 0; i--) {
            if (! UInt256Eq(manager->publishedTxHashes[i - 1], tx->txHash)) continue;
            manager->publishedTx[i - 1].stemming = 0;
#ifdef PUBLISH_STEM_TYPE_UNFIXED
            if (manager->publishedTx[i - 1].tx) manager->publishedTx[i - 1].tx->is_dandelion = 0;   // comparison arm only
#endif
        }

        // This function owns `tx` (the JNI bridge hands it over and registers its own copy in
        // the wallet). When an equal transaction is already listed, the list keeps the object it
        // has — so ours has no owner left and is released. If the entry had no callback it adopts
        // ours; if its earlier publish is still pending, ours is answered EALREADY after the unlock
        // and the earlier publish carries the verdict. Nothing below reads tx; the inv still goes
        // out to every peer, which is the whole point of a retry. The publish-time timestamp is
        // written only on an object the list took as its own distinct copy: an object the wallet
        // already holds (the classic register-then-publish caller) keeps the timestamp its owner
        // gave it, and is never written without the wallet's lock.
        int added = _BRPeerManagerAddTxToPublishList(manager, tx, info, callback);
        int isWalletsObject = (BRWalletTransactionForHash(manager->wallet, tx->txHash) == tx);
        if (added == PUBLISH_ADD_TAKEN && ! isWalletsObject) tx->timestamp = (uint32_t)time(NULL);
        // A duplicate that is the wallet's own record (the classic caller re-publishing the object
        // it registered) is the wallet's to release, never ours.
        if (added != PUBLISH_ADD_TAKEN && ! isWalletsObject) BRTransactionFree(tx);
#ifndef PUBLISH_ANSWER_ONCE_UNFIXED
        if (added == PUBLISH_ADD_PENDING) _BRPeerManagerQueueAnswer(manager, info, callback, EALREADY);
#endif

        for (i = array_count(manager->connectedPeers); i > 0; i--) {
            if (BRPeerConnectStatus(manager->connectedPeers[i - 1]) == BRPeerStatusConnected) count++;
        }

        for (i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeer *peer = manager->connectedPeers[i - 1];
            BRPeerCallbackInfo *peerInfo;

            if (BRPeerConnectStatus(peer) != BRPeerStatusConnected) continue;
            
            // instead of publishing to all peers, leave out downloadPeer to see if tx propogates/gets relayed back
            // TODO: XXX connect to a random peer with an empty or fake bloom filter just for publishing
            if (peer != manager->downloadPeer || count == 1) {
                _BRPeerManagerPublishPendingTx(manager, peer);
                peerInfo = calloc(1, sizeof(*peerInfo));
                assert(peerInfo != NULL);
                peerInfo->peer = peer;
                peerInfo->manager = manager;
                BRPeerSendPing(peer, peerInfo, _publishTxInvDone);
            }
        }

        MGR_UNLOCK(manager);
        _BRPeerManagerFlushAnswers(manager);
    }
}

// A wallet-side removal of a transaction keeps the publish list in agreement with the wallet: no
// entry may go on naming a transaction the wallet has just discarded. Under the manager lock it
// records which listed hashes the wallet holds, removes the transaction (and any dependants) from
// the wallet, then drops every entry whose hash was held before and is not held now, answering a
// pending publish callback with ECANCELED once — after the lock is released. The entry to drop is
// chosen by the hash cached in the entry, never by dereferencing the entry's object. The same purge
// follows the manager's own unrelayed-transaction cleanup (_requestUnrelayedTxGetdataDone), so both
// wallet-side removals keep the list in agreement.
//
// Releases: a wallet-owned entry's object was the wallet's, released by the wallet; the list's own
// distinct copy of the discarded send (the wallet's bridge always publishes such a copy) is
// released by the list here — nothing else holds it, and serving or announcing a send the wallet
// discarded would bring it back. An entry for a hash the wallet never held is untouched.
void BRPeerManagerRemoveTransaction(BRPeerManager *manager, UInt256 txHash)
{
    assert(manager != NULL);
    assert(! UInt256IsZero(txHash));
    MGR_LOCK(manager);
    assert(manager->wallet != NULL);   // set once in BRPeerManagerNewEx, never cleared

    size_t listed = array_count(manager->publishedTx);
    int held[listed > 0 ? listed : 1];
    _BRPeerManagerSnapshotHeld(manager, held);
    BRWalletRemoveTransaction(manager->wallet, txHash);
    _BRPeerManagerPurgeReleasedRecords(manager, held);
    _BRTxPeerListDrop(manager->txRejects, txHash);
#ifndef RELAY_EVIDENCE_UNFIXED
    _BRTxPeerListDrop(manager->txRelays, txHash);   // the relay record lasts as long as the transaction
#endif

    MGR_UNLOCK(manager);
    _BRPeerManagerFlushAnswers(manager);
}

#ifdef CANCEL_SEND_KAT_HOOK
void cancel_send_kat_before_swap_hook(BRPeerManager *manager, UInt256 txHash);   // host KAT only; never defined in a production build
#endif

// CANCEL-SEND (BRPeerManager.h has the contract, BRCancelSend.h the rules). The swap is this manager's and not
// the wallet's because the publish list holds plain pointers to transactions the wallet owns: a peer handler
// that looks one up and reads it holds this lock from the lookup to the last use, so the swap, which frees
// the send and everything built on it, runs inside one hold of this lock, between the snapshot and the purge
// BRPeerManagerRemoveTransaction uses. Lock order is the manager's usual one: this lock, then the wallet's.
BRCancelSendResult BRPeerManagerCancelSend(BRPeerManager *manager, UInt256 txHash, uint64_t approvedFee,
                                           uint64_t approvedAmount, const UInt256 approvedLater[],
                                           size_t approvedLaterCount, const void *seed, size_t seedLen,
                                           const BRCancelSendPlatform *platform, BRTransaction **cancelOut,
                                           UInt256 **removedOut, size_t *removedCountOut)
{
    BRTransaction *tx = NULL, *copy;
    UInt256 *later = NULL, *removed = NULL, cancelHash;
    size_t laterCount = 0, removedCount = 0;
    uint64_t balance = 0;
    BRCancelSendResult r;

    if (cancelOut) *cancelOut = NULL;
    if (removedOut) *removedOut = NULL;
    if (removedCountOut) *removedCountOut = 0;
    if (! manager) return BR_CANCEL_NO_MANAGER;   // no manager is paired with the wallet
    if (! cancelOut || ! platform || ! platform->claim || ! platform->release || UInt256IsZero(txHash) ||
        (removedOut && ! removedCountOut)) return BR_CANCEL_ARGUMENTS;
    assert(manager->wallet != NULL);   // set once in BRPeerManagerNewEx, never cleared

    // Steps 1 to 3: check and build under the wallet lock, sign outside it.
    r = BRWalletCancelBuildSigned(manager->wallet, txHash, approvedFee, approvedAmount, approvedLater,
                                  approvedLaterCount, platform->assetDetectionComplete,
                                  seed, seedLen, &tx, &later, &laterCount);
    if (r != BR_CANCEL_OK) return r;

    // The caller's copy, made before anything changes: after the swap nothing may fail.
    copy = BRTransactionCopy(tx);

    if (! copy) {
        BRTransactionFree(tx);
        free(later);
        return BR_CANCEL_NO_MEMORY;
    }

    // Step 4: the claim, for the SIGNED txid (a legacy input's signature is part of it).
    cancelHash = tx->txHash;

    if (! platform->claim(cancelHash, tx->inputs, tx->inCount, platform->now)) {
        BRTransactionFree(tx);
        BRTransactionFree(copy);
        free(later);
        return BR_CANCEL_RESERVED;
    }

#ifdef CANCEL_SEND_KAT_HOOK
    cancel_send_kat_before_swap_hook(manager, txHash);   // host KAT only: acts where another thread could
#endif

    // Step 5: check again and swap, in one hold of this lock and, inside it, one hold of the wallet lock.
#ifndef CANCEL_SEND_RED_NO_PURGE
    MGR_LOCK(manager);

    size_t listed = array_count(manager->publishedTx);
    int held[listed > 0 ? listed : 1];
    _BRPeerManagerSnapshotHeld(manager, held);
#endif
    r = BRWalletCancelSwap(manager->wallet, txHash, tx, later, laterCount, platform->assetDetectionComplete,
                           &removed, &removedCount, &balance);
#ifndef CANCEL_SEND_RED_NO_PURGE
    if (r == BR_CANCEL_OK) {
        // No entry outlives its record: the wallet's own records that were listed (a send a peer relayed
        // back, the parent of a published child) and the list's own copies alike, by cached txid.
        _BRPeerManagerPurgeReleasedRecords(manager, held);

        for (size_t i = 0; i < removedCount; i++) {
            _BRTxPeerListDrop(manager->txRejects, removed[i]);
            _BRTxPeerListDrop(manager->txRelays, removed[i]);
            _BRTxPeerListDrop(manager->txRequests, removed[i]);
        }
    }

    MGR_UNLOCK(manager);
    _BRPeerManagerFlushAnswers(manager);
#endif

    // Step 6. The claim is released on every way out after step 4: the wallet now holds the cancel's coins as
    // spent by the cancel, or nothing was swapped and the signed transaction is freed here.
    platform->release(cancelHash);
    free(later);

    if (r != BR_CANCEL_OK) {
        BRTransactionFree(tx);
        BRTransactionFree(copy);
        return r;
    }

    // By txid only, with both locks released: nothing handed out here is an object the wallet can free.
    BRWalletCancelDeliver(manager->wallet, removed, removedCount, cancelHash, balance, platform->info, platform->cancelAdded);
    if (removedOut) { *removedOut = removed; *removedCountOut = removedCount; }
    else free(removed);
    *cancelOut = copy;
    return BR_CANCEL_OK;
}

// A peer's network group: see _BRAddressNetGroup.
static uint64_t _BRPeerNetGroup(const BRPeer *peer)
{
    return _BRAddressNetGroup(peer->address);
}

// caller must hold manager->lock. The number of distinct network groups among the peers that
// rejected txHash as invalid, non-standard or dust.
static size_t _BRTxRejectGroupCount(BRPeerManager *manager, UInt256 txHash)
{
    for (size_t i = array_count(manager->txRejects); i > 0; i--) {
        if (! UInt256Eq(manager->txRejects[i - 1].txHash, txHash)) continue;

        const BRPeer *peers = manager->txRejects[i - 1].peers;
        size_t count = array_count(manager->txRejects[i - 1].peers), groups = 0;

        for (size_t j = 0; j < count; j++) {
            uint64_t group = _BRPeerNetGroup(&peers[j]);
            int seen = 0;

            for (size_t k = 0; k < j && ! seen; k++) seen = (_BRPeerNetGroup(&peers[k]) == group);
            if (! seen) groups++;
        }

        return groups;
    }

    return 0;
}

// See BRPeerManager.h. A reject message is one peer's word: a peer can reject a valid transaction
// that honest peers already relayed, and a wallet that took that as final would give the coins back
// for a second payment while the first still confirms. So one peer's rejection -- however often it
// repeats -- refuses nothing; rejections from two network groups do, and only if no peer has relayed,
// announced or asked for the transaction in this manager's life. That evidence does not lapse with the
// peer: a relay record stays after its peers disconnect, answer notfound or reject, until the
// transaction confirms or is removed, so ordinary churn cannot turn an accepted send into a refused one.
int BRPeerManagerTxRefusedByNetwork(BRPeerManager *manager, UInt256 txHash)
{
    int refused;

    assert(manager != NULL);
    MGR_LOCK(manager);
#ifdef REJECT_QUORUM_UNFIXED
    // Comparison arm: one peer's rejection taken as the network's -- the rule this replaces.
    refused = _BRTxPeerListCount(manager->txRejects, txHash) > 0;
#elif defined(RELAY_EVIDENCE_UNFIXED)
    // Comparison arm: only the peers relaying it right now count -- evidence that lapses with each peer.
    refused = _BRTxPeerListCount(manager->txRelays, txHash) == 0 && _BRTxRejectGroupCount(manager, txHash) >= 2;
#else
    refused = ! _BRTxPeerListHasRecord(manager->txRelays, txHash) && _BRTxRejectGroupCount(manager, txHash) >= 2;
#endif
    MGR_UNLOCK(manager);
    return refused;
}

// number of connected peers that have relayed the given unconfirmed transaction
size_t BRPeerManagerRelayCount(BRPeerManager *manager, UInt256 txHash)
{
    size_t count = 0;

    assert(manager != NULL);
    assert(! UInt256IsZero(txHash));
    MGR_LOCK(manager);
    
    for (size_t i = array_count(manager->txRelays); i > 0; i--) {
        if (! UInt256Eq(manager->txRelays[i - 1].txHash, txHash)) continue;
        count = array_count(manager->txRelays[i - 1].peers);
        break;
    }
    
    MGR_UNLOCK(manager);
    return count;
}

// frees memory allocated for manager
// Serialize the penalty set so it survives a process restart. Without this the set is
// session-scoped, and every cold start re-dials peers the previous session had already
// learned were behind — the "one peer dialled 122x" churn, once per launch. Returns
// bytes written, 0 if the buffer is too small (never a truncated blob).
size_t BRPeerManagerSerializePenalties(BRPeerManager *manager, uint8_t *buf, size_t bufLen)
{
    size_t written, count;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    count = manager->penaltyCount < PEER_PENALTY_MAX ? manager->penaltyCount : PEER_PENALTY_MAX;
    written = BRPeerPenaltySerialize(manager->penaltyAddr, manager->penaltyPort, manager->penaltyUntil,
                                     count, time(NULL), buf, bufLen);
    pthread_mutex_unlock(&manager->lock);
    return written;
}

// Restore penalties saved by BRPeerManagerSerializePenalties, dropping any whose window
// has since lapsed. Replaces the live set rather than merging: it is only called before
// the first dial pass, when the live set is empty. Returns the number restored.
size_t BRPeerManagerLoadPenalties(BRPeerManager *manager, const uint8_t *buf, size_t bufLen)
{
    size_t loaded;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    loaded = BRPeerPenaltyDeserialize(buf, bufLen, time(NULL), manager->penaltyAddr, manager->penaltyPort,
                                      manager->penaltyUntil, PEER_PENALTY_MAX);
    manager->penaltyCount = loaded;
    pthread_mutex_unlock(&manager->lock);
    return loaded;
}

// Caller holds manager->lock and has JUST decremented a thread count. Returns 1 when this was
// the last thread out of a manager whose free was deferred: the caller must drop the lock and
// then call _BRPeerManagerFreeNow. Clears the flag so exactly one thread ever gets the 1.
static int _BRPeerManagerDeferredFreeDue(BRPeerManager *manager)
{
    if (! manager->freeDeferred) return 0;
    if (manager->peerThreadCount > 0 || manager->dnsThreadCount > 0) return 0;
    manager->freeDeferred = 0;
    return 1;
}

// The unconditional teardown. Only reachable when no peer/dns thread can still call into the
// manager: either BRPeerManagerFree observed zero threads, or the last thread out is running it.
static void _BRPeerManagerFreeNow(BRPeerManager *manager)
{
    BRPublishAnswer *answers;

    MGR_LOCK(manager);
    // Every entry still listed leaves through the one drop site: a pending publish is answered
    // ENOTCONN (the same verdict a disconnect-cancellation gives) and the list's own objects are
    // released. Ownership alone decides the release — the wallet is not consulted, because the
    // consumer may already have freed it. The answers are delivered after the manager is gone,
    // from this (last) context, so a callback never meets a manager mid-teardown.
#ifndef PUBLISH_ANSWER_ONCE_UNFIXED
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) _BRPeerManagerDropEntry(manager, i - 1, ENOTCONN);
#endif
    answers = manager->pendingAnswers;
    manager->pendingAnswers = NULL;
    array_free(manager->peers);
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) BRPeerFree(manager->connectedPeers[i - 1]);
    array_free(manager->connectedPeers);
#ifndef CHECKPOINT_RELEASE_UNFIXED
    BRSetApply(manager->checkpoints, manager, _setApplyFreeCheckpointOnly);   // before blocks and orphans go
#endif
    BRSetApply(manager->blocks, NULL, _setApplyFreeBlock);
    BRSetFree(manager->blocks);
    BRSetApply(manager->orphans, NULL, _setApplyFreeBlock);
    BRSetFree(manager->orphans);
    BRSetFree(manager->checkpoints);
    for (size_t i = array_count(manager->txRelays); i > 0; i--) array_free(manager->txRelays[i - 1].peers);
    array_free(manager->txRelays);
    for (size_t i = array_count(manager->txRequests); i > 0; i--) array_free(manager->txRequests[i - 1].peers);
    array_free(manager->txRequests);
    for (size_t i = array_count(manager->txRejects); i > 0; i--) array_free(manager->txRejects[i - 1].peers);
    array_free(manager->txRejects);
    array_free(manager->publishedTx);
    array_free(manager->publishedTxHashes);
    array_free(manager->dandelionPeers);
    if (manager->compactFilterChain) {
        BRCompactFilterChainFree(manager->compactFilterChain);
        manager->compactFilterChain = NULL;
    }
    BRCFScanLedgerFree(&manager->cfLedger); // frees any still-buffered raw filter bytes (Phase 2 Task 2)
    BRWalletFilterElementsFree(manager->cfElems); // NULL-safe; cached BIP 158 element set
    manager->cfElems = NULL;
    manager->cfElemsAddrGen = 0;
    manager->cfElemsAddrCount = 0;
    MGR_UNLOCK(manager);
    pthread_mutex_destroy(&manager->lock);
    free(manager);

    for (size_t i = 0; i < array_count(answers); i++) answers[i].callback(answers[i].info, answers[i].error);
    array_free(answers);
}

// Frees manager. Returns 1 if it was freed now. Returns 0 if peer/dns threads are still alive --
// which happens when BRPeerManagerDisconnect gave up its bounded wait (PEER_DISCONNECT_WAIT_SECS)
// on threads still in dispatch. Those threads are DETACHED and still hold this manager and their
// BRPeer through every callback and their own teardown (the pong drain locks the peer's pongLock;
// _peerDisconnected locks manager->lock and frees the peer). Freeing under them is the 2026-09-01
// Ultra crash: two peer threads, two destroyed pongLocks in the same millisecond, SIGABRT in
// _peerThreadRoutine's drain, unclean death, tx cache lost. So instead the manager is parked as a
// zombie: no new connections, no reconnects, and the last thread to exit frees it. A thread that
// truly never exits leaks one manager -- bounded, and strictly preferable to the abort.
int BRPeerManagerFree(BRPeerManager *manager)
{
    int alive;

    assert(manager != NULL);
    MGR_LOCK(manager);
#ifdef PEER_FREE_UNDEFERRED
    // RED ARM ONLY (peer_free_live_thread_kat) -- never defined in a production build.
    // Restores the pre-fix shape: free regardless of who is still running.
    alive = 0;
#else
    alive = manager->peerThreadCount + manager->dnsThreadCount;
#endif
    if (alive > 0) {
        manager->freeDeferred = 1;
        manager->maxConnectCount = 0;                       // no new dials from a zombie
        manager->connectFailureCount = MAX_CONNECT_FAILURES; // and no auto-reconnect on its way out
        CF_SLOW_WLOG("[CF-SLOW] BRPeerManagerFree: %d peer + %d dns thread(s) still alive -- "
                     "parking the manager; the last thread out frees it",
                     manager->peerThreadCount, manager->dnsThreadCount);
        MGR_UNLOCK(manager);
        return 0;
    }
    MGR_UNLOCK(manager);
    _BRPeerManagerFreeNow(manager);
    return 1;
}

// --- BIP 158 public API ---------------------------------------------------

void BRPeerManagerSetSyncMode(BRPeerManager *manager, BRSyncMode mode)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->syncMode = mode;
    _BRPeerManagerRefreshCachedStatus(manager);
    MGR_UNLOCK(manager);
}

BRSyncMode BRPeerManagerGetSyncMode(BRPeerManager *manager)
{
    // Defense-in-depth: a NULL manager (no wallet loaded yet) defaults to
    // compact-filters-only. The wallet always runs CF-only (bloom is never
    // selected — see syncModeFor in CustomNode.kt); the old BLOOM_ONLY
    // null-default predated that decision.
    if (!manager) return BR_SYNC_MODE_COMPACT_FILTERS_ONLY;
    return (BRSyncMode)atomic_load_explicit(&manager->cachedSyncMode, memory_order_relaxed);
}

// BRPeerManagerFallbackToBloom removed — no live caller (the Kotlin watchdog
// never invoked fallbackToBloom(); every former bloom-fallback branch stays on
// filters). Its JNI wrapper (Java_..._fallbackToBloom) is removed alongside it.

// Current cfheaders tip height (height of the last header we've stored).
// 0 if no chain yet. Used by the watchdog to detect "no progress."
uint32_t BRPeerManagerCFChainTipHeight(BRPeerManager *manager)
{
    if (!manager) return 0;
    // Lock-free: cachedCFTip mirrors BRCompactFilterChainNextHeight (start+count);
    // the tip is one below that. 0 means no chain yet.
    uint32_t next = atomic_load_explicit(&manager->cachedCFTip, memory_order_relaxed);
    return next > 0 ? next - 1 : 0;
}

// Lock-free like BRPeerManagerCFChainTipHeight: both fields are atomics written
// under manager->lock by _peerRelayedCFCheckpt and read here without it.
uint32_t BRPeerManagerCFCorroboratedThrough(BRPeerManager *manager)
{
    if (!manager) return 0;
    return atomic_load_explicit(&manager->cfCorroboratedThrough, memory_order_relaxed);
}

uint32_t BRPeerManagerCFCheckptDisagreeCount(BRPeerManager *manager)
{
    if (!manager) return 0;
    return atomic_load_explicit(&manager->cfCheckptDisagreeCount, memory_order_relaxed);
}

// Lowest contiguous block height reachable by walking prevBlock links from
// lastBlock through the block set — i.e. the deepest height the cfheaders
// stop-hash lookup can still resolve. Returns 0 if there is no lastBlock.
// Caller must hold manager->lock.
static uint32_t _BRPeerManagerBlockFloor(BRPeerManager *manager)
{
    BRMerkleBlock *b = manager->lastBlock;
    CF_PHASE_START(_floorT0);
    size_t _floorSteps = 0;
    if (!b) return 0;
#ifdef CF_KAT_COUNT_FLOOR_WALKS
    // Host-KAT-only walk counter (never defined in any production build). The
    // memo below exists to keep this at ONE walk per changed chain view; a gate
    // that cannot see the walk COUNT could not tell a memo from 64 descents, and
    // "walk cost invisible at test scale" is how a perf regression ships green.
    _cfBlockFloorWalks++;
#endif
    for (;;) {
        BRMerkleBlock *prev = BRSetGet(manager->blocks, &b->prevBlock);
        if (!prev) break;
        b = prev;
        _floorSteps++;
    }
    // This descent is O(resident) and runs with manager->lock HELD. The memo above cannot
    // absorb it during active sync — its key includes the resident block COUNT, which changes on
    // every block-add — and three call sites (:3071, :4492, :4869) skip the memo entirely. Log
    // the step count alongside the time so a slow walk is distinguishable from a slow machine.
    CF_PHASE_END(_floorT0, "BlockFloor descent", "steps=%zu resident=%zu floor=%u",
                 _floorSteps, BRSetCount(manager->blocks), b->height);
    return b->height;
}

// F1: _BRPeerManagerBlockFloor, memoized for as long as the chain view that
// determines it is unchanged. See the floorMemo* field comments in
// BRPeerManagerStruct for the invalidation argument. Caller must hold
// manager->lock (it reads/writes the memo fields and walks manager->blocks).
static uint32_t _BRPeerManagerBlockFloorCached(BRPeerManager *manager)
{
    BRMerkleBlock *tip = manager->lastBlock;
    if (! tip) return 0;                       // no chain: nothing to clamp against
    size_t n = BRSetCount(manager->blocks);
    if (manager->floorMemoValid &&
        manager->floorMemoBlocks     == manager->blocks &&
        manager->floorMemoBlockCount == n &&
        manager->floorMemoTip        == tip &&
        manager->floorMemoTipHeight  == tip->height) {
        return manager->floorMemoFloor;
    }
    // MEMO MISS. The key includes floorMemoBlockCount, and the resident count changes on EVERY
    // block-add — so during active sync this memo can essentially never hit. The walk itself is
    // instrumented (see _BRPeerManagerBlockFloor), which also covers the THREE call sites that
    // bypass this wrapper entirely (:3071, :4492, :4869) and pay a full descent every time.
    uint32_t floorH = _BRPeerManagerBlockFloor(manager);
    manager->floorMemoBlocks     = manager->blocks;
    manager->floorMemoBlockCount = n;
    manager->floorMemoTip        = tip;
    manager->floorMemoTipHeight  = tip->height;
    manager->floorMemoFloor      = floorH;
    manager->floorMemoValid      = 1;
    return floorH;
}

// Re-anchor the compact-filter chain at the current block floor when cfTip has
// fallen below the lowest contiguous downloaded block — a legacy deficit the
// header-retention fix cannot bridge, because the gap blocks were never
// re-downloaded this session. Discards the stuck chain so the next cfheaders
// response TOFU-creates a fresh one at the floor (the existing lazy-create path
// in _peerRelayedCFHeaders). Returns 1 if it re-anchored, 0 otherwise.
//
// The historical gap [old cfTip, floor] is intentionally skipped: those blocks
// were already scanned by bloom in prior sessions. The caller (SyncService
// watchdog) gates this on has_synced, which is that guarantee.
// Discard the compact-filter chain and re-anchor at the block floor. Caller MUST
// hold manager->lock. With force=0 (watchdog path) only re-anchors when cfTip is
// below the floor (the unbridgeable-gap case). With force=1 (continuity-failure
// recovery) re-anchors regardless — the chain is divergent wherever cfTip sits.
// Returns 1 if it re-anchored, 0 otherwise.
static int _BRPeerManagerReanchorAtFloorLocked(BRPeerManager *manager, int force)
{
    if (manager->syncMode == BR_SYNC_MODE_BLOOM_ONLY || !manager->compactFilterChain) return 0;

    uint32_t next  = BRCompactFilterChainNextHeight(manager->compactFilterChain);
    uint32_t floor = _BRPeerManagerBlockFloor(manager);
    if (floor == 0) return 0;
    if (!force && next >= floor) return 0;   // watchdog path keeps the cfTip<floor guard

    // Peer-less log (see the _peer_log note at the "sync failed" site above): passing the
    // bare BR_PEER_NONE sentinel to peer_log casts it to BRPeerContext* and writes
    // inet_ntop's host string past the end of the ~40-byte stack temporary — a stack
    // buffer overflow (-fstack-protector abort). This re-anchor line is the CONFIRMED
    // crash site (tombstone: SIGABRT "stack corruption detected", Galaxy S25 Ultra,
    // v3.10.29). Use the peer-less _peer_log.
    _peer_log("cfheaders: re-anchoring filter chain (force=%d) from tip %u to block floor %u\n",
              force, next > 0 ? next - 1 : 0, floor);

    // Capture the scan frontier BEFORE Init wipes it (paced-convoy C-1): the
    // "historical gap is intentionally skipped" line above dates from the bloom era
    // ("those blocks were already scanned by bloom in prior sessions") and bloom was
    // excised in v4.0.0 — nothing re-covers that gap now, so it must be SURFACED
    // rather than silently discarded.
    uint32_t lowestBefore = _cfConvoyScanArmed(manager)
                            ? BRCFScanLedgerLowestNeededHeight(&manager->cfLedger) : 0;
    if (lowestBefore > 0 && lowestBefore < floor) {
        _BRPeerManagerSurfaceUnscannableLocked(manager, lowestBefore, floor,
                                               "CF chain floor re-anchor");
        return 0;
    }
    uint32_t restart = (lowestBefore > floor) ? lowestBefore : floor;

    BRCompactFilterChainFree(manager->compactFilterChain);
    manager->compactFilterChain = NULL;
    // Arm auto-fetch so the chain-less driver resolves `next` to the floor (not
    // genesis) and the lazy-create in _peerRelayedCFHeaders uses it.
    manager->autoFetchCFiltersEnabled  = 1;
    manager->autoFetchCFiltersStart    = restart;
    manager->autoFetchCFiltersThrough  = restart > 0 ? restart - 1 : 0;
    _BRPeerManagerReinitCFLedgerLocked(manager, restart);   // keeps a band surfaced earlier this tick
    _cfHeadersAskForgetLocked(manager, NULL);
    _cfBackCutLocked(manager, 0);
    _BRPeerManagerClearSolicitedBlocksLocked(manager); // C1: in-flight solicitations belong to the scan just replaced
#if CF_LEDGER_DRIVE_REREQUEST
    // Explicit/defensive (Task 5 EDIT 4): stale buffered raw filter bytes from the
    // pre-reanchor chain must not survive — Init already frees them internally.
    BRCFScanLedgerClearFilterBuffer(&manager->cfLedger);
#endif
    manager->cfHeadersRequestedThrough = 0;
    manager->cfDisagreedCount          = 0;   // fresh disagreement window
    manager->cfCkRepCount              = 0;   // a fresh cfcheckpt voter and dispute window (4.1.3 G5, G5-QUORUM)
    manager->cfCkAskCount              = 0;   // and every peer is asked again once the new chain can compare
    manager->cfSingleDisagreeRounds    = 0;   // fresh single-peer diverged-round window
    manager->cfCleanAppendsSinceReanchor = 0; // the refund counts clean appends from here

    // Kick recovery immediately if a filter peer is connected; otherwise the
    // next block-extend kick handles it once filter-first connects one.
    // isConvoyAdvance=0: RECOVERY. The re-anchor just tore the CF chain down and
    // rebuilt the ledger at the floor; this send is how the rebuilt chain gets
    // its first batch. Gating it would strand the wallet in the very stall the
    // re-anchor exists to escape.
    BRPeer *fp = _BRPeerManagerAnyFilterCapablePeer(manager);
    if (fp) _BRPeerManagerRequestNextCFHeaders(manager, fp, /*isConvoyAdvance=*/0);
    return 1;
}

// The lowest height a rebuild may have scanned again: its block is resident, and it lies inside the block window as it
// is or will be stored (CF_RESCAN_DEPTH_MAX). 0 when there are no blocks. Caller holds manager->lock.
static uint32_t _cfRescanFloorLocked(BRPeerManager *manager)
{
    uint32_t floor = _BRPeerManagerBlockFloor(manager), tip = manager->lastBlock ? manager->lastBlock->height : 0;
    if (floor > 0 && tip > CF_RESCAN_DEPTH_MAX && floor < tip - CF_RESCAN_DEPTH_MAX) floor = tip - CF_RESCAN_DEPTH_MAX;
    return floor;
}

// CF-WINDOW-RESCAN. INVARIANT: when the filter-header chain is replaced because peers disagree with it, every height
// scanned on the replaced headers that neither a compiled pin nor a second host stood behind is scanned again: its
// filter was checked against a header only the replaced chain's source gave us. Moves the scan back and stores the
// ledger, before any new chain can be stored.
//   window   what the caller always has scanned again, from here up (UINT32_MAX: nothing): the stretch that several
//            hosts dispute. Never subject to the bound, so no earlier rebuild can make this one find less.
// The scan never goes back below _cfRescanFloorLocked, however many hosts ask: a height whose block is gone could only
// become a surfaced gap, and one below the stored block window would make the next start rebuild from birth.
//
// BOUND, on the part below `window`. Peers that can force rebuilds must not make the wallet scan its history for ever.
// A run of rebuilds may go back there CF_RESCAN_MAX times; a new run starts only above everything the last one sent
// back (a pin or a second host stands behind that now, or the run was spent and the chain restarted above it), and
// what an earlier run covered is not sent back again. So no height below the disputed stretch is scanned again more
// than CF_RESCAN_MAX times.
//
// Caller holds manager->lock and replaces the chain.
static void _cfRewindUnbackedLocked(BRPeerManager *manager, uint32_t window)
{
    uint32_t from = _cfUnbackedFromLocked(manager), floor = _cfRescanFloorLocked(manager);
    uint32_t scanned = BRCFScanLedgerScannedThrough(&manager->cfLedger);
    if (from == 0 || floor == 0) return;
    if (manager->cfRescanHigh > 0 && from > manager->cfRescanHigh) {
        manager->cfRescanSettled = manager->cfRescanHigh;
        manager->cfRescanHigh = manager->cfRescanCount = 0;
    }
    if (from < floor || window < floor) {
        _peer_log("cf-rescan: heights [%u..%u] are too deep to scan again and stay as scanned\n",
                  from < window ? from : window, floor - 1);
        if (from < floor) from = floor;
        if (window < floor) window = floor;
    }
#ifndef CF_RESCAN_BOUND_UNFIXED
    if (from <= manager->cfRescanSettled) from = manager->cfRescanSettled + 1;
    if (from < window && from <= scanned && manager->cfRescanCount >= CF_RESCAN_MAX) {
        _peer_log("cf-rescan: %u rebuilds already went back and no second host stands behind the result — heights "
                  "from %u are not scanned again\n", manager->cfRescanCount, from);
        from = UINT32_MAX;
    }
#endif
    if (from < window && from <= scanned) {
        uint32_t high = manager->cfLedger.requestedThrough;
        if (high >= window) high = window - 1;
        if (manager->cfRescanCount < UINT8_MAX) manager->cfRescanCount++;
        if (high > manager->cfRescanHigh) manager->cfRescanHigh = high;
    }
    else from = window;
    if (from > scanned) return;   // none of it was scanned

    _peer_log("cf-rescan: heights [%u..%u] were scanned on headers no second host stood behind — scanning them again\n",
              from, scanned);
    BRCFScanLedgerRewindTo(&manager->cfLedger, from);
    if (manager->autoFetchCFiltersThrough >= from) manager->autoFetchCFiltersThrough = from - 1;
    _BRPeerManagerPersistCFLedgerLocked(manager);
}

// Replace the filter-header chain because peers disagree with it (the quorum, or the lone-peer rounds); `hosts` of
// them claim the same header. When there are several, the last CF_REBUILD_WINDOW headers are in dispute, whoever stood
// behind them before. Caller holds manager->lock.
static void _BRPeerManagerReanchorDisagreedLocked(BRPeerManager *manager, uint8_t hosts)
{
#ifndef CF_WINDOW_RESCAN_UNFIXED
    uint32_t window = UINT32_MAX;
    if (hosts >= CF_CONTINUITY_REANCHOR_K && manager->compactFilterChain) {
        uint32_t next = BRCompactFilterChainNextHeight(manager->compactFilterChain);
        window = BRCompactFilterChainStartHeight(manager->compactFilterChain);
        if (next > CF_REBUILD_WINDOW && window < next - CF_REBUILD_WINDOW) window = next - CF_REBUILD_WINDOW;
        if (window < BRCFScanLedgerStartHeight(&manager->cfLedger)) window = BRCFScanLedgerStartHeight(&manager->cfLedger);
    }
    _cfRewindUnbackedLocked(manager, window);
    // A scan whose frontier was already below the resident blocks is surfaced by the first call, which then replaces
    // nothing.
    if (! _BRPeerManagerReanchorAtFloorLocked(manager, 1)) _BRPeerManagerReanchorAtFloorLocked(manager, 1);
#else
    (void)hosts;
    _BRPeerManagerReanchorAtFloorLocked(manager, 1);
#endif
}

#ifdef WALLET_DEBUG_HOOKS
void BRPeerManagerDebugReplaceFilterChain(BRPeerManager *manager, uint8_t hosts)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    uint32_t before = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
    if (manager->compactFilterChain) _BRPeerManagerReanchorDisagreedLocked(manager, hosts);
    _peer_log("cf-debug: filter-header chain replaced as if by %u host(s): the scan resumed at %u, now at %u\n",
              (unsigned)hosts, before, BRCFScanLedgerLowestNeededHeight(&manager->cfLedger));
    MGR_UNLOCK(manager);
}
#endif

// Forget the rescan bound's record: the scan it describes is replaced. Caller holds manager->lock.
static void _cfRescanResetLocked(BRPeerManager *manager)
{
    manager->cfRescanHigh = manager->cfRescanSettled = manager->cfRescanCount = 0;
}

// The block chain reorganised: every block from height `forkNext` up was replaced
// (forkNext == 0: the join point has left the retained block window, so any resident
// block of the new chain may be new). The filter-header chain and the scan ledger must
// describe the NEW best chain, so everything they hold at or above the fork goes:
//   - the filter-header chain is truncated to end at forkNext - 1 (the join, common to
//     both branches), so honest cfheaders for the new branch continue it;
//   - the ledger forgets every evaluation and request at or above forkNext and the
//     forward-fetch cursor moves back to it, so the block that replaced an orphaned one
//     is filter-scanned like any other;
//   - solicitations of full blocks at those heights are dropped (they name blocks of
//     the abandoned branch).
// If the fork is below the chain's start, the anchor itself describes an abandoned block
// and nothing can be kept: the chain is rebuilt from the fork through the floor re-anchor.
// That is the reorg being followed, not a continuity failure, so it is not charged to
// the re-anchor budget. Wallet transactions the old branch confirmed are un-confirmed by
// the caller (BRWalletSetTxUnconfirmedAfter at the join point) before this runs.
// Caller holds manager->lock; manager->lastBlock is already the new tip.
static void _BRPeerManagerCFFollowReorgLocked(BRPeerManager *manager, uint32_t forkNext, BRPeer *peer)
{
    if (manager->syncMode == BR_SYNC_MODE_BLOOM_ONLY) return;
#ifdef CF_REORG_CHAINLESS_UNFIXED
    if (! manager->compactFilterChain) return;
#endif
    if (forkNext == 0) forkNext = _BRPeerManagerBlockFloor(manager);
    if (forkNext == 0) return;
    // CF-WINDOW-RESCAN: the blocks from the fork up are new; what was scanned again before them is not theirs.
    if (manager->cfRescanHigh >= forkNext)    manager->cfRescanHigh = forkNext - 1;
    if (manager->cfRescanSettled >= forkNext) manager->cfRescanSettled = forkNext - 1;

    if (! manager->compactFilterChain) {
        // No filter-header chain: a re-anchor dropped it and the next cfheaders batch
        // anchors a new one at autoFetchCFiltersStart. The heights below that restart
        // point were scanned against the old chain. Any of them the reorg replaced must
        // be scanned again, so the restart point moves down to the fork. Nothing at or
        // above the restart point has been scanned yet, so a fork there needs nothing.
        if (! manager->autoFetchCFiltersEnabled || forkNext >= manager->autoFetchCFiltersStart) return;
        uint32_t floor = _BRPeerManagerBlockFloor(manager);
        if (forkNext < floor) forkNext = floor;   // no getcfilters stop hash below the resident blocks
        if (forkNext >= manager->autoFetchCFiltersStart) return;
        peer_log(peer, "cf-reorg: blocks from %u were replaced while the filter-header chain is being rebuilt "
                 "— the rebuild starts at %u instead of %u", forkNext, forkNext, manager->autoFetchCFiltersStart);
        if (_cfConvoyScanArmed(manager)) BRCFScanLedgerRewindTo(&manager->cfLedger, forkNext);
        for (size_t i = 0; i < CF_SOLICITED_BLOCKS_MAX; i++) {
            if (manager->cfSolicitedBlocks[i].used && manager->cfSolicitedBlocks[i].height >= forkNext) {
                manager->cfSolicitedBlocks[i].used = 0;
                manager->cfSolicitedBlocks[i].seq  = 0;
            }
        }
        manager->autoFetchCFiltersStart    = forkNext;
        manager->autoFetchCFiltersThrough  = forkNext - 1;
        manager->cfHeadersRequestedThrough = 0;   // an in-flight batch starts at the old restart point
        _BRPeerManagerPersistCFLedgerLocked(manager);
        BRPeer *fp = _BRPeerManagerAnyFilterCapablePeer(manager);
        if (fp) _BRPeerManagerRequestNextCFHeaders(manager, fp, /*isConvoyAdvance=*/0);
        return;
    }

    BRCompactFilterChain *chain = manager->compactFilterChain;
    uint32_t cfStart = BRCompactFilterChainStartHeight(chain);
    uint32_t cfNext  = BRCompactFilterChainNextHeight(chain);
    // Requests and evaluations never run ahead of the filter-header chain, so a chain
    // that has not reached the fork holds nothing of the abandoned branch.
    if (cfNext <= forkNext) return;

    peer_log(peer, "cf-reorg: blocks from %u were replaced — filter-header chain [%u..%u] and the scan "
             "follow the new branch", forkNext, cfStart, cfNext - 1);

    if (_cfConvoyScanArmed(manager)) BRCFScanLedgerRewindTo(&manager->cfLedger, forkNext);
    for (size_t i = 0; i < CF_SOLICITED_BLOCKS_MAX; i++) {
        if (manager->cfSolicitedBlocks[i].used && manager->cfSolicitedBlocks[i].height >= forkNext) {
            manager->cfSolicitedBlocks[i].used = 0;
            manager->cfSolicitedBlocks[i].seq  = 0;
        }
    }
    if (manager->autoFetchCFiltersThrough >= forkNext) manager->autoFetchCFiltersThrough = forkNext - 1;
    if (manager->autoFetchCFiltersStart > forkNext)    manager->autoFetchCFiltersStart   = forkNext;
    manager->cfHeadersRequestedThrough = 0;   // an in-flight batch names the old branch's stop block
    manager->cfDisagreedCount          = 0;
    manager->cfSingleDisagreeRounds    = 0;

    if (BRCompactFilterChainTruncate(chain, forkNext)) {
        _cfBackCutLocked(manager, forkNext - 1);
        // Same lock-held contract as the saves in _peerRelayedCFHeaders: the bridge
        // copies the chain under this lock.
        if (manager->saveFilterHeaders) manager->saveFilterHeaders(manager->saveFilterHeadersInfo, chain);
        _BRPeerManagerPersistCFLedgerLocked(manager);
        BRPeer *fp = _BRPeerManagerAnyFilterCapablePeer(manager);
        if (fp) _BRPeerManagerRequestNextCFHeaders(manager, fp, /*isConvoyAdvance=*/0);
        return;
    }

    peer_log(peer, "cf-reorg: fork at %u is below the filter-header chain's start %u — rebuilding the chain "
             "from the fork", forkNext, cfStart);
    // A first call that finds the scan below the resident block floor surfaces
    // [frontier .. floor - 1] (no block left to scan there) and returns 0; the frontier
    // then sits at the floor and the second call rebuilds the chain from there. That
    // rebuild re-initialises the ledger, which would zero the abandonedBelow the first
    // call just raised before the app has read it, so the band is carried over (the same
    // state the cfheaders floor snap leaves: abandonedBelow == the ledger's start).
    if (! _BRPeerManagerReanchorAtFloorLocked(manager, 1)) {
        uint32_t surfaced = BRCFScanLedgerAbandonedBelow(&manager->cfLedger);
        if (_BRPeerManagerReanchorAtFloorLocked(manager, 1)) {
#ifndef CF_REORG_BAND_KEPT_UNFIXED
            if (surfaced > manager->cfLedger.abandonedBelow &&
                surfaced <= BRCFScanLedgerStartHeight(&manager->cfLedger))
                manager->cfLedger.abandonedBelow = surfaced;
#else
            (void)surfaced;
#endif
        }
    }
    _BRPeerManagerPersistCFLedgerLocked(manager);
}

#ifndef CF_GAP_RESCAN_UNFIXED
// The wallet's watched address set grew while a block the scan asked for was handing its
// transactions over: a transaction in the block at `height` used an address near the end of
// a chain, so the chain was extended (BRWalletRegisterTransaction's gap extension). Every
// filter at or above `height` that was already evaluated was matched against the set as it
// was BEFORE the extension, so a payment at one of those heights to a newly added address
// was a clean miss and its height is marked scanned. Nothing would ever look at it again.
//
// Filters arrive well ahead of the full blocks they ask for (the forward fetch keeps up to
// CF_OUTSTANDING_LOWWATER heights in flight), so this is the normal shape of a wallet that
// uses addresses faster than its look-ahead: the block that reveals address N arrives after
// the filter for the block that pays address N+11 was already judged a miss.
//
// Blocks are not delivered in height order, so the rewind cannot start at `height`. Every
// filter above the scan frontier (scannedThrough) was judged while some matched block below it
// could still be in flight, i.e. against a set that may lack growth an in-order scan would
// have given it. Concretely, with a window of 0..109: X at H1 pays index 104, B at H2 pays 112,
// A at H3 pays 105, H1 < H2 < H3, and all three filters are judged before any block arrives
// (B misses). A's block arrives first and grows the set; X's then grows nothing (the set
// already covers it), so X never triggers a rewind of its own. Rewinding from H3 leaves H2
// scanned and the payment to 112 is lost. Whichever block grows the set first may be the
// highest one, so the rewind starts at scannedThrough + 1: the frontier only passes a matched
// height once its full block was delivered (the block-completion gate), so every height at or
// below it was judged after all growth from blocks beneath it, which is exactly what an
// in-order scan would have seen. While the delivering block is outstanding its own height
// pins the frontier below it, so scannedThrough + 1 <= height; a block delivered again after
// its height was completed (a re-match after an earlier rewind) can sit at or below the
// frontier, and then the rewind starts at `height` itself.
//
// So the scan goes back to min(scannedThrough + 1, height) and every filter from there up is
// fetched and matched again, now against the grown set. The rewind is the same one a reorg makes
// (BRCFScanLedgerRewindTo plus the forward-fetch cursor), so the ordinary forward drive does
// the re-fetch; a re-matched block that was already delivered is delivered again and its
// transactions are registered idempotently. `height` itself is included: a transaction
// earlier in the same block that paid a newly added address was handed over before the
// extension, and only a re-delivery lets the wallet see it.
//
// Before rewinding, the look-ahead is restored to the full gap + 100 that wallet load and a
// filter-capable connect give (_BRPeerManagerPregenAddrWindow). Without that the extension is
// only the bare gap limit, every further use past it repeats this rewind, and the effective
// look-ahead for the rest of the session is 10 receive / 5 change addresses.
//
// A wallet that never uses an address within the gap limit of the end of its window never
// extends a chain here, so it never reaches this function: its scan, its address set and its
// wallet state are exactly what they were. The cost is paid only on growth: at most the
// heights requested above the scan frontier (bounded by the convoy, CF_CONVOY_WINDOW above
// it) are fetched again,
// plus the full blocks among them that match. The set grows a bounded number of times (once
// per ~100 addresses used past the window, after the top-up), so the rewinds terminate.
//
// Caller holds manager->lock and must NOT hold wallet->lock.
static void _BRPeerManagerCFRescanAfterGrowthLocked(BRPeerManager *manager, uint32_t height, BRPeer *peer)
{
    if (! _cfConvoyScanArmed(manager)) return;
    if (height == 0 || height == BLOCK_UNKNOWN_HEIGHT) return;

    _BRPeerManagerPregenAddrWindow(manager);   // restore the full look-ahead before re-matching

#ifdef CF_GAP_RESCAN_FROM_HEIGHT_UNFIXED
    // PRE-FIX shape — host-KAT red-before-green ONLY (cf_gap_rescan_kat out-of-order case).
    uint32_t from = height;
#else
    // Out-of-order delivery: start at the frontier, not at the delivering block (see above).
    uint32_t from = BRCFScanLedgerScannedThrough(&manager->cfLedger) + 1;
    if (height < from) from = height;
#endif
    uint32_t start = BRCFScanLedgerStartHeight(&manager->cfLedger);
    uint32_t abandoned = BRCFScanLedgerAbandonedBelow(&manager->cfLedger);
    if (from < start) from = start;            // RewindTo would otherwise move the ledger's start down
    if (from < abandoned) from = abandoned;    // heights below the hard floor are never re-requested
    if (from == 0 || from > manager->cfLedger.requestedThrough) return;   // nothing judged at or above it

    uint32_t requestedThrough = manager->cfLedger.requestedThrough;
    BRCFScanLedgerRewindTo(&manager->cfLedger, from);
    if (manager->autoFetchCFiltersThrough >= from) manager->autoFetchCFiltersThrough = from - 1;
    peer_log(peer, "cf-gap: the wallet's address set grew at block %u — filters [%u..%u] are scanned again "
             "against the grown set", height, from, requestedThrough);
    _BRPeerManagerPersistCFLedgerLocked(manager);
}
#endif

// The filter-header chain reached BR_COMPACT_FILTER_CHAIN_MAX. Drop the headers the scan
// no longer needs: everything below its lowest needed height, less
// CLEAR_MEM_CF_RETENTION_MARGIN (the same margin the block window keeps under the scan
// frontier, so a reorg near the frontier still truncates instead of rebuilding). The
// header just below the new start stays as the anchor. With no scan armed only the
// margin under the tip is kept. Returns the number of headers dropped (0: the scan still
// needs everything). Caller holds manager->lock.
static size_t _BRPeerManagerTrimCFChainLocked(BRPeerManager *manager)
{
    BRCompactFilterChain *chain = manager->compactFilterChain;
    if (! chain) return 0;
    uint32_t start = BRCompactFilterChainStartHeight(chain);
    uint32_t next  = BRCompactFilterChainNextHeight(chain);
    uint32_t need  = next;
    if (_cfConvoyScanArmed(manager)) {
        uint32_t lowest = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
        if (lowest < need) need = lowest;
    }
    if (need <= start + CLEAR_MEM_CF_RETENTION_MARGIN) return 0;
    uint32_t keepFrom = need - CLEAR_MEM_CF_RETENTION_MARGIN;
    size_t dropped = BRCompactFilterChainDropBelow(chain, keepFrom);
    if (dropped > 0) {
        _peer_log("cfheaders: filter-header chain reached its size limit (%u headers) — kept [%u..%u] "
                  "(scan needs %u), anchored at %u, dropped %zu header(s) below\n",
                  (unsigned)BR_COMPACT_FILTER_CHAIN_MAX, keepFrom, next - 1, need, keepFrom - 1, dropped);
    }
    return dropped;
}

int BRPeerManagerReanchorCompactFilterChainAtFloor(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    int r = _BRPeerManagerReanchorAtFloorLocked(manager, 0);
    MGR_UNLOCK(manager);
    return r;
}

// Proactively re-issue a FULL-LOCATOR getheaders to every connected peer. All
// getheaders senders are otherwise reactive (sync-start, relayed inv/orphan,
// headers-continuation), so once the wallet reaches its estimatedHeight (the
// connected peers' agreed height, recomputed on peer events and KeepAlive ticks) it
// goes idle — a tip with live-but-silent peers (half-dead socket answering pings,
// non-announcing/lagging download peer) then freezes forever and stops confirming
// txs. The Kotlin tip-stall watchdog calls this on a clock (peers>0 AND blockTip
// frozen N min) to un-stick BOTH modes: behind-and-stopped resumes; a connectable
// dead-branch walks back via the shared ancestors in the full locators (same
// _BRPeerManagerBlockLocators + BRPeerSendGetheaders the orphan re-anchor uses).
// Benign no-op on a healthy at-tip wallet: peers reply 0 headers ("reached tip"),
// no reorg, no disconnect. Returns the number of peers the request was sent to.
int BRPeerManagerRerequestHeadersFromTip(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    int sent = 0;
    if (manager->isConnected && array_count(manager->connectedPeers) > 0) {
        UInt256 locators[BR_VLA_LEN(_BRPeerManagerBlockLocators(manager, NULL, 0))];
        size_t locatorsCount = _BRPeerManagerBlockLocators(manager, locators,
                                                           sizeof(locators) / sizeof(*locators));
        for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeer *peer = manager->connectedPeers[i - 1];
            if (BRPeerConnectStatus(peer) != BRPeerStatusConnected) continue;
            BRPeerSendGetheaders(peer, locators, locatorsCount, UINT256_ZERO);
            sent++;
        }
        if (sent > 0) {
            _peer_log("tip-stall: re-requested headers (full locator) from %d peer(s)\n", sent);
        }
    }
    MGR_UNLOCK(manager);
    return sent;
}

void BRPeerManagerSetCompactFilterChain(BRPeerManager *manager, BRCompactFilterChain *chain)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    if (manager->compactFilterChain && manager->compactFilterChain != chain) {
        BRCompactFilterChainFree(manager->compactFilterChain);
    }
    manager->compactFilterChain = chain;
    _cfBackCutLocked(manager, 0);   // a stored chain does not say who stood behind it
    _cfRescanResetLocked(manager);
    manager->cfRestoredNext = (chain && BRCompactFilterChainCount(chain) > 0) ? BRCompactFilterChainNextHeight(chain) : 0;
    MGR_UNLOCK(manager);
}

const BRCompactFilterChain *BRPeerManagerGetCompactFilterChain(BRPeerManager *manager)
{
    // Borrowed pointer — caller must not call this concurrently with
    // SetCompactFilterChain/Free. PeerManager's normal usage pattern is
    // single-owner inside JNI, so this matches existing accessors like
    // BRPeerManagerLastBlockHeight.
    return manager ? manager->compactFilterChain : NULL;
}

void BRPeerManagerSetSaveFilterHeaders(BRPeerManager *manager, void *info,
                                       void (*saveFilterHeaders)(void *info,
                                                                  const BRCompactFilterChain *chain))
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->saveFilterHeadersInfo = info;
    manager->saveFilterHeaders = saveFilterHeaders;
    MGR_UNLOCK(manager);
}

// ---- CF scan-completeness ledger accessors (Phase 1: guarded reads) --------
// These take manager->lock for every read; the lock-free bridge mirror (like the
// cachedCFTip pattern) is a later sequence. Safe on a zeroed/never-armed ledger.

void BRPeerManagerCFLedgerCounts(BRPeerManager *manager, uint32_t *scannedThrough, uint32_t *outstanding,
                                 uint32_t *gaveUp, uint32_t *pending)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    if (scannedThrough) *scannedThrough = BRCFScanLedgerScannedThrough(&manager->cfLedger);
    if (outstanding)    *outstanding    = (uint32_t)BRCFScanLedgerOutstandingCount(&manager->cfLedger);
    if (gaveUp)         *gaveUp         = (uint32_t)BRCFScanLedgerGaveUpCount(&manager->cfLedger);
    if (pending)        *pending        = (uint32_t)manager->cfLedger.pendingCount;
    MGR_UNLOCK(manager);
}

size_t BRPeerManagerCFLedgerHoleRanges(BRPeerManager *manager, uint32_t *outStarts, uint32_t *outEnds, size_t cap)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    size_t n = BRCFScanLedgerHoleRanges(&manager->cfLedger, outStarts, outEnds, cap);
    MGR_UNLOCK(manager);
    return n;
}

size_t BRPeerManagerCFLedgerSerialize(BRPeerManager *manager, uint8_t *buf, size_t buflen)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    size_t n = _BRPeerManagerSerializeLedgerLocked(manager, buf, buflen);
    MGR_UNLOCK(manager);
    return n;
}

int BRPeerManagerCFLedgerRestore(BRPeerManager *manager, const uint8_t *buf, size_t buflen)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    int ok = BRCFScanLedgerParse(&manager->cfLedger, buf, buflen);
    manager->cfBackfillQuietBelow = 0;   // a different scan state; see _BRPeerManagerReinitCFLedgerLocked
#ifndef CF_RESTORE_ABOVE_CHAIN_UNFIXED
    // CF-WINDOW-RESCAN. INVARIANT: a restored ledger claims no height above the filter headers stored beside it. The two
    // are stored one after the other, ledger first, so a kill in between leaves heights judged on headers that were
    // never stored: whoever serves those headers now, they have to be judged again. Normally nothing lies there.
    // Measured against the chain as it was restored, not as it is: an answer may have come in since. A manager that was
    // given no stored chain (an in-process recreate) has nothing to measure by, and its new chain says nothing about
    // the ledger.
    if (ok && manager->cfRestoredNext > 0) {
        uint32_t next = manager->cfRestoredNext, floor = _cfRescanFloorLocked(manager);
        if (next < floor) next = floor;
        if (manager->cfLedger.requestedThrough >= next) {
            _peer_log("cf-rescan: the stored ledger runs to %u, the stored filter headers to %u — scanning from %u\n",
                      manager->cfLedger.requestedThrough, manager->cfRestoredNext - 1, next);
            BRCFScanLedgerRewindTo(&manager->cfLedger, next);
            // A surfaced mark above `next` also covers heights that had been scanned and now are not. All of them are
            // resident, so they are scanned rather than left under the mark.
            if (manager->cfLedger.abandonedBelow > next) manager->cfLedger.abandonedBelow = next;
        }
        manager->cfRestoredNext = 0;
    }
#endif
    // C1: the restored ledger is a different scan state than whatever this manager had in
    // flight — a solicitation recorded against the old one must not complete a hole in it.
    _BRPeerManagerClearSolicitedBlocksLocked(manager);
    MGR_UNLOCK(manager);
    return ok;
}

// ---- CF scan-frontier + abandonment accessors (paced-convoy fetch, Task 1) -
// Lock -> read the ledger's CF-retention scan-floor API -> unlock, same shape
// as the Phase 1 accessors above. These are the frontier reads the paced-
// convoy gate/driver/valve/watchdogs poll.

uint32_t BRPeerManagerLowestNeededHeight(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    uint32_t h = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
    MGR_UNLOCK(manager);
    return h;
}

uint32_t BRPeerManagerAbandonedBelow(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    uint32_t h = BRCFScanLedgerAbandonedBelow(&manager->cfLedger);
    MGR_UNLOCK(manager);
    return h;
}

uint32_t BRPeerManagerScanLedgerStart(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    uint32_t h = BRCFScanLedgerStartHeight(&manager->cfLedger);
    MGR_UNLOCK(manager);
    return h;
}

size_t BRPeerManagerAbandonedCount(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    uint32_t start = manager->cfLedger.start;
    uint32_t abandonedBelow = manager->cfLedger.abandonedBelow;
    MGR_UNLOCK(manager);
    return (abandonedBelow > start) ? (size_t)(abandonedBelow - start) : 0;
}

// The honest counterpart to BRPeerManagerAbandonedCount. See the field comment on
// cfAbandonedHeightsTotal for why the older accessor cannot answer this question:
// it derives from (abandonedBelow - start), and the three ledger re-Init paths reset
// `start` to the new floor, so it reads ZERO right after the biggest abandonment
// event and over-reports (the whole span below the watermark, including heights that
// were legitimately scanned) the rest of the time. Neither accessor is being changed
// — the UI already routes around the old one deliberately (it renders a RANGE, never
// a count) and the drive KAT pins its span semantics. This one is additive.
size_t BRPeerManagerAbandonedHeightsTotal(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    size_t total = manager->cfAbandonedHeightsTotal;
    MGR_UNLOCK(manager);
    return total;
}

void BRPeerManagerCloseLedgerSummary(BRPeerManager *manager, char *buf, size_t bufLen)
{
    assert(manager != NULL);
    if (! buf || bufLen == 0) return;
    buf[0] = '\0';
    MGR_LOCK(manager);
    _BRPeerManagerFormatCloseLedger(manager, buf, bufLen);
    MGR_UNLOCK(manager);
}

// B2-valve/watchdog ordering signal (see the header for the full contract and the
// MANDATORY suppression bound). Returns cycles+1 of the frontier-pinning hole the
// valve currently owns, or 0 when the valve owns nothing.
//
// TWO states count as "pending" — the watchdog defers while a gaveUp abandonment is
// "pending re-arm/abandonment", and a re-arm cycle IN FLIGHT is the larger half of
// that window (~7.5 min of rotated retry vs. the instant of the decision itself):
//   (a) PARKED: the pinning hole is a gaveUp entry — the valve decides on it at the
//       next KeepAlive tick (re-arm, or abandon once refusal is proven);
//   (b) RE-ARM IN FLIGHT: the pinning hole is OUTSTANDING with rearmCycles > 0 —
//       the valve put it back for a fresh retry cycle and the residual driver is
//       rotating it across the connected CF peers right now.
// An ordinary outstanding hole (rearmCycles == 0) is NOT the valve's — the residual
// driver owns it and the watchdog is right to keep watching it — so it reads 0.
//
// WHY THE rearmCycles > 0 EXCLUSION IS LOAD-BEARING (fix-wave C2). The lab dropped
// it, making this "1 whenever ANY height is in flight". Every forward cfilter batch
// inserts its whole requested range as outstanding, so on a healthy descent this
// read is 1 essentially always — and Kotlin conjoins it into EVERY recovery branch.
// The corrupt-cfheader wedge (every honest cfilter fails verification and is LEFT
// outstanding by design) then reads "pending" forever and stands down the very heal
// built for it. This accessor must report RETRY OWNERSHIP, not hole existence.
//
// "Pinning" is deliberately the SAME shape the valve itself uses in
// BRPeerManagerKeepAlive (the LOWEST hole of either kind, since _cfLedgerAdvance
// caps scannedThrough at min(outstanding[0], gaveUp[0]) - 1) rather than a
// comparison against LowestNeededHeight: LowestNeededHeight reads scannedThrough,
// which only moves in MarkEvaluated, so a floor gap that was never evaluated would
// leave it BELOW the hole and this accessor would report "nothing pending" for a
// hole the valve is actively working. Keep the two in step.
uint32_t BRPeerManagerHasPendingAbandonment(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);

    const BRCFScanLedger *l = &manager->cfLedger;
    uint32_t gvH = 0, pending = 0;
    uint8_t  gvCycles = 0;
    int      haveGaveUp = BRCFScanLedgerLowestGaveUp(l, &gvH, &gvCycles, NULL);
    int      haveOut    = (l->outstandingCount > 0);
    uint32_t outH       = haveOut ? l->outstanding[0].height      : 0;
    uint8_t  outCycles  = haveOut ? l->outstanding[0].rearmCycles : 0;

#ifdef CF_PENDING_ANY_HOLE_UNFIXED
    // RED-before-green shape ONLY (never in a production build): the lab's
    // existence-keyed accessor. Any hole at all reads "pending", so the signal is 1
    // through a healthy descent and every watchdog tier that conjoins it is dead.
    outCycles = 1;
    gvCycles  = 0;
#endif

    // uint8_t + 1 widened to uint32_t: cannot wrap, so a saturated cycle counter can
    // never be misread as "not pending".
    if (haveGaveUp && (! haveOut || gvH < outH)) {
        pending = (uint32_t)gvCycles + 1;    // (a) parked, awaiting the valve's decision
    }
    else if (haveOut && (! haveGaveUp || outH < gvH) && outCycles > 0) {
        pending = (uint32_t)outCycles + 1;   // (b) a valve-granted re-arm cycle in flight
    }

    MGR_UNLOCK(manager);
    return pending;
}

void BRPeerManagerSetSaveCFLedger(BRPeerManager *manager, void *info,
                                  void (*callback)(void *info, const uint8_t *bytes, size_t len))
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->saveCFLedgerInfo = info;
    manager->saveCFLedger = callback;
    MGR_UNLOCK(manager);
}

// Lock-held internal helper. Caller must hold manager->lock. Returns the
// number of blocks actually requested or 0 if no eligible peer was found.
static int _BRPeerManagerPeerCanServeFilters(BRPeer *p)
{
    return p && BRPeerConnectStatus(p) == BRPeerStatusConnected &&
           BRPeerIsSocketOpen(p) &&
           (p->services & SERVICES_NODE_COMPACT_FILTERS) == SERVICES_NODE_COMPACT_FILTERS;
}

// Send getcfilters([startHeight..stopHeight]) with a PRE-RESOLVED stop hash —
// the walk-free half of _BRPeerManagerRequestCFiltersLocked. Same contract as
// the resolving wrapper below, except the caller supplies stopHash (resolved
// once per residual tick in the Pass B batch descent) instead of this function
// walking manager->blocks. Returns the number of filters requested (0 on any
// no-send condition: empty range, bloom mode, unresolvable stop, or no peer).
static size_t _BRPeerManagerRequestCFiltersWithStopHashLocked(BRPeerManager *manager,
                                                             uint32_t startHeight, uint32_t stopHeight,
                                                             UInt256 stopHash, BRPeer *preferred)
{
    if (stopHeight < startHeight) return 0;
    if (manager->syncMode == BR_SYNC_MODE_BLOOM_ONLY) return 0;

    // The caller resolved stopHash at exactly `stopHeight`. Every caller keeps
    // the range within one getcfilters window (the resolving wrapper clamps to
    // startHeight + MAX_CFILTERS_RESULTS - 1 BEFORE resolving; the residual peek
    // coalesces at most CF_REREQ_MAX_RANGE == MAX_CFILTERS_RESULTS heights), so
    // stopHash always corresponds to the height that goes on the wire. A stop
    // beyond that window would mean the hash is for a DIFFERENT height than the
    // getcfilters stop — precisely the silent wrong-range fetch the single-
    // descent design rejects a persistent index to avoid; assert it can't happen.
    assert(stopHeight <= startHeight + (MAX_CFILTERS_RESULTS - 1));

    if (UInt256IsZero(stopHash)) return 0;   // stop height not in the in-memory window -> don't send (as before)

#ifndef CF_REQ_FLOOR_UNFIXED
    // ---- F1: NEVER ASK BELOW OUR OWN RESIDENT BLOCK FLOOR --------------------
    //
    // The getcfilters STOP is a hash, so an unresolvable stop is already refused
    // above. But startHeight goes on the wire as a BARE INTEGER, and nothing here
    // checked it against the in-memory block window. So a range that STRADDLES the
    // floor (start below it, stop above it) was sent verbatim: the stop resolved,
    // the send went out, and the peer honestly answered with filters for heights
    // whose HEADERS WE NO LONGER HOLD. _peerRelayedCFilter's BRSetGet then misses,
    // the arrival takes the "header-race hole ... left outstanding" branch and the
    // bytes are BUFFERED — against the 256 KiB budget, evicting live buffered
    // filters — where they can never drain, because the block they need is gone.
    // We asked for something we had already made ourselves unable to use.
    //
    // Clamping start UP to the floor keeps the servable part of the range on the
    // wire (never suppress the whole send: that would strand the heights we CAN
    // still serve) and drops only the part we could not have evaluated anyway. If
    // the ENTIRE range is below the floor there is nothing askable — return 0, the
    // same "nothing went on the wire" answer the unresolvable-stop refusal gives,
    // so Pass C's else-branch taints the retry cycle (MarkOffersMissedLivePeer)
    // instead of burning an attempt on an offer that never happened.
    //
    // THIS IS NOT AN ESCAPE VALVE AND MUST NOT BECOME ONE. It changes what we ASK
    // for; it does not advance any cursor and does not touch cfLedger. Heights
    // below the floor stay outstanding and remain owned by the paths that surface
    // them (_BRPeerManagerSurfaceUnscannableLocked → abandonedBelow + WARN).
    // Nothing here may ever mark them scanned.
    //
    // Cost: _BRPeerManagerBlockFloorCached, so a 64-range residual tick pays ONE
    // O(chainLen) descent, not 64 (see the floorMemo* fields).
#ifdef CF_REQ_FLOOR_NO_MEMO
    // Un-memoized shape, built ONLY by the host KAT's walk-cost red-before-green
    // gate (never defined in a production build): one full O(chainLen) descent PER
    // SEND, which is what the memo exists to prevent. The clamp itself is
    // unchanged, so what that build proves red is the MEMO, not the arithmetic.
    uint32_t reqFloor = _BRPeerManagerBlockFloor(manager);
#else
    uint32_t reqFloor = _BRPeerManagerBlockFloorCached(manager);
#endif
    if (reqFloor > 0 && startHeight < reqFloor) {
        // Whole range below the floor -> nothing askable. DEFENSIVE, not reachable
        // through today's callers: both of them resolve stopHash by descending from
        // lastBlock, so a stop hash that RESOLVED is at/above the floor by
        // construction and a fully-sub-floor range is already refused by the
        // UInt256IsZero check above. This exists because the caller SUPPLIES the
        // hash here — a future caller with its own hash source must not be able to
        // slip a wholly-unservable send through.
        if (stopHeight < reqFloor) return 0;
        startHeight = reqFloor;
    }
#endif

    uint8_t filterType = manager->compactFilterChain
                         ? BRCompactFilterChainType(manager->compactFilterChain)
                         : FILTER_TYPE_BASIC;

    // R3 (Neutrino review): prefer the peer that just delivered these cfheaders.
    // It's a proven-responsive filter peer, and because the cfheaders driver
    // rotates that peer off on stall, cfilters follow the rotation (implicit
    // failover) instead of pinning the FIRST connected peer — which may be slow
    // or a dead-socket zombie, stranding the tail of the sync ("stuck at 99%").
    // Fall back to the first LIVE (socket-open) filter peer, skipping zombies.
    BRPeer *target = _BRPeerManagerPeerCanServeFilters(preferred) ? preferred : NULL;
    if (!target) {
        for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeer *p = manager->connectedPeers[i - 1];
            if (! _BRPeerManagerPeerCanServeFilters(p)) continue;
            target = p;
            break;
        }
    }
    if (!target) return 0;

    BRPeerSendGetCFilters(target, filterType, startHeight, stopHash);
    _cfServedNoteSend(manager, target, CF_SERVED_FLT);    // OWNNODE-LIVE
    return stopHeight - startHeight + 1;
}

static size_t _BRPeerManagerRequestCFiltersLocked(BRPeerManager *manager,
                                                  uint32_t startHeight, uint32_t stopHeight,
                                                  BRPeer *preferred)
{
    if (stopHeight < startHeight) return 0;
    if (manager->syncMode == BR_SYNC_MODE_BLOOM_ONLY) return 0;

    uint32_t cap = startHeight + (MAX_CFILTERS_RESULTS - 1);
    if (stopHeight > cap) stopHeight = cap;

    // Resolve the stop hash HERE (the deep, ≤64/tick walk on the residual path)
    // then delegate to the pre-resolved sibling. The clamp above guarantees the
    // sibling's window assert holds. The residual batch skips this wrapper and
    // resolves all its stops in one descent (Pass B) instead.
    UInt256 stopHash = _BRPeerManagerBlockHashAtHeight(manager, stopHeight);
    return _BRPeerManagerRequestCFiltersWithStopHashLocked(manager, startHeight, stopHeight, stopHash, preferred);
}

size_t BRPeerManagerRequestCompactFilters(BRPeerManager *manager,
                                          uint32_t startHeight, uint32_t stopHeight)
{
    if (!manager) return 0;
    MGR_LOCK(manager);
    size_t n = _BRPeerManagerRequestCFiltersLocked(manager, startHeight, stopHeight, NULL);
    MGR_UNLOCK(manager);
    return n;
}

// A confirmation height a server reported for the wallet's pending transaction `txHash` (N1/K4). The server is never
// the proof: a height the wallet's chain does not vouch for changes nothing; a block whose header and filter header
// the wallet holds is re-checked over the peer-to-peer path instead -- a filter peer is asked for that block's filter,
// and a match fetches the block, which confirms the transaction through the same solicited, merkle-checked delivery as
// any other (the transaction stays pending until then, and a call with no filter peer connected is simply repeated by
// the next reconcile). A height nothing the wallet holds can check -- below every header it holds, or on a held header
// below the filter chain's start -- is UNPROVABLE and changes nothing either: the caller may offer a scan from that
// height, which proves a real transaction over the peer-to-peer path (4.1.3 row 1; until then it was taken as reported).
BRServerHeightResult BRPeerManagerApplyServerHeight(BRPeerManager *manager, UInt256 txHash, uint32_t height,
                                                    uint32_t timestamp)
{
    assert(manager != NULL);

    // only a transaction the wallet holds and that is still pending: a height the peer-to-peer path already proved is
    // never replaced by a server's (BRWalletUpdateTransactionsUnproven checks again under the wallet lock)
    BRTransaction *held = BRWalletCopyTransactionForHash(manager->wallet, txHash);
    int pending = held && held->blockHeight == TX_UNCONFIRMED;

    if (held) BRTransactionFree(held);
#ifndef SERVER_HEIGHT_OVERWRITE_UNFIXED
    if (! pending) return BR_SERVER_HEIGHT_REFUSED;
#else
    (void)pending;
#endif
    if (! BRPeerManagerHeightConfirmable(manager, height)) return BR_SERVER_HEIGHT_REFUSED;

    // a server's timestamp only orders and labels the record; it may not post-date it
    uint32_t now = (uint32_t)time(NULL);
    if (timestamp > now) timestamp = now;

#ifndef SERVER_HEIGHT_HINT_UNFIXED
    int checkable = 0, headerHeld = 0, coverable = 0;

    MGR_LOCK(manager);
    UInt256 blockHash = _BRPeerManagerBlockHashAtHeight(manager, height);

    headerHeld = ! UInt256IsZero(blockHash);
    if (headerHeld && manager->compactFilterChain && manager->syncMode != BR_SYNC_MODE_BLOOM_ONLY &&
        height >= BRCompactFilterChainStartHeight(manager->compactFilterChain) &&
        height < BRCompactFilterChainNextHeight(manager->compactFilterChain)) {
        checkable = 1;
        if (_BRPeerManagerRequestCFiltersWithStopHashLocked(manager, height, height, blockHash, NULL) > 0)
            debug_log("server-height: re-checking block %" PRIu32 " over P2P for a pending tx\n", height);
    }
    // a held header the filter chain has not reached yet (it trails the header tip during sync and for a moment
    // after every block) or that comes before the chain exists: the scan reaches the block and decides (review R2)
    coverable = headerHeld && (! manager->compactFilterChain ||
                         height >= BRCompactFilterChainStartHeight(manager->compactFilterChain));
    MGR_UNLOCK(manager);
    if (checkable) return BR_SERVER_HEIGHT_RECHECKING;
#ifndef SERVER_HEIGHT_HELD_UNFIXED
    // a held header the scan can still reach is never the server's word
    if (headerHeld && coverable) return BR_SERVER_HEIGHT_RECHECKING;
#else
    (void)coverable;
#endif
#endif

#if !defined(SERVER_HEIGHT_RESIDUAL_UNFIXED) && !defined(SERVER_HEIGHT_HELD_UNFIXED) && \
    !defined(SERVER_HEIGHT_HINT_UNFIXED) && !defined(SERVER_HEIGHT_OVERWRITE_UNFIXED)
    // below the filter chain's start (a restore whose birth height came too late) or below everything held, nothing
    // the wallet holds can check the block: the server's word is all there is, and it is never the proof
    return BR_SERVER_HEIGHT_UNPROVABLE;
#else
    // the comparison arms: each earlier release took what fell through here on the server's word
    BRWalletUpdateTransactionsUnproven(manager->wallet, &txHash, 1, height, timestamp);
    return BR_SERVER_HEIGHT_TAKEN;
#endif
}

void BRPeerManagerEnableAutoCompactFilterFetch(BRPeerManager *manager, uint32_t startHeight)
{
    assert(manager != NULL);
    MGR_LOCK(manager);

    // Remember what the APP asked for, before the clamp below can move it. On a
    // RESUME the clamp lands on the saved-blocks tip (see C-1), so a ledger that is
    // Init'd here and then NOT restored would start ~CF_CONVOY_WINDOW above the
    // requested floor with nothing recording that fact. The resume reconciliation
    // reads this to tell that case from a ledger that legitimately starts here.
    manager->autoFetchCFiltersRequested = startHeight;

    // Clamp startHeight up to a value the in-memory block window can
    // resolve. _BRPeerManagerBlockHashAtHeight walks lastBlock backwards
    // via prevBlock pointers; if startHeight is below that window the
    // cfheaders driver defers forever (stopHash for batchEnd never
    // exists). Callers commonly request startHeight=0 either because a
    // fresh wallet has not loaded saved blocks yet or because the caller
    // can't resolve the wallet's birth height pre-startSync; either way
    // we still want filters to work, so anchor near lastBlock.
    if (manager->lastBlock && startHeight < manager->lastBlock->height) {
        UInt256 startHash = _BRPeerManagerBlockHashAtHeight(manager, startHeight);
        if (UInt256IsZero(startHash)) {
            uint32_t tipHeight = manager->lastBlock->height;
            // Back off by one cfheaders batch from tip so the first batch
            // is filled and subsequent batches advance forward. Subsequent
            // batches resolve their own stopHash via the filter chain so
            // don't need a margin.
            uint32_t margin = (MAX_CFHEADERS_RESULTS > 1) ? (MAX_CFHEADERS_RESULTS - 1) : 0;
            startHeight = (tipHeight > margin) ? tipHeight - margin : 0;
            // Belt-and-suspenders: if the clamped value is still
            // unreachable (e.g. fresh wallet with only a sparse checkpoint
            // in manager->blocks), fall back to lastBlock->height itself
            // which is always resolvable.
            UInt256 clampedHash = _BRPeerManagerBlockHashAtHeight(manager, startHeight);
            if (UInt256IsZero(clampedHash)) startHeight = tipHeight;
        }
    }

    manager->autoFetchCFiltersEnabled = 1;
    manager->autoFetchCFiltersStart = startHeight;

    // Reset cursor to (start - 1) so the first cfheaders batch covering the
    // range immediately triggers a cfilter fetch at startHeight.
    manager->autoFetchCFiltersThrough = (startHeight > 0) ? startHeight - 1 : 0;
    // Rebuild the CF scan-completeness ledger at the same floor (Phase 1: observe-only).
    //
    // NOTE (2026-08-02, Note 8): do NOT "fix" a stalled scan by arming at startHeight + 1.
    // The anchor height looked unservable for 10 minutes (4 requests, 0 answers) but was
    // DELIVERED on the 5th attempt; the frontier then unstuck on its own with no
    // abandonment. The stall was the forward-gap gate freezing the drive while the
    // residual driver slowly retried, not anything special about the anchor. Skipping it
    // would silently drop a height the wallet does scan.
    _BRPeerManagerReinitCFLedgerLocked(manager, startHeight);   // a live band at or below the new start stays
    _cfRescanResetLocked(manager);
    _BRPeerManagerClearSolicitedBlocksLocked(manager); // C1: in-flight solicitations belong to the scan just replaced
#if CF_LEDGER_DRIVE_REREQUEST
    // Explicit/defensive (Task 5 EDIT 4): re-arm must not carry stale buffered raw
    // filter bytes from before this (re-)enable — Init already frees them internally.
    BRCFScanLedgerClearFilterBuffer(&manager->cfLedger);
#endif
    MGR_UNLOCK(manager);
}

void BRPeerManagerDisableAutoCompactFilterFetch(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
    manager->autoFetchCFiltersEnabled = 0;
    manager->autoFetchCFiltersStart = 0;
    manager->autoFetchCFiltersThrough = 0;
    manager->autoFetchCFiltersRequested = 0;   // hygiene: no stale requested floor for the next arm
    _BRPeerManagerClearSolicitedBlocksLocked(manager); // C1: nothing may complete a height after the scan is disarmed
#if CF_LEDGER_DRIVE_REREQUEST
    // Hygiene (Task 5 EDIT 4): a disable must not leave stale buffered bytes
    // lingering — unlike the re-anchor/re-arm sites, Disable does NOT call
    // BRCFScanLedgerInit, so this is the only place that clears them here.
    BRCFScanLedgerClearFilterBuffer(&manager->cfLedger);
#endif
    MGR_UNLOCK(manager);
}

// Runtime-readable convoy constants — see the contract in BRPeerManager.h. The
// Kotlin watchdogs DERIVE their copies from these so there is no hand-mirrored
// second value to drift when the operator tunes CF_CONVOY_REARM_MAX.
uint32_t BRPeerManagerConvoyWindow(void)   { return (uint32_t)CF_CONVOY_WINDOW; }
uint32_t BRPeerManagerConvoyRearmMax(void) { return (uint32_t)CF_CONVOY_REARM_MAX; }

uint32_t BRPeerManagerGetAutoFetchCFiltersStart(BRPeerManager *manager)
{
    if (!manager) return 0;
    MGR_LOCK(manager);
    uint32_t height = manager->autoFetchCFiltersStart;
    MGR_UNLOCK(manager);
    return height;
}

uint32_t BRPeerManagerGetAutoFetchCFiltersThrough(BRPeerManager *manager)
{
    if (!manager) return 0;
    MGR_LOCK(manager);
    uint32_t height = manager->autoFetchCFiltersThrough;
    MGR_UNLOCK(manager);
    return height;
}

// ---- Resume cursor reconciliation (paced-convoy fetch, Task 4) -------------
// See the contract comment on the declaration in BRPeerManager.h. Guarded by
// RESUME_SNAP_UNFIXED so the host KAT can build the pre-fix shape (the snap
// compiles to a no-op, cursor stays at birth-1) for its red-before-green gate --
// same #ifndef-a-fix-flag pattern as CONVOY_NO_B1_DRIVER above.
void BRPeerManagerSnapAutoFetchThroughToScanFrontier(BRPeerManager *manager)
{
    assert(manager != NULL);
    MGR_LOCK(manager);
#ifndef RESUME_SNAP_UNFIXED

    // ---- C-1 STEP 1: surface anything the resumed manager can never scan -----
    //
    // BRPeerManagerEnableAutoCompactFilterFetch ran BEFORE the ledger restore, and
    // on a resume its clamp lands at or just under the SAVED-BLOCKS TIP: the deep
    // birth height does not resolve, because BRPeerManagerNewEx only makes the
    // persisted [tip-(SAVE_BLOCK_COUNT-1) .. tip] run resident (fix wave R2 —
    // before that it was ONE saved block and the floor was the tip itself). So
    // after the restore the scan frontier can still sit ~CF_CONVOY_WINDOW BELOW
    // the block floor (10000 >> 300), and that
    // band is unservable for the whole session in both directions (no resolvable
    // getcfilters stop hash; a volunteered cfilter would be dropped by
    // _peerRelayedCFilter as an unknown block). Left alone it is either a silent
    // ~CF_CONVOY_WINDOW skip (the forward fetch starts at the clamped cursor and
    // _cfLedgerAdvance sails scannedThrough up to it) or an invisible permanent pin
    // (a restored outstanding hole whose stop hash never resolves never burns an
    // attempt, so it can never reach gaveUp and the B2 valve can never see it).
    // Surface it instead.
    uint32_t lowest = BRCFScanLedgerLowestNeededHeight(&manager->cfLedger);
#ifndef CONVOY_C1_UNFIXED
    if (_cfConvoyScanArmed(manager)) {
        // Low edge of the band. Normally the restored scan frontier. But if the
        // ledger's own start is ABOVE the floor the app asked for, no ledger was
        // restored over the clamped Init at all, so nothing has ever covered
        // [requested .. start-1] either — take the requested floor as the low edge.
        uint32_t lo = lowest;
        if (manager->autoFetchCFiltersRequested > 0 &&
            manager->cfLedger.start > manager->autoFetchCFiltersRequested) {
            lo = manager->autoFetchCFiltersRequested;
        }
        uint32_t floor = _BRPeerManagerBlockFloor(manager);
        if (lo > 0 && floor > 0 && lo < floor) {
            _BRPeerManagerSurfaceUnscannableLocked(manager, lo, floor,
                                                   "resume frontier below saved block window");
            manager->autoFetchCFiltersStart = lo;
            manager->autoFetchCFiltersThrough = lo - 1;
            MGR_UNLOCK(manager);
            return;
        }
    }
#endif

    // ---- C-1 STEP 2: reconcile the forward-fetch window to that frontier -----
    //
    // RAISE (Task 4): the cursor was armed at birth-1 before the restore, so a
    // resumed descent must not re-request already-scanned history from birth.
    // lowest - 1, NEVER lowest itself -- reqStart is autoFetchCFiltersThrough+1,
    // so snapping to `lowest` would make the next forward fetch start at
    // lowest+1 and silently skip height `lowest` forever. Guard lowest==0 (an
    // unarmed ledger).
    //
    // LOWER (C-1): the clamp can leave BOTH `start` and the cursor ABOVE the
    // restored frontier, and every forward-fetch site clamps reqStart UP to
    // autoFetchCFiltersStart — so a raise-only snap can never pull them back and
    // the next request starts at the clamped tip, which is exactly the silent skip.
    // The cursor may never sit above what was actually REQUESTED either
    // (cfLedger.requestedThrough is the persisted truth): a cursor above it means
    // the gap in between was never requested, and recording a non-contiguous range
    // is what lets _cfLedgerAdvance sail. Order matters: clamp DOWN to
    // requestedThrough first, then UP to lowest-1, so the result is always >= the
    // frontier.
    if (lowest > 0) {
#ifndef CONVOY_C1_UNFIXED
        if (manager->autoFetchCFiltersStart > lowest) manager->autoFetchCFiltersStart = lowest;
        if (manager->autoFetchCFiltersThrough > manager->cfLedger.requestedThrough) {
            manager->autoFetchCFiltersThrough = manager->cfLedger.requestedThrough;
        }
#endif
        if ((lowest - 1) > manager->autoFetchCFiltersThrough) {
            manager->autoFetchCFiltersThrough = lowest - 1;
        }
    }
#endif
    MGR_UNLOCK(manager);
}

/*
 * The following two methods sync the blockchain beginning from startBlock.
 *
 * Usage: Create a custom merkle block and pass it to BPPeerManagerMainNetNewEx()
 *     BRMerkleBlock* test = BRMerkleBlockNew();
 *     test->blockHash = UInt256Reverse(uint256("7497ea1b465eb39f1c8f507bc877078fe016d6fcb6dfad3a64c98dcc6e1e8496"));
 *     test->height = 0;
 *     test->timestamp = 1389388394;
 *     test->target = 0x1e0ffff0;
 */

BRPeerManager* BPPeerManagerMainNetNewEx(BRWallet *wallet, uint32_t earliestKeyTime, BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount, BRMerkleBlock* startBlock) {
    return BRPeerManagerNewEx(&BRMainNetParams, wallet, earliestKeyTime, blocks, blocksCount, peers, peersCount, startBlock);
}
BRPeerManager* BPPeerManagerTestNetNewEx(BRWallet *wallet, uint32_t earliestKeyTime, BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount, BRMerkleBlock* startBlock) {
    return BRPeerManagerNewEx(&BRTestNetParams, wallet, earliestKeyTime,blocks, blocksCount, peers, peersCount, startBlock);
}

// function to create Peermanager under for the mainnet directly
BRPeerManager *BPPeerManagerMainNetNew(BRWallet *wallet, uint32_t earliestKeyTime,
									   BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount) {


    
    return BRPeerManagerNew(&BRMainNetParams, wallet, earliestKeyTime, blocks, blocksCount, peers, peersCount);
}

// function to create Peermanager under for the testnet directly
BRPeerManager *BPPeerManagerTestNetNew(BRWallet *wallet, uint32_t earliestKeyTime,
									   BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount) {
	return BRPeerManagerNew(&BRTestNetParams, wallet, earliestKeyTime,blocks, blocksCount, peers,peersCount);
}


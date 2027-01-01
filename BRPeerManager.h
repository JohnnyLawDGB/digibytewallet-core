//
//  BRPeerManager.h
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

#ifndef BRPeerManager_h
#define BRPeerManager_h

#include "BRPeer.h"
#include "BRMerkleBlock.h"
#include "BRTransaction.h"
#include "BRWallet.h"
#include "BRChainParams.h"
#include "BRCompactFilterChain.h"
// Both are already unconditional includes of BRPeerManager.c; hoisted to the
// header so the CROSS-MODULE CONSTANT-RELATION SWEEP below can assert the
// relations that span them (CF ledger bounds vs the paced-convoy window vs the
// BIP157 wire limits in BRPeer.h vs the GCS size cap). BRCFScanLedger.h also
// provides the CF_STATIC_ASSERT spelling used there. Both are pure headers
// (stdint/stddef/BRInt.h only), so this adds no dependency weight.
#include "BRCFScanLedger.h"
#include "BRGCSFilter.h"
#include <stddef.h>
#include <inttypes.h>

#ifdef __cplusplus
extern "C" {
#endif

// Max simultaneous peer connections. Raised 5 -> 8 (Bitcoin Core's default
// outbound) to improve discovery of scarce compact-filter (BIP157/158) peers on
// mainnet: with only ~a handful of filter-serving nodes, 5 slots were too few to
// reliably hold a synced filter peer. Revisit toward 12-16 as the filter-node
// population grows (oracle-bootstrap). Bloom-mode sync is unaffected.
#define PEER_MAX_CONNECTIONS 8

// ANR fix #2 (native peer-manager keepalive lock-starvation,
// .superpowers/sdd/anr-fix2-native-design.md). Robustness eviction for peers that are
// dead but not currently being pinged (e.g. NAT silently dropped the return path, no
// outbound stall yet to trip the send-path eviction). BRPeerManagerKeepAlive schedules
// a real disconnect for any connected peer whose last inbound read
// (BRPeerLastRecvTime) is older than this, replacing the DBL_MAX idle sentinel
// _BRPeerDidConnect sets. Safely longer than the ~10s keepalive tick interval so a
// responsive peer -- which gets pinged, and thus reads a pong, every tick -- never
// trips it.
#define PEER_INBOUND_IDLE_LIMIT 90.0

/* defines, how many blocks to be held in sqlite DB */
#define SAVE_BLOCK_COUNT 32768
#define SAVE_BLOCK_INTERVAL 4000
    
/* OPTIONS FOR CLEARING MEMORY */
/*
Remarks:
    The authors of the original breadwallet core ensure that the application
    contains at least 2016 blocks, until a difficulty transition block gets relayed.
    Since Digibyte makes use of DigiShield (or more specifically MultiShield), on each and
    every block there occurs a difficulty transition.
    We need to keep some blocks in memory in case of forks, to walk the chain backwards.
    To clear memory we have introduced a trigger value: CLEAR_MEM_BLOCKS_COUNT_TRIGGER.
    If the BRPeerManager instance contains more than CLEAR_MEM_BLOCKS_COUNT_TRIGGER blocks in 'blocks',
    we trigger the memory cleanup. The first CLEAR_MEM_BLOCKS_COUNT_TAIL_LEN blocks will be freed up.
    Note that we have to remove the tail, that is, we have to walk back the chain, until we reach the tail,
    then free up the remaining blocks.
 
    CLEAR_MEM_BLOCKS_COUNT_TAIL_LEN is at least the SAVE_BLOCK_COUNT
        plus a reserve of CLEAR_MEM_BLOCKS_RESERVE_COUNT blocks.
*/
#define CLEAR_MEM_BLOCKS_COUNT_TRIGGER 36000
#define CLEAR_MEM_BLOCKS_RESERVE_COUNT 500
#define CLEAR_MEM_BLOCKS_COUNT_TAIL_LEN (CLEAR_MEM_BLOCKS_COUNT_TRIGGER - SAVE_BLOCK_COUNT - CLEAR_MEM_BLOCKS_RESERVE_COUNT)

/* BIP 158: block headers at/above (cfTip - this margin) are never pruned, so
   the cfheaders driver can always walk prevBlock links back to its next batch's
   stop height. Without this, pruning frees the deficit region and cfheaders
   stalls forever with "no block hash for height H". In steady state cfTip
   tracks blockTip so the retained span collapses to the normal tail; it only
   expands transiently while a large cfTip deficit is being recovered. */
#define CLEAR_MEM_CF_RETENTION_MARGIN 144

/* HARD BOUND on how far below the tip block headers are retained.

   The convoy's retention floor is min(cfNext, LowestNeededHeight) - margin, i.e. it is
   anchored to the SCAN. That is correct, and it is exactly what stops the scan-floor headers
   being pruned out from under the buffer-drain and the residual re-request. But its bound
   is CONDITIONAL: the convoy's own note says the span is "flat at any restore depth" BECAUSE
   the header/cfheader frontiers are paced to within CF_CONVOY_WINDOW of the scan frontier.
   If the scan frontier stops moving, that premise fails and the floor stops rising with it,
   so every header from the frozen frontier to the tip must be retained — without limit.

   MEASURED, this is not theoretical: with the scan frozen at 23,683,999 and the block tip at
   23,806,540, manager->blocks reached 145,894 entries (~33 MB) and _BRPeerManagerClearMemory
   logged "Blocks reduced from 145894 to 145894" — running every block-add and freeing
   nothing. That is the OOM the convoy exists to prevent, reached THROUGH the convoy's own
   honest anchor, and it feeds back: the bigger the retained set, the less headroom the loop
   that would unfreeze the scan has.

   This clamp makes the bound UNCONDITIONAL. It is a backstop, not a tuning knob: in healthy
   convoy operation the span is ~CF_CONVOY_WINDOW (10k) and this never binds. It is sized well
   above the worst overshoot actually observed (~122k, the F1 header-overshoot regime) so it
   does not bind on a merely-degraded sync, and it is finite so a wedged one cannot grow
   without limit. 150,000 headers x ~224 B all-in ~= 34 MB.

   When it DOES bind the floor rises above what the scan still wants, those heights become
   unrequestable, and the existing surfacing path (snap-up / C-1 -> abandonedBelow -> banner)
   reports them. That is a visible, recoverable gap instead of an unbounded allocation — the
   same priority the rest of this file takes: never silent, never fatal.

   Do NOT shrink this toward CF_CONVOY_WINDOW to "tighten" it. A fresh install legitimately
   starts its scan at the newest hardcoded checkpoint, hundreds of thousands of blocks below
   the tip, and a clamp near the window would skip that history on every first run. */
#define CF_RETENTION_SPAN_MAX 150000u

/* How far the retention floor must RISE before _BRPeerManagerClearMemory pays for another
   full descent of the resident block set.

   WHY THIS EXISTS (measured on a Note 8, 2026-08-02, deep restore from height 22,650,000).
   Once CF_RETENTION_SPAN_MAX binds, the floor becomes `tip - 150000`, so it rises by ONE on
   every block-add. That defeats the O(1) no-op short-circuit twice over: the memo is keyed on
   `cfFloor <= clearMemNoopFloor`, which a strictly-rising floor never satisfies, and freeing
   even one block resets the memo to 0. The result is a FULL descent of the ~150,000-block
   resident set per block-add, to free the single block that just dropped below the floor.

   That is not merely wasteful, it is self-sustaining. Measured: ~149,198 BRSetGet per header
   against a ~28.8 MB working set (vs 2 MB of L2 on a Kryo 280) = 74.6 ms/header predicted,
   77 ms/header observed, one core pegged at 100%. The descent holds manager->lock, so
   BRPeerManagerKeepAlive cannot tick; the residual re-request driver never runs; outstanding
   heights are never retried; the scan frontier never advances; the clamp keeps binding. The
   device logged "keepalive stale: no tick in 80s" four times and abandoned 18,549 heights.
   Header throughput collapsed from 108,696/s to 13/s -- a factor of 8,361.

   Amortising is sound because the ONLY cost of deferring is that at most this many blocks
   stay resident past the floor (~2048 x 224 B ~= 459 KB, against a 34 MB budget), and a LOWER
   resident floor is strictly safer for coverage: it makes MORE heights requestable, never
   fewer. Correctness never depended on pruning promptly -- only on pruning eventually.

   Not 1000: three unrelated constants in this project already sit at 1000 and a collision
   there once let a dead band eat real work. */
// How long BRPeerManagerDisconnect waits for peer/dns threads to exit before proceeding anyway.
//
// This wait was UNBOUNDED, and it runs while startSync holds PEER_GUARD -- the global JNI mutex
// every bridge entry point needs. A peer thread that never decrements peerThreadCount therefore
// wedged the whole wallet indefinitely (measured: 308s and climbing, peers still relaying blocks,
// 93 of 103 threads queued, CF ledger never persisted). Teardown must be allowed to fail rather
// than hold the process hostage.
//
// 5s is generous for a thread that is genuinely winding down (they exit in milliseconds once the
// socket closes) and short enough that a user-visible stall stays a stall, not an outage.
#define PEER_DISCONNECT_WAIT_SECS 5u

#define CLEAR_MEM_PRUNE_STRIDE 2048u

/* BOUND ON THE PARENTLESS-HEADER ("orphan") SET.

   A relayed header whose parent is not yet in our chain is held in manager->orphans until
   the connecting header arrives. The set has a fixed upper limit, enforced by count AND by
   resident bytes, with oldest-first eviction (see _BRPeerManagerStoreOrphanLocked); its byte
   total always equals what is resident; and every header that leaves it has exactly one
   owner afterwards.

   The count sits well above what a near-tip reorg holds (a multi-algo reorg strands a few
   tens of headers). It is a memory bound, not a stack budget: the headers of one held chain
   connect in a loop (_peerRelayedBlock runs _peerRelayedBlockOnce once per header, each pass
   on the same stack), so connecting a full set costs one frame however many connect at once.
   The byte limit holds the worst case for headers that carry a hashes/flags payload.

   One header always suffices to make progress: the connecting header connects the chain
   however full the set is, and a header the set no longer holds is fetched again in order
   by the normal getheaders walk. */
#define ORPHAN_SET_COUNT_MAX  256u
#define ORPHAN_SET_BYTES_MAX  (8u*1024u*1024u)

/* Per-peer floor between orphan re-anchor getheaders. Each request builds the full block
   locators under manager->lock, so it is made once per chain of parentless headers (the
   lastOrphan/prevBlock link) and at most once per this interval per peer. */
#define ORPHAN_REANCHOR_MIN_INTERVAL_SECS 30

/* HARD CAP on how long the convoy may keep a download peer alive through a header hold.

   While the header gate is shut the wallet deliberately stops asking its download peer for
   anything, so the 20 s PROTOCOL_TIMEOUT — which means "we asked and got nothing" — is
   semantically wrong and kills the peer we just silenced (the measured C~3.55 churn loop).
   _BRPeerManagerPushConvoyHdrGate therefore refreshes that deadline while holding.

   But `gated` is a pure function of the SCAN frontier (_cfConvoyHdrGated), and nothing the
   download peer does can lift it. A frozen scan frontier is therefore a PERMANENT hold, and an
   indefinitely-refreshed deadline makes a merely-unhelpful peer immortal: the 90 s inbound-idle
   reaper is defeated by pings, the socket stays open so the read loop never reaps, and the
   stalled-filter-peer drop only ever targets the cfheaders peer. Nothing else would replace it.

   This cap lets exactly ONE real PROTOCOL_TIMEOUT through per cap period, so a download peer
   that is not actually helping is always replaced in bounded time — and the fresh connect that
   follows re-kicks the CF driver via _BRPeerManagerOnFilterCapablePeerConnected, which matters
   because CF_LEDGER_DRIVE_REREQUEST is 0 in production and B1.3 has never been observed to fire.

   Sized against the churn it replaces: the self-kill loop deposed a peer every ~20-30 s (16
   elections across 33 handshakes, measured). At 300 s that becomes ~1 election per 5 minutes,
   which takes C from ~3.55 to ~1.05 while keeping a bounded escape.

   THIS IS A WALL-CLOCK CAP, NOT A FRONTIER-KEYED RELEASE. It cannot latch shut the way the
   forward-gap gate did (see the post-mortem at the CF_OUTSTANDING_LOWWATER brake): time always
   advances, so this always releases. */
#define CF_CONVOY_HOLD_MAX_SECS 300

/* How far the forward cfilter CURSOR may run ahead of the SCAN FRONTIER.

   The convoy paces the header and cfheader frontiers against the scan frontier, but nothing
   paced the cfilter cursor against it: B1.1 always fetches from autoFetchCFiltersThrough+1
   upward and never consults scannedThrough. The residual driver does work the frontier
   lowest-first, but its heights sit on a 30-120 s backoff while the cursor advances a full
   MAX_CFILTERS_RESULTS batch every ~10 s KeepAlive tick, so the cursor always outruns it.

   MEASURED consequence on a fresh wallet: requests were landing 2,000-11,000 blocks ABOVE the
   pin, and of 6,487 cfilters received, 5,791 (89.3%) were outside the pinning hole's window.
   Every one of them evaluated successfully — and bought nothing, because scannedThrough only
   advances across the CONTIGUOUS prefix at the bottom. 6,487 successful evaluations moved the
   frontier 622 blocks. Meanwhile the starved prefix heights timed out and parked, driving
   outstanding to ~3,900 and gaveUp to ~3,500 and handing the B2 valve a band it should never
   have had to abandon.

   Two batches of headroom: enough to keep the pipeline full (a batch in flight while the next
   is being evaluated), small enough that the frontier is what the fetch budget is spent on.
   This does NOT stop forward progress when the prefix is genuinely dead — the B2 valve raises
   abandonedBelow, which raises the frontier, which reopens this gate. */

/* NOTE: there is deliberately NO depth ceiling here. CF_RETENTION_MAX_SPAN used
   to bound the retained block-header span to a fixed depth below the chain tip
   and abandon retry-exhausted (gaveUp) heights below the clamp; the app layer
   read the same constant to REFUSE deep restores up front. Both halves are
   DELETED (paced-convoy design, KEPT/REMOVED/REPURPOSED): no restore is refused
   at any depth, because the convoy bounds resident headers to CF_CONVOY_WINDOW
   at ANY depth. The abandonment VALVE the ceiling doubled as is RETAINED but
   re-triggered on proven connected-CF-subset refusal (Part B2,
   BRPeerManagerKeepAlive), not on depth. The retention FLOOR
   (min(cfNext, LowestNeededHeight) - CLEAR_MEM_CF_RETENTION_MARGIN) is untouched. */

/* PACED-CONVOY B2 -- how many FRESH retry cycles a retry-exhausted (gaveUp) hole
   is granted against a LIVE CF-peer set before the abandonment valve may abandon
   it (spec Part C / Part B2). Each cycle is a full re-request backoff schedule
   (30/60/120/120/120 = 7.5 min) during which the residual driver rotates the hole
   across every connected CF peer, so 2 cycles is ~15 min of productive rotated
   retry (~22 min counting the original cycle).

   >= 2 DELIBERATELY, not 1: a single unlucky peer-rotation cycle -- the peer set
   churning, the fleet momentarily saturated -- must not be able to false-positive
   into abandoning a height the fleet can actually serve.

   This is an ACCEPTANCE-INFORMED TUNABLE, not a blind constant. It is calibrated
   on how fast the CONNECTED CF-peer subset rotates through the fleet, and the
   accepted residual (fleet saturation: the oracle that HAS the filter is at
   maxconnections, so we never connect to it) is exactly where rotation is
   SLOWEST. Every abandonment warn-logs its height range: if a height abandons and
   a later node-reconcile CREDITS it, that is the signal to RAISE this number --
   not that the valve is broken. */
#define CF_CONVOY_REARM_MAX 2

/* PACED-CONVOY FETCH WINDOW. The block-header and cfheader frontiers are paced
   against BRCFScanLedgerLowestNeededHeight. At a full window, block-header batch
   continuation, reconnect/download-peer startup, block-inv pulls, and clean
   cfheader advances are held. A fresh unarmed bootstrap remains open, while
   cfheader re-anchor/recovery stays exempt so the scan can repair its chain.

   W=10,000 exceeds the scan lookahead (CF_OUTSTANDING_MAX +
   MAX_CFILTERS_RESULTS = 5,096), one cfheaders quantum (2,000), and a 30-second
   re-kick interval at the scan's 100-heights/s ceiling.

   DigiByte's observed headers response is 20,000, not Bitcoin's 2,000. BRPeer
   now evaluates the pushed gate after relaying each response, so at most one
   already-requested response overshoots an open verdict:
     max header lead < W + MAX_HEADERS_RESULTS = 30,000
     max resident/persisted span adds CLEAR_MEM_CF_RETENTION_MARGIN
   SAVE_BLOCK_COUNT is therefore sized above W + MAX_HEADERS_RESULTS, keeping the
   restored scan frontier inside the saved header run after process death. */
#define CF_CONVOY_WINDOW 10000

/* PACED-CONVOY driver B1.3 -- getheaders re-kick rate limit. KeepAlive restarts
   header supply after the scan moves enough to re-open the window. A frozen tip
   cannot distinguish "the continuation was held" from "a 1.62 MB, 20,000-header
   response is still in flight or dispatching", so retries back off 30, 60, 120,
   240, 480, 600 seconds and reset on real tip progress or a gated->open episode.

   TOO SHORT queues duplicate full DigiByte responses before the first lands:
   each costs ~1.62 MB on the wire and roughly 4.4 MB of resident header objects.
   It also leaks steady-state traffic when estimatedHeight remains above an
   unreachable advertised tip. The 600-second ceiling bounds that tail.

   TOO LONG starves a reopened convoy. One 20,000-header response per 30-second
   base interval supplies ~667 heights/s, comfortably above the compact-filter
   scan ceiling of 1,000 heights per ~10-second KeepAlive tick. */
#define CF_CONVOY_HDR_REKICK_BASE_SECS 30
#define CF_CONVOY_HDR_REKICK_MAX_SECS  600

/* BIP 158 continuity-failure recovery. If this many DISTINCT peers fail the
   cfheaders continuity check against our current tip since the last successful
   append, our chain is the outlier (it diverged via unverified TOFU) — re-anchor
   instead of marking the (honest) peers misbehavin'. Bounded per session so a
   persistently-divergent peer can't loop forever.

   CF_CONTINUITY_REANCHOR_K is now consulted ONLY by the single-peer escape
   hatch (CF_SINGLE_PEER_REANCHOR_ROUNDS' companion, one connected filter peer:
   since G5-QUORUM, above the top compiled checkpoint and outside own-node exclusive
   mode, that hatch needs this many distinct peers claiming the same prevFilterHeader)
   and by the -DCF_QUORUM_UNFIXED fallback below. The multi-peer quorum re-anchor
   decision itself was widened past raw K (see CF_CONTINUITY_REANCHOR_FLOOR). */
#define CF_CONTINUITY_REANCHOR_K   2
#define CF_CONTINUITY_REANCHOR_MAX 3

/* The re-anchor budget bounds a RUN of continuity failures, not the life of the
   manager: this many clean cfheaders appends onto an existing chain after a
   re-anchor restore the full CF_CONTINUITY_REANCHOR_MAX. Three is the evidence a
   re-anchor itself demands (CF_CONTINUITY_REANCHOR_FLOOR agreeing disagreers, or
   CF_SINGLE_PEER_REANCHOR_ROUNDS diverged rounds), so the refund needs as much
   agreement as the spend. The batch that first anchors a freshly re-anchored
   (NULL) chain is not counted: it is taken on trust and proves nothing. Any
   continuity failure restarts the count. */
#define CF_REANCHOR_REFUND_CLEAN_APPENDS 3

/* CF-WINDOW-RESCAN. A rebuild that several hosts are behind always has the last
   CF_REBUILD_WINDOW filter headers' heights scanned again (the step of the cfcheckpt
   comparison). Below that, CF_RESCAN_MAX rebuilds may send the scan back over heights it
   already covered before a pin or a second host stands behind the result
   (_cfRewindUnbackedLocked). Nothing deeper than CF_RESCAN_DEPTH_MAX below the tip is
   scanned again, nor anything whose block is no longer resident: it stays as scanned.
   Peers must not be able to turn scanned history into a surfaced gap, nor to move the
   stored scan below the stored block window, which a cold start answers with a rebuild from
   the wallet's birth (BRCFRestorePreflight.h). The window is SAVE_BLOCK_COUNT blocks and
   may be stored up to SAVE_BLOCK_INTERVAL blocks after the ledger, so the depth is the one
   less the other. */
#define CF_REBUILD_WINDOW 1000u
#define CF_RESCAN_MAX 3
#define CF_RESCAN_DEPTH_MAX ((uint32_t)(SAVE_BLOCK_COUNT - SAVE_BLOCK_INTERVAL))

/* Task 5 (cfcheckpt-active-rejection) — quorum-reliability. The old
   "CF_CONTINUITY_REANCHOR_K distinct disagreers, any complaint" trigger let
   TWO peers with UNRELATED complaints (different claimed prevFilterHeader —
   independent transients, e.g. each stuck on its own stale/dead socket) force
   a re-anchor, even though they don't describe the same alternate chain. The
   multi-peer re-anchor now additionally requires >= this many of the stored
   disagreers to AGREE with each other on the claimed prevFilterHeader (a real,
   coherent alternate chain, not noise) — see the plurality-prev computation at
   the quorum decision site in BRPeerManager.c. Gated behind #ifndef so the host
   KAT's red arm (-DCF_QUORUM_UNFIXED) can undefine it entirely and restore the
   pre-Task-5 K=2/any-disagree decision, proving the floor+agreement check is
   load-bearing. Do NOT read this macro outside a matching #ifndef
   CF_QUORUM_UNFIXED guard — it does not exist in the red arm. */
#ifndef CF_QUORUM_UNFIXED
#define CF_CONTINUITY_REANCHOR_FLOOR 3
#endif

/* Corroboration required before the never-brick path may ABANDON the band above the
   highest checkpoint (a permanent, monotonic, user-visible "history gap"). Same value as
   CF_CONTINUITY_REANCHOR_FLOOR but ALWAYS defined: the never-brick decision must not be
   silently disabled by the quorum KAT's red arm (-DCF_QUORUM_UNFIXED), which undefines
   that macro. Parking the fetch cursor is unconditional; only condemning heights needs
   this. */
#define CF_NEVERBRICK_CORROBORATION_FLOOR 3

/* Always-defined storage capacity for cfDisagreedPeers[]/cfDisagreedPrev[] in
   BRPeerManagerStruct. Deliberately NOT sized on CF_CONTINUITY_REANCHOR_FLOOR:
   that macro is undefined under -DCF_QUORUM_UNFIXED (see above), so an array
   declared `[CF_CONTINUITY_REANCHOR_FLOOR]` would fail to compile the red KAT
   arm outright.

   Sized to PEER_MAX_CONNECTIONS (the full connected-peer pool, defined above),
   NOT to CF_CONTINUITY_REANCHOR_FLOOR — a whole-branch-review fix-round finding:
   since bestAgree <= cfDisagreedCount <= CF_DISAGREED_CAP, sizing this at the
   floor (3) made the quorum's majority half
   (bestAgree > _BRPeerManagerConnectedFilterPeerCount(manager)/2) structurally
   UNSATISFIABLE once >=6 filter peers are connected (3 can never exceed 6/2==3,
   let alone 7/2==3 or 8/2==4) — exactly the NORMAL healthy-fleet state at
   PEER_MAX_CONNECTIONS==8. A genuinely diverged chain with 6-8 honest,
   coherently-agreeing peers could never clear the majority half at the old
   cap, no matter how large the true majority actually was. Sizing to the full
   pool lets the decision store and detect a real majority at any fleet size up
   to PEER_MAX_CONNECTIONS. The O(N^2) plurality loop stays trivial at N<=8 (64
   comparisons); CF_CONTINUITY_REANCHOR_FLOOR (3) remains the separate, smaller
   minimum-agreeing-count floor, unchanged.

   Guarded with #ifndef (not a plain #define) so the host KAT's red arm can
   override it with -DCF_DISAGREED_CAP=3 to reconstitute the pre-fix-round
   shape and red-confirm this fix is load-bearing — a plain #define here
   cannot be beaten by a command-line -D (the header's definition wins, and
   -w silences the redefinition warning instead of surfacing the mistake). */
#ifndef CF_DISAGREED_CAP
#define CF_DISAGREED_CAP PEER_MAX_CONNECTIONS
#endif

/* G5-QUORUM. The cfcheckpt rebuild decision counts only peers that ANSWERED: its
   denominator is the distinct (address, port) peers, none at the cfheaders source's
   address and all still connected, whose cfcheckpt reply compared at least one height
   above the compiled table in the current window. Our chain is the outlier only when at
   least CF_CKPT_QUORUM_MIN of those repliers, on at least CF_CKPT_QUORUM_MIN DISTINCT
   addresses, report the SAME value at the SAME height and they are a strict majority of
   the repliers. Silent and departed peers and the source are neither for nor against;
   one replier, or one host on many ports, can never rebuild.

   CF_CKPT_PEER_CAP bounds the replier set and the per-peer re-check cursors. Twice the
   connection cap, so a slot held by a peer that has since disconnected can always be
   reused for a connected one (at most PEER_MAX_CONNECTIONS are connected at once). */
#define CF_CKPT_QUORUM_MIN 2
#define CF_CKPT_PEER_CAP   (2 * PEER_MAX_CONNECTIONS)

/* Floor of connected filter peers below which the cfheaders stall-recovery must
   NOT disconnect a peer. A batch no peer can serve (e.g. a contested range during
   a rescan) would otherwise shred the whole filter-peer pool to 0 one peer per
   rotation; keep at least this many so the keepalive can grow the pool instead of
   racing the shredder. */
#define CF_MIN_FILTER_PEERS 2

/* ---- CROSS-MODULE CONSTANT-RELATION SWEEP ---------------------------------
 *
 * The companion to the intra-module sweep in BRCFScanLedger.h; read the "WHY
 * THIS BLOCK EXISTS" note there first. These are the relations that span
 * headers — the CF scan ledger's bounds against the BIP157 wire limits
 * (BRPeer.h), the paced-convoy window against both, and the filter buffer
 * against the GCS size cap (BRGCSFilter.h) — so none of them could be asserted
 * inside the pure ledger header. Same rule: every assertion states WHAT BREAKS.
 *
 * The paced-convoy window's three derivation floors were written out in prose at
 * the CF_CONVOY_WINDOW define above ("It must EXCEED all of: (1)... (2)... (3)...")
 * and enforced by nothing. Prose is exactly what F4 had.
 *
 * One relation here is same-header rather than cross-module (the ClearMemory
 * trio). It lives in this block anyway: the value of a sweep is that it is in ONE
 * place a reader can audit, and the memory-ceiling constants belong beside the
 * convoy window they now share a job with.
 */

/* --- the ClearMemory trio: trigger vs retained tail ---
 * CLEAR_MEM_BLOCKS_COUNT_TAIL_LEN is DERIVED (TRIGGER - SAVE_BLOCK_COUNT - RESERVE),
 * and _BRPeerManagerClearMemory walks (TRIGGER - TAIL_LEN) blocks DOWN from lastBlock
 * before freeing anything below that point.
 * BREAKS: if SAVE_BLOCK_COUNT + RESERVE reaches TRIGGER, TAIL_LEN is <= 0 and the
 * walk bound (TRIGGER - TAIL_LEN) becomes >= TRIGGER — i.e. at least as many blocks
 * as the trigger count itself. The walk runs off the bottom of the resident chain,
 * blockPtr comes back NULL, the `if (blockPtr)` guard skips the free, and ClearMemory
 * is a PERMANENT NO-OP: manager->blocks grows without bound. That matters more now
 * than it used to, because the paced convoy's flat-footprint guarantee is a bound on
 * the FETCH side only — this function is the one thing that actually frees, and it is
 * also what enforces the CF retention floor. The header's own remark ("TAIL_LEN is at
 * least the SAVE_BLOCK_COUNT plus a reserve of CLEAR_MEM_BLOCKS_RESERVE_COUNT
 * blocks") states the relation in prose and enforces nothing — F4's exact shape. */
CF_STATIC_ASSERT(SAVE_BLOCK_COUNT + CLEAR_MEM_BLOCKS_RESERVE_COUNT < CLEAR_MEM_BLOCKS_COUNT_TRIGGER,
               "CLEAR_MEM_BLOCKS_COUNT_TAIL_LEN must stay positive, else _BRPeerManagerClearMemory's "
               "walk-down bound exceeds the resident chain, the free is skipped, and block-header "
               "pruning silently stops happening at all");

CF_STATIC_ASSERT(SAVE_BLOCK_COUNT - SAVE_BLOCK_INTERVAL > CF_CONVOY_WINDOW + CF_REBUILD_WINDOW,
               "a rebuild's disputed stretch must lie within the depth that is scanned again");
CF_STATIC_ASSERT(SAVE_BLOCK_COUNT >= CF_CONVOY_WINDOW + MAX_HEADERS_RESULTS,
               "the saved block-header window must cover the convoy plus one full headers response, "
               "else process death can restore the scan frontier below the resident block floor");

/* --- the residual re-request run vs what one getcfilters can carry ---
 * BREAKS: BRCFScanLedgerPeekRerequestRange coalesces a run of up to
 * CF_REREQ_MAX_RANGE heights and the residual driver sends it as ONE getcfilters
 * whose stop is a HASH resolved at the run's top height. If the run can exceed
 * one wire window, the range that goes out spans more heights than the message
 * may request, and _BRPeerManagerRequestCFiltersWithStopHashLocked's own
 * `assert(stopHeight <= startHeight + (MAX_CFILTERS_RESULTS - 1))` fires — or, in
 * an NDEBUG production build where that assert is compiled out, the stop HASH
 * belongs to a different height than the peer's stop, i.e. the silent
 * wrong-range fetch the single-descent resolver design explicitly exists to make
 * impossible. Either way BRCFScanLedgerCommitRerequest bumps `attempts` for the
 * whole coalesced range while only part of it was actually asked for, so the tail
 * burns its retry budget un-offered and is abandoned. (`==` is the tuned choice;
 * `<=` is the correctness bound — a smaller RANGE only coalesces less.) */
CF_STATIC_ASSERT(CF_REREQ_MAX_RANGE <= MAX_CFILTERS_RESULTS,
               "a coalesced re-request run must fit ONE getcfilters, else the pre-resolved stop "
               "hash names a different height than the wire stop (silent wrong-range fetch) and "
               "the run's tail burns attempts un-offered");

/* --- forward-fetch back-pressure headroom ---
 * BREAKS: the forward auto-fetch gate tests `outstandingCount < CF_OUTSTANDING_LOWWATER`
 * and then requests up to MAX_CFILTERS_RESULTS heights in one batch, so the post-batch
 * peak is (LOWWATER - 1) + MAX_CFILTERS_RESULTS. If that exceeds CF_OUTSTANDING_MAX,
 * _cfLedgerInsertOutstanding takes its overflow branch mid-batch and DROPS THE OLDEST
 * outstanding heights — heights that were requested and never evaluated leave the
 * ledger, so _cfLedgerAdvance stops seeing them as holes and scannedThrough advances
 * over them. That is the STANDING INVARIANT broken by arithmetic: no code path decided
 * to give up on those heights, the two caps just did not add up. This is the relation
 * the LOWWATER comment asserts in prose ("Left with headroom under the hard cap so
 * eviction should never actually trigger in practice"). */
CF_STATIC_ASSERT(CF_OUTSTANDING_LOWWATER + MAX_CFILTERS_RESULTS <= CF_OUTSTANDING_MAX + 1u,
               "back-pressure low-water plus one forward batch must fit under CF_OUTSTANDING_MAX, "
               "else a single batch overflows outstanding[] and evicts unevaluated heights out "
               "from under scannedThrough");

/* --- paced-convoy window, derivation floor (1): the scan lookahead ---
 * BREAKS (verbatim from the CF_CONVOY_WINDOW comment): a smaller window starves the
 * scan — the forward cfilter fetch can only ask for heights the cfheader frontier
 * already covers, so a window below the in-flight ceiling throttles the very path that
 * ADVANCES the scan frontier the window is measured from. The convoy deadlocks from the
 * other side: gate shut because the scan is behind, scan behind because the gate is shut. */
CF_STATIC_ASSERT(CF_CONVOY_WINDOW > CF_OUTSTANDING_MAX + MAX_CFILTERS_RESULTS,
               "CF_CONVOY_WINDOW must exceed the CF scan's in-flight ceiling "
               "(CF_OUTSTANDING_MAX + MAX_CFILTERS_RESULTS), else the gate throttles the only "
               "path that advances the scan frontier it is measured from — convoy deadlock");

/* --- paced-convoy window, derivation floor (2): the cfheader quantum ---
 * BREAKS: cfheaders arrive in batches of up to MAX_CFHEADERS_RESULTS. With a window
 * narrower than one batch, a single clean append pushes the cfheader frontier past the
 * window in one step, the gate shuts, and it can only re-open when the SCAN frontier
 * climbs — which needs cfheaders. Every cfheaders advance is suppressed and the gate
 * never re-opens. */
CF_STATIC_ASSERT(CF_CONVOY_WINDOW > MAX_CFHEADERS_RESULTS,
               "CF_CONVOY_WINDOW must exceed one cfheaders batch (MAX_CFHEADERS_RESULTS), else "
               "one clean append shuts the gate permanently");

/* --- paced-convoy window, derivation floor (3): re-kick latency margin ---
 * BREAKS: while the window is full BRPeer.c HOLDS its header continuation, and the only
 * thing that re-issues it is KeepAlive's B1.3 re-kick, no oftener than
 * CF_CONVOY_HDR_REKICK_BASE_SECS. The window must therefore hold enough headers to keep
 * the scan fed across one whole re-kick interval; below that the scan drains the resident
 * headers, idles waiting for the re-kick, and the convoy descends at the re-kick's rate
 * instead of the fetch's — turning a bounded-memory feature into a bounded-THROUGHPUT one
 * (a multi-hour deep restore becomes multi-day).
 *
 * The scan's ceiling is MAX_CFILTERS_RESULTS heights per KeepAlive tick, and the tick
 * period is a Kotlin-side literal (SyncService.kt, `delay(10_000L)`) that C cannot see —
 * hence the 10 below. CAVEAT, stated rather than hidden: this assertion pins the C half
 * only. Shortening the Kotlin tick raises the scan's heights/s ceiling and TIGHTENS this
 * floor without this assertion noticing. It is a one-directional guard, not a complete one. */
CF_STATIC_ASSERT(CF_CONVOY_WINDOW >= CF_CONVOY_HDR_REKICK_BASE_SECS * (MAX_CFILTERS_RESULTS / 10u),
               "CF_CONVOY_WINDOW must hold at least one re-kick interval's worth of scan supply "
               "(REKICK_BASE_SECS x MAX_CFILTERS_RESULTS per 10s tick), else the convoy descends "
               "at the re-kick's rate instead of the fetch's");

/* --- re-kick backoff: ceiling vs base ---
 * BREAKS: with MAX < BASE the first escalation clamps the interval down, so
 * re-kicks fire faster than BASE forever. Each premature getheaders can queue a
 * duplicate 20,000-header response (~1.62 MB wire, ~4.4 MB resident) while the
 * prior response is still in flight, exactly on slow mobile links. */
CF_STATIC_ASSERT(CF_CONVOY_HDR_REKICK_MAX_SECS >= CF_CONVOY_HDR_REKICK_BASE_SECS,
               "the re-kick backoff CEILING must not sit below its BASE, else the first "
               "escalation clamps the interval DOWN and re-kicks fire faster than BASE forever");

/* --- retention margin vs the convoy window ---
 * The ideal resident span is W + MARGIN. One already-requested DigiByte headers
 * response can extend the header frontier by MAX_HEADERS_RESULTS after an open
 * verdict, so the hard persisted/resident requirement is W + MAX_HEADERS_RESULTS
 * + MARGIN. MARGIN must remain the small correction term; otherwise tuning W no
 * longer controls either footprint or prevBlock walk depth. */
CF_STATIC_ASSERT(CLEAR_MEM_CF_RETENTION_MARGIN < CF_CONVOY_WINDOW,
               "CLEAR_MEM_CF_RETENTION_MARGIN must stay the small correction term under "
               "CF_CONVOY_WINDOW, else the resident-header footprint and the prevBlock walk "
               "depth are set by the retention margin and both paced-convoy guarantees are "
               "governed by a constant sized for neither");

/* --- B2 re-arm budget vs the field that carries it ---
 * BREAKS: BRCFOutstanding.rearmCycles / BRCFScanLedger.gaveUpRearmCycles[] are uint8_t and
 * SATURATE at 0xFF (BRCFScanLedger.c, `if (e->rearmCycles < 0xFFu) e->rearmCycles++`). The
 * valve abandons only when `rearmCycles >= CF_CONVOY_REARM_MAX`, so a budget the field
 * cannot represent is never reached: the valve re-arms the pinning hole forever and NEVER
 * abandons, which is the permanent convoy wedge the valve exists to prevent. Same shape as
 * the CF_REREQ_MAX_ATTEMPTS/uint8_t relation in BRCFScanLedger.h — a constant outgrowing the
 * field width, which is how F4's ceiling defect would come back. */
CF_STATIC_ASSERT(CF_CONVOY_REARM_MAX <= 255,
               "CF_CONVOY_REARM_MAX must fit the uint8_t rearmCycles counters (which saturate at "
               "0xFF), else the B2 valve's abandon threshold is unreachable and it re-arms the "
               "pinning hole forever");

/* --- filter buffer budget vs a WIRE-LEGAL filter ---
 * BREAKS at <= BR_GCS_MAX_ENCODED_SIZE: BRPeer.c's cfilter parser accepts any encoded filter
 * up to BR_GCS_MAX_ENCODED_SIZE, but BRCFScanLedgerBufferFilter refuses outright
 * (`if (len > CF_FILTER_BUFFER_MAX_BYTES) return 0`) anything bigger than the whole budget.
 * A wire-legal filter we already received and validated could then not be buffered at all,
 * so the header-race fast path silently stops covering the largest filters and those heights
 * can only heal through the slower re-request schedule.
 * BREAKS at <= 2x: the insert-path eviction loop is `while (bufferedBytes + len >= MAX_BYTES
 * && filterBufCount > 0)`, so with room for only one maximal filter every insert evicts the
 * previous one — two concurrently header-raced large filters thrash instead of both waiting
 * for their headers. 2x is the honest minimum for the buffer to be a buffer. */
CF_STATIC_ASSERT(CF_FILTER_BUFFER_MAX_BYTES > 2u * BR_GCS_MAX_ENCODED_SIZE,
               "the filter buffer must hold at least two wire-legal (BR_GCS_MAX_ENCODED_SIZE) "
               "filters, else BufferFilter refuses the largest legal filters outright / evicts "
               "the previous one on every insert");

/* Readability constants */
#define ADD_TO_SAVED_BLOCKS 0
#define REPLACE_SAVED_BLOCKS 1

// BIP 158 sync mode. Controls which peer protocols the manager uses to find
// wallet-relevant transactions. Set via BRPeerManagerSetSyncMode before
// BRPeerManagerConnect; changes after connect take effect on the next sync.
typedef enum {
    BR_SYNC_MODE_BLOOM_ONLY = 0,            // legacy BIP 37 SPV (default)
    BR_SYNC_MODE_COMPACT_FILTERS_ONLY = 1,  // BIP 157/158 only
    BR_SYNC_MODE_BOTH = 2,                  // both paths in parallel
} BRSyncMode;

typedef struct BRPeerManagerStruct BRPeerManager;

// returns a newly allocated BRPeerManager struct that must be freed by calling BRPeerManagerFree()
BRPeerManager* BRPeerManagerNew(const BRChainParams* params, BRWallet* wallet, uint32_t earliestKeyTime,
                                BRMerkleBlock* blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount);

// Extension of the above. Accepts a custom initial block
BRPeerManager* BRPeerManagerNewEx(const BRChainParams* params, BRWallet* wallet, uint32_t earliestKeyTime,
                                  BRMerkleBlock* blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount, BRMerkleBlock* startSyncFrom);
    
// not thread-safe, set callbacks once before calling BRPeerManagerConnect()
// info is a void pointer that will be passed along with each callback call
// void syncStarted(void *) - called when blockchain syncing starts
// void syncStopped(void *, int) - called when blockchain syncing stops, error is an errno.h code
// void txStatusUpdate(void *) - called when transaction status may have changed such as when a new block arrives
// void saveBlocks(void *, int, const uint8_t *bytes, size_t len) - called when blocks should be saved to the
//   persistent store. The core serializes the blocks UNDER its lock and hands the immutable `bytes` buffer (NOT
//   live block pointers), so the callback can do a slow JNI upcall without racing a concurrent reorg free.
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
                               void (*threadCleanup)(void *info));

// specifies a single fixed peer to use when connecting to the bitcoin network
// set address to UINT128_ZERO to revert to default behavior
void BRPeerManagerSetFixedPeer(BRPeerManager *manager, UInt128 address, uint16_t port);

// dynamically set the target peer connection count (full while catching up, fewer once synced);
// reducing gently disconnects the excess (never the download peer or the pinned own-node)
void BRPeerManagerSetMaxConnectCount(BRPeerManager *manager, size_t count);

// add a peer to the live candidate pool the manager picks from on the next
// BRPeerManagerConnect cycle. Idempotent — if the address+port pair is already
// present, this is a no-op. Returns 1 if the peer was newly added, 0 if it was
// already known or the list is full and keeps it out: the list never holds more
// than BR_PEER_LIST_MAX_PEERS, and at the limit a new peer replaces the oldest
// one that is neither pinned nor a canon address on the standard port, when that
// one is older than it (BRPeerListCap.h). Use this to feed runtime-discovered peers (e.g. from a seeder
// API) into a manager that's already been built — passing them through the
// init-time savedPeers blob only works once and is lost on next connect cycle.
int BRPeerManagerAddPeer(BRPeerManager *manager, UInt128 address, uint16_t port,
                          uint64_t services);

// sets a custom start block
void BRPeerManagerSetStartBlock(BRPeerManager* manager, BRMerkleBlock* start);
    
// current connect status
BRPeerStatus BRPeerManagerConnectStatus(BRPeerManager *manager);

// Own-node first-class pairing. Pin a user-paired node (addr:port) as a reserved,
// never-churn-evicted compact-filter peer that BRPeerManagerConnect always dials
// first. exclusive != 0 makes the dialer contact ONLY the pinned node. These take
// manager->lock internally; call them from the JNI layer (which holds PEER_GUARD).
void BRPeerManagerSetPinnedPeer(BRPeerManager *manager, UInt128 addr, uint16_t port, int exclusive);

// Clear any pinned own-node, reverting to normal dial/eviction behavior (unless only the pinned node is
// allowed, below: that intent stays, and nobody is dialled).
void BRPeerManagerClearPinnedPeer(BRPeerManager *manager);

// Say whether the pinned node is the ONLY peer this wallet may use (OWN-NODE-EXCLUSIVE-UNRESOLVED). Separate
// from the pin on purpose: while only != 0 the manager dials the pinned peer and no other, does no DNS
// discovery, and with no pin (the node's address is not known yet) dials nobody. Set and clear the pin as
// the address comes and goes; neither changes this. Turning it on, or moving the pin while it is on, hangs
// up on every other peer. Off (the default) leaves the exclusive flag of BRPeerManagerSetPinnedPeer as the
// only rule, as before this function existed. Say it before the first BRPeerManagerConnect of a manager.
// Takes manager->lock.
void BRPeerManagerSetPinnedOnly(BRPeerManager *manager, int only);

// Compact-filter status of the peer at addr:port, for the own-node connectivity UI:
// one of BR_CF_PEER_{UNKNOWN,CONNECTING,CONNECTED_NOT_SERVING,SERVING} (see
// BRPeerCFStatus.h). SERVING means it has answered a cfheaders/cfilter this session and no
// request of ours to it has stalled since (OWNNODE-LIVE: a stalled request reads not-serving).
int BRPeerManagerCompactFilterPeerStatus(BRPeerManager *manager, UInt128 addr, uint16_t port);

// connect to bitcoin peer-to-peer network (also call this whenever networkIsReachable() status changes)
void BRPeerManagerConnect(BRPeerManager *manager);

// disconnect from bitcoin peer-to-peer network (may cause syncStopped() or savePeers() callbacks to fire; NOT
// saveBlocks() — in this codebase saveBlocks fires only from _peerRelayedBlock, never from a disconnect)
// Returns 1 when every peer/dns thread had exited, 0 when the bounded wait (PEER_DISCONNECT_WAIT_SECS)
// gave up with threads still running. A 0 here means BRPeerManagerFree() will defer (see below).
int BRPeerManagerDisconnect(BRPeerManager *manager);

// send a keepalive ping to every connected peer so idle CF filter-peer connections don't get
// dropped by the remote node / NAT inactivity timeout (call periodically, e.g. every ~10-20s)
void BRPeerManagerKeepAlive(BRPeerManager *manager);

// How long the peer-manager lock has been held RIGHT NOW, in milliseconds (0 if free), plus the
// function and line that acquired it. Takes NO lock and does not dereference the manager — it
// reads file-static atomics — precisely so a thread BLOCKED on that lock, or a JNI caller whose
// PEER_GUARD is itself stuck behind it, can still report WHO is holding it.
//
// Exists because the release-time profiler ([CF-SLOW]) is blind to the case that actually matters:
// a lock that is NEVER RELEASED prints nothing at all. Measured on a Note 8 across three separate
// runs — holds of 40+ minutes, one thread burning CPU, 93 of 103 threads queued behind it, and not
// a single [CF-SLOW] line, because the hold never ended.
double BRPeerManagerLockHeldMs(const char **outFn, int *outLine);

// rescans blocks and transactions after earliestKeyTime (a new random download peer is also selected due to the
// possibility that a malicious node might lie by omitting transactions that match the bloom filter)
void BRPeerManagerRescan(BRPeerManager *manager);

// the (unverified) best block height reported by connected peers
uint32_t BRPeerManagerEstimatedBlockHeight(BRPeerManager *manager);

// current proof-of-work verified best block height
uint32_t BRPeerManagerLastBlockHeight(BRPeerManager *manager);

// 1 if a confirmation a server reports at `height` may be taken: the height is on the wallet's chain at or below its
// tip and that block is confirmable (its header judged, or pinned by a checkpoint at or below the tip). 0 otherwise:
// the transaction stays unconfirmed. Never takes the server's word for a height the wallet cannot vouch for.
int BRPeerManagerHeightConfirmable(BRPeerManager *manager, uint32_t height);

typedef enum {
    BR_SERVER_HEIGHT_REFUSED = 0,     // the wallet's chain does not vouch for the height: nothing changes
    BR_SERVER_HEIGHT_RECHECKING = 1,  // the block is re-checked over P2P (or will be, next call); the tx stays pending
    BR_SERVER_HEIGHT_TAKEN = 2,       // never returned since 4.1.3 (kept for the value): was "confirmed there, unproven"
    BR_SERVER_HEIGHT_UNPROVABLE = 3,  // nothing the wallet holds can check the height (below every held header, or below
                                      // the filter chain's start): nothing changes; a scan from that height is the proof
} BRServerHeightResult;

// Apply a confirmation height a server reported for the wallet's pending tx `txHash`. A server's height is never the
// proof where the wallet can check: see BRServerHeightResult.
BRServerHeightResult BRPeerManagerApplyServerHeight(BRPeerManager *manager, UInt256 txHash, uint32_t height,
                                                    uint32_t timestamp);

// current proof-of-work verified best block timestamp (time interval since unix epoch)
uint32_t BRPeerManagerLastBlockTimestamp(BRPeerManager *manager);

// The best block's height and hash, read together under the manager's lock (the replay harness's
// snapshot, replay/BRReplay.h, compares both). Returns the height; *hash gets the hash, or zero with no
// block yet. hash may be NULL.
uint32_t BRPeerManagerLastBlockInfo(BRPeerManager *manager, UInt256 *hash);

// current network sync progress from 0 to 1
// startHeight is the block height of the most recent fully completed sync
double BRPeerManagerSyncProgress(BRPeerManager *manager, uint32_t startHeight);

// The number of peers that are not disconnected: handshaken peers AND peers that are still dialling
// or mid-handshake. It answers "is anything in flight?", so it is the count for a recovery decision
// (zero means no socket is open or opening). It is NOT a count to show: use
// BRPeerManagerHandshakedPeerCount for that. Lock-free (a cached mirror).
size_t BRPeerManagerPeerCount(BRPeerManager *manager);

// PEER-COUNT-HANDSHAKED. The number of peers whose version/verack handshake has completed
// (BRPeerStatusConnected). A peer that is still connecting is never counted. This is the count a
// screen shows as "N peers": always <= BRPeerManagerPeerCount. Lock-free (a cached mirror, refreshed
// under the manager lock when a peer completes its handshake or disconnects).
size_t BRPeerManagerHandshakedPeerCount(BRPeerManager *manager);

// description of the peer most recently used to sync blockchain data
const char *BRPeerManagerDownloadPeerName(BRPeerManager *manager);

// Publishes tx to the network. The manager takes ownership of tx: do not call BRTransactionFree()
// on it afterward. tx may have been registered with the wallet BEFORE this call (it is then the
// wallet's record; the manager never releases it) but must not be registered afterwards — a
// consumer that keeps its own record registers first, or registers an independent copy.
//
// callback is answered EXACTLY ONCE, never under the manager lock, with:
//   0          a peer relayed or requested the transaction, or a block confirmed it
//   EINVAL     not signed; judged invalid by the wallet when a peer asked for it; or a peer
//              rejected it as invalid / non-standard / dust while no other peer had relayed it
//   ENOTCONN   not connected, a disconnect cancelled it, or the manager was freed while pending
//   ETIMEDOUT  no peer echoed it back before the publish timeout
//   ECANCELED  the wallet removed the transaction (BRPeerManagerRemoveTransaction) while pending
//   EALREADY   a publish of a transaction whose earlier publish is still pending is answered at
//              once with EALREADY; the earlier publish's callback carries the verdict
//   BR_SEND_GATE_EPUBLISH  the wallet's send gate keeps it off the network (BRSendGate.h): it spends a
//              wallet coin and the wallet does not hold it as valid, or the wallet does not hold it and
//              its history is not complete. Answered at once, on the caller's thread; the transaction is
//              not listed and not announced, and it is released. Register a send with
//              BRWalletRegisterOwnSend first and publish only on a verdict that is not GATE_CLOSED.
//              The gate is enforced from the wallet's creation (TX-CORE-4). BRPublishOutcomeOf maps it to
//              BRPublishKindGateRefused: nothing was sent, and it is never retried by itself.
// The callback may be invoked from a peer thread, from the caller's own thread (synchronous
// failures and EALREADY), and from whichever thread frees the manager.
//
// A transaction the wallet judges invalid when a peer asks for it (a confirmed conflict spends one of
// its inputs) is not served, even when the wallet still holds a record of it: the entry is dropped
// and the publish answered EINVAL. The publish-time timestamp is written only on an object the
// manager took as its own distinct copy; an object the wallet already holds keeps the timestamp its
// owner gave it.
void BRPeerManagerPublishTx(BRPeerManager *manager, BRTransaction *tx, void *info,
                            void (*callback)(void *info, int error));

// Removes a transaction (and any dependants) from the wallet and keeps the publish list in
// agreement with it: every entry whose hash the wallet held before the removal and does not hold
// after it — the removed transaction and the dependants released with it — leaves the list, and a
// publish still pending on it is answered ECANCELED once (after the lock is released). The manager's
// own distinct copy of such a send is released here (nothing else holds it; it will not be announced
// or served again); a wallet-owned entry's object was the wallet's release. An entry for a hash the
// wallet never held is untouched. This is the one path a wallet-side removal takes; the manager's
// own unrelayed-transaction cleanup keeps the list in agreement the same way.
//
// The wallet's own balanceChanged / txDeleted callbacks fire from here with the manager lock still
// held, so a consumer must not call back into a BRPeerManager* function from them.
void BRPeerManagerRemoveTransaction(BRPeerManager *manager, UInt256 txHash);

// CANCEL-SEND ("Cancel this send", BRCancelSend.h): the ONE entry that cancels the wallet's unconfirmed send
// txHash. It takes no transaction, input, output or address: it builds the cancel itself from the plain
// inputs of that send, paid to one fresh change address of this wallet, and signs it with keys derived from
// `seed`. It is the only signer outside the spend guard (BRSpendGate.h), and it does not ask the send gate.
//
// approvedFee, approvedAmount and approvedLater (the txids of the sends built on txHash, which are cancelled
// with it) are what the user was shown (BRWalletCancelPlan): a cancel that would cost or return anything
// else, or take a different set of later sends with it, is refused (BR_CANCEL_NOT_APPROVED). `platform` carries the coin reservation to use, the platform's word
// that asset detection completed, and an optional txid callback (BRCancelSend.h).
//
// Inside the one call:
//   1-2  check and build, under the wallet lock;
//   3    sign, outside both locks;
//   4    claim the signed cancel's inputs in the caller's coin reservation, for the signed cancel's txid;
//   5    in one hold of this manager's lock and, inside it, one hold of the wallet lock: every check again on
//        the signed transaction, then the send and everything built on it leave the wallet and the cancel
//        goes in; then every publish-list entry the wallet held before and does not hold now is dropped (a
//        publish still pending on one is answered ECANCELED, once, after the unlock), and the relay, reject
//        and request records of each removed txid are dropped;
//   6    release the claim; then, with both locks released and by txid only: the wallet's txDeleted for each
//        removed transaction, platform->cancelAdded, the wallet's balanceChanged. The wallet's txAdded is not
//        called.
//
// BR_CANCEL_OK: *cancelOut is a copy of the signed cancel that the caller owns (to save, then to publish with
// BRPeerManagerPublishTx); the wallet holds its own record of it, valid and without a height, and holds
// neither the send nor anything built on it; when removedOut is given, *removedOut lists the txids that left
// the wallet (malloc'd, the caller's to free; the later sends first, txHash last). Any other answer: *cancelOut
// and *removedOut are NULL, the wallet and the publish
// list are as they were, nothing signed is left, and the claim is released.
//
// manager == NULL (no peer manager is paired with the wallet) is refused with BR_CANCEL_NO_MANAGER.
//
// THE PLATFORM'S PART, which the core cannot do for it:
//   - for the length of the call no other platform thread registers or removes a wallet transaction (the
//     wallet's txAdded is delivered outside both of the core's locks; Android holds PEER_GUARD);
//   - it never hands a publish entry an object the wallet holds: it registers through BRWalletRegisterOwnSend
//     and publishes the object it kept.
BRCancelSendResult BRPeerManagerCancelSend(BRPeerManager *manager, UInt256 txHash, uint64_t approvedFee,
                                           uint64_t approvedAmount, const UInt256 approvedLater[],
                                           size_t approvedLaterCount, const void *seed, size_t seedLen,
                                           const BRCancelSendPlatform *platform, BRTransaction **cancelOut,
                                           UInt256 **removedOut, size_t *removedCountOut);

// number of connected peers that have relayed the given unconfirmed transaction
size_t BRPeerManagerRelayCount(BRPeerManager *manager, UInt256 txHash);

// 1 when the network has refused the transaction on evidence no single peer can supply: peers in at
// least two network groups (an IPv4 address's /16, any other address's /32) rejected it as invalid,
// non-standard or dust, and no peer has relayed, announced or asked for it in this manager's life.
// 0 otherwise -- after one peer's rejection, however often repeated, and whenever a peer has had the
// transaction, even if that peer has since disconnected, answered notfound or rejected it: the relay
// evidence is kept until the transaction confirms or is removed. A reject message is one peer's word:
// the peer's own rejection is recorded, never a verdict on the transaction's behalf.
int BRPeerManagerTxRefusedByNetwork(BRPeerManager *manager, UInt256 txHash);

// Enable/disable Dandelion stem submission (default on). Thread-safe.
void BRPeerManagerSetDandelionEnabled(BRPeerManager *manager, int enabled);

// Register a peer address as Dandelion-capable (sourced from the seeder + the
// priority peer; there is no service bit to read). Idempotent, thread-safe.
void BRPeerManagerAddDandelionPeer(BRPeerManager *manager, UInt128 address);

// 1 if Dandelion is enabled AND a connected peer is Dandelion-capable.
int BRPeerManagerHasDandelionPeer(BRPeerManager *manager);

// Stem-submit a signed tx to ONE Dandelion-capable peer: the entry is marked as stemming and
// announced to that peer only; while it is, a getdata is answered as a Dandelion transaction
// (the type is stamped on the served copy, never on the object handed here). Returns 1 if
// stemmed, 0 if no capable peer was available (the caller then falls back to
// BRPeerManagerPublishTx for a normal flood; the manager took nothing). When it returns 1 the
// manager owns tx — do not BRTransactionFree(tx) after — and callback follows the same
// exactly-once contract as BRPeerManagerPublishTx (EALREADY if an earlier publish is pending).
// A transaction the wallet's send gate keeps off the network is answered BR_SEND_GATE_EPUBLISH and
// this returns 1 (taken and released): the caller must NOT fall back to a flood for it.
int BRPeerManagerStemPublishTx(BRPeerManager *manager, BRTransaction *tx, void *info,
                               void (*callback)(void *info, int error));

// Re-broadcast (flood) a previously stem-submitted tx to all connected peers, ending its stem
// phase: from here a getdata is answered as an ordinary transaction. Idempotent; no-op if the
// tx isn't in the publish list.
void BRPeerManagerFluffTx(BRPeerManager *manager, UInt256 txHash);

// ----------- BIP 158 compact-filter sync (opt-in) -----------
//
// The functions below are inert until BRPeerManagerSetSyncMode is called with
// a mode other than BR_SYNC_MODE_BLOOM_ONLY. With BLOOM_ONLY (the default)
// the manager behaves exactly as before.
//
// Lifecycle for a filter-sync-enabled wallet:
//   1) BRPeerManagerSetSyncMode(manager, BR_SYNC_MODE_COMPACT_FILTERS_ONLY)
//   2) Either pass a previously persisted chain via SetCompactFilterChain
//      (deserialize from SharedPreferences) or skip — the manager will lazily
//      create one anchored at startHeight=0 / UINT256_ZERO on the first
//      cfheaders batch.
//   3) Register saveFilterHeaders so the manager can persist progress every
//      time it successfully extends the chain.
//   4) BRPeerManagerConnect — peers advertising NODE_COMPACT_FILTERS will be
//      driven to send cfheaders/cfheaders/cfcheckpt; the chain accumulator
//      validates continuity and the manager misbehavin's any peer whose
//      batch breaks the chain.

// Set the sync mode. Must be called before BRPeerManagerConnect, or before
// the next BRPeerManagerRescan. No-op if the same mode is already set.
void BRPeerManagerSetSyncMode(BRPeerManager *manager, BRSyncMode mode);

BRSyncMode BRPeerManagerGetSyncMode(BRPeerManager *manager);

// Current compact-filter chain tip height (0 if no chain yet). Used by
// the watchdog to detect "filter peers connected but not making progress."
uint32_t BRPeerManagerCFChainTipHeight(BRPeerManager *manager);

// Second-source corroboration of the filter-header chain, observe-only readouts
// (lock-free). CorroboratedThrough: the highest 1000-multiple above the top
// compiled checkpoint at which a filter peer OTHER than the current cfheaders
// source returned the same filter header we hold (0 = none yet this session).
// CheckptDisagreeCount: cfcheckpt replies this session that disagreed with our
// chain at some height. Neither value drives any decision in the manager.
uint32_t BRPeerManagerCFCorroboratedThrough(BRPeerManager *manager);
uint32_t BRPeerManagerCFCheckptDisagreeCount(BRPeerManager *manager);

// Re-anchor the compact-filter chain at the block floor when cfTip is stuck
// below the downloaded chain (legacy deficit). Returns 1 if re-anchored.
int BRPeerManagerReanchorCompactFilterChainAtFloor(BRPeerManager *manager);

#ifdef WALLET_DEBUG_HOOKS
// Debug builds only (no release build defines it): replace the filter-header chain as if `hosts` hosts disagreed with
// it, for a device test of what a rebuild scans and stores again.
#ifdef NDEBUG
#error "WALLET_DEBUG_HOOKS in a release build"
#endif
void BRPeerManagerDebugReplaceFilterChain(BRPeerManager *manager, uint8_t hosts);
#endif


// Proactively re-issue a full-locator getheaders to all connected peers to un-stick
// a frozen block-header tip (all other getheaders senders are reactive). Called by
// the Kotlin tip-stall watchdog. Returns the peer count the request was sent to.
int BRPeerManagerRerequestHeadersFromTip(BRPeerManager *manager);

// Provide a previously persisted filter-header chain. The manager takes
// ownership of the chain pointer; do not free it. Passing NULL clears any
// existing chain. Must be called before BRPeerManagerConnect.
void BRPeerManagerSetCompactFilterChain(BRPeerManager *manager,
                                         BRCompactFilterChain *chain);

// Borrowed pointer into the manager's chain (do NOT free). NULL when sync
// mode is BLOOM_ONLY or no batches have been received yet.
const BRCompactFilterChain *BRPeerManagerGetCompactFilterChain(BRPeerManager *manager);

// Persistence hook. Called from inside the manager lock after every
// successful BRCompactFilterChainAppend, with the chain pointer that was
// updated. The callback may serialize it via BRCompactFilterChainSerialize.
// Pass NULL to clear.
void BRPeerManagerSetSaveFilterHeaders(BRPeerManager *manager, void *info,
                                       void (*saveFilterHeaders)(void *info,
                                                                  const BRCompactFilterChain *chain));

// ---- CF scan-completeness ledger (Phase 1: observe-only) -------------------
// Per-height BIP157/158 scan-completeness bookkeeping. The manager owns one
// ledger, populated under manager->lock by the CF request/eval/drop paths. In
// Phase 1 these accessors are read-only reporting for the UI/JNI; nothing here
// alters sync behavior. Each takes manager->lock for the duration of the call.

// Snapshot the ledger's scalar counts. Any out-pointer may be NULL to skip it.
void BRPeerManagerCFLedgerCounts(BRPeerManager *manager, uint32_t *scannedThrough, uint32_t *outstanding,
                                 uint32_t *gaveUp, uint32_t *pending);

// Coalesce the outstanding + gaveUp heights into ascending [start..end] ranges.
// Writes up to `cap` ranges into outStarts/outEnds; returns the number written.
size_t BRPeerManagerCFLedgerHoleRanges(BRPeerManager *manager, uint32_t *outStarts, uint32_t *outEnds, size_t cap);

// Serialize the ledger into buf. Returns the byte count the blob needs; writes it
// iff buflen is large enough (call with buf NULL / buflen 0 to size first).
size_t BRPeerManagerCFLedgerSerialize(BRPeerManager *manager, uint8_t *buf, size_t buflen);

// Restore a ledger blob produced by BRPeerManagerCFLedgerSerialize. Returns 1 on
// success, 0 on a garbled/short blob (ledger left empty for the caller to rebuild).
int BRPeerManagerCFLedgerRestore(BRPeerManager *manager, const uint8_t *buf, size_t buflen);

// Persistence hook. Called from inside the manager lock after each successful
// cfheaders extend, with the serialized ledger blob. Pass NULL to clear.
void BRPeerManagerSetSaveCFLedger(BRPeerManager *manager, void *info,
                                  void (*callback)(void *info, const uint8_t *bytes, size_t len));

// ---- CF scan-frontier + abandonment accessors (paced-convoy fetch, Task 1) -
// Read-only wrappers around the ledger's CF-retention scan-floor API (see
// BRCFScanLedger.h "CF-retention scan-floor (Task 1)"). Each takes
// manager->lock for the duration of the call, same as the Phase 1 accessors
// above. The paced-convoy fetch gate/driver's fetch frontier is
// LowestNeededHeight, NOT scannedThrough — LowestNeededHeight folds in the
// hard abandonedBelow floor, scannedThrough alone does not.

// Lowest height the CF scan still needs a header retained for:
// max(scannedThrough+1, abandonedBelow). O(1).
uint32_t BRPeerManagerLowestNeededHeight(BRPeerManager *manager);

// The retention hard-floor watermark: heights below this have been
// permanently abandoned (too deep to retain) and are never re-requested.
// MONOTONIC (only ever advances).
uint32_t BRPeerManagerAbandonedBelow(BRPeerManager *manager);

/* The scan ledger's start height. scannedThrough is contiguous FROM this, so a caller can
   only conclude a range was evaluated when start <= that range. */
uint32_t BRPeerManagerScanLedgerStart(BRPeerManager *manager);

/* Retire as much of an abandoned band as the RESIDENT block headers can currently
   support; returns the number of heights retired (0 if none). Safe to call at any time:
   with no extra headers it retires nothing. Enforces the header-first ordering that
   BRCFScanLedgerRetireAbandonedTo documents but cannot check — the ledger has no view of
   the block set, this does. */
uint32_t BRPeerManagerRetireAbandonedBand(BRPeerManager *manager);

/* One step of the abandoned-band backfill: retire whatever the resident headers already
   allow, then ask one connected peer for the next stretch of headers under the band.
   Returns the heights retired by THIS call.

   Safe on any tick and safe to call forever — it re-derives everything from the ledger and
   the block set, so a missed tick, a dropped peer or a process restart costs time, never
   correctness. Does nothing when there is no band or no connected peer, and requests nothing
   for a band at or below the scan ledger's start (CF-ABANDONED-AT-START): that band lies below
   anything this ledger scans, so no header can retire it; only a rescan clears it.

   Retirement only RE-OPENS scanning: it lowers abandonedBelow, never below the ledger's start,
   so abandonedBelow never returns to 0 through this path. Both the app's poll (WalletViewModel)
   and BRCFAbandonmentPoll clear the history-gap banner only on abandonedBelow == 0, so a retired
   band never clears the banner; only a rescan (a re-Init below the band) does. */
uint32_t BRPeerManagerBackfillAbandonedBandStep(BRPeerManager *manager);

// SPAN below the watermark: heights in [start .. abandonedBelow-1], i.e.
// max(abandonedBelow - start, 0).
//
// NOT the number of heights abandoned, and NOT usable as a diagnostic:
//   * it OVER-reports — the span includes heights that were legitimately scanned, so a
//     wallet that abandoned one deep height reads as its entire scanned history (which
//     is why the banner renders a RANGE and never a count; see abandonedBandMessage and
//     AbandonedBandBannerTextTest.neverRendersACount);
//   * it UNDER-reports to ZERO right after the largest abandonment event in the system —
//     the cfheaders floor snap calls BRCFScanLedgerInit(&cfLedger, floor) BEFORE
//     surfacing, and Init resets `start` to that same floor, so abandonedBelow == start.
// Use BRPeerManagerAbandonedHeightsTotal for "how much history did this wallet write
// off". This accessor is kept as-is: its span semantics are pinned by the drive KAT and
// no consumer is harmed by it (the UI deliberately does not render it).
size_t BRPeerManagerAbandonedCount(BRPeerManager *manager);

// TOTAL heights actually written off by this manager, summed over every surfacing event
// from the count the ledger itself reports as dropped. Survives the three mid-session
// ledger re-Inits (floor snap :3220, chain re-anchor :6088, arming clamp :6514) because
// it lives on the manager; resets only with a genuinely new manager (fresh wallet / wipe
// / rescan), which is exactly when it should.
//
// This is the number to trust when judging whether a retention change actually reduced
// abandonment. Also emitted per event as `totalAbandoned=` on the ABANDONED WARN, so a
// logcat capture is self-sufficient without replaying a whole session.
size_t BRPeerManagerAbandonedHeightsTotal(BRPeerManager *manager);

// ---- Retry recovery / watchdog ordering (paced convoy) -------------------

// DISCONNECT LEDGER summary (see the long note on BRPeerCloseCause in BRPeer.h). Writes a
// human-readable histogram of who closed each peer connection into buf — cause counts, the
// local-rule tag counts, and how many closes were short-lived. This is the readout that
// decides whether peer churn is inflicted ON us (PEER_FIN dominant, short lifetimes =
// eviction off saturated nodes) or BY us (LOCAL_* dominant = our own deadlines firing).
// Takes manager->lock.
void BRPeerManagerCloseLedgerSummary(BRPeerManager *manager, char *buf, size_t bufLen);

// ---- B2 valve / watchdog ORDERING (paced-convoy fetch, Task 6, spec Part C) -
//
// Returns 1 while any unresolved hole pins the scan frontier, including its first
// request, parked state, and every re-armed retry cycle; returns 0 otherwise. Retry
// recovery has no finite abandonment budget: watchdogs must not delete or re-anchor
// the ledger while this signal is active.
//
// The pinning-hole predicate is the valve's own (the LOWEST hole of either kind —
// _cfLedgerAdvance caps scannedThrough at min(outstanding[0], gaveUp[0]) - 1), so a
// consumer can never defer to a valve decision that is not actually happening: a
// gaveUp height sitting ABOVE a still-outstanding hole does not pin the frontier,
// is not the valve's business, and reads 0 here.
//
// LOCKING: takes manager->lock, like every other public accessor here. Call it
// from the JNI layer OUTSIDE any lock — NEVER from in-lock code (KeepAlive,
// _peerRelayed*, _BRPeerManagerRequestNextCFHeaders); manager->lock is
// NON-recursive and in-lock callers must read BRCFScanLedgerLowestGaveUp directly.
uint32_t BRPeerManagerHasPendingAbandonment(BRPeerManager *manager);

// Request cfilters for the inclusive range [startHeight, stopHeight] from
// any filter-capable peer that is currently connected. Caps the range at
// MAX_CFILTERS_RESULTS; if the requested range is larger, only the first
// MAX_CFILTERS_RESULTS blocks are requested and the caller must call again
// with the remainder.
//
// Returns the number of blocks actually requested (0 if no eligible peer
// is connected, or both endpoints fall outside the in-memory block window).
size_t BRPeerManagerRequestCompactFilters(BRPeerManager *manager,
                                          uint32_t startHeight, uint32_t stopHeight);

// Enable automatic cfilter requesting. Once enabled, every successful
// cfheaders batch triggers a cfilter request for the new range capped at
// MAX_CFILTERS_RESULTS, starting from max(startHeight, lastRequested+1).
// "startHeight" should be the wallet's birth height (height of earliest
// block that could contain a wallet-relevant tx). Pass 0 to scan from
// genesis.
//
// SPV wallets only persist a window of block headers near the current
// tip, so passing a startHeight below that window would defer the first
// cfheaders batch forever (the driver can't produce a stopHash for an
// unknown block). The implementation snaps startHeight up to a height it
// can resolve, biased toward lastBlock. Use BRPeerManagerGetAutoFetchCFiltersStart
// to read back the value the manager actually committed to.
//
// Disable resets the auto-fetch cursor so the next Enable starts fresh.
void BRPeerManagerEnableAutoCompactFilterFetch(BRPeerManager *manager, uint32_t startHeight);
void BRPeerManagerDisableAutoCompactFilterFetch(BRPeerManager *manager);
uint32_t BRPeerManagerGetAutoFetchCFiltersStart(BRPeerManager *manager);

// Read back the current forward-fetch cursor (autoFetchCFiltersThrough). Mostly
// useful for before/after logging around BRPeerManagerSnapAutoFetchThroughToScanFrontier
// below.
uint32_t BRPeerManagerGetAutoFetchCFiltersThrough(BRPeerManager *manager);

// ---- Resume cursor reconciliation (paced-convoy fetch, Task 4, spec Part
// B1-resume) --------------------------------------------------------------
//
// On resume, the caller arms auto-fetch via BRPeerManagerEnableAutoCompactFilterFetch
// (autoFetchCFiltersThrough = birthHeight-1) BEFORE the persisted CF scan ledger
// is restored (BRPeerManagerCFLedgerRestore), which can set scannedThrough far
// above birthHeight. Left unreconciled, the very next forward-fetch tick
// re-requests from birthHeight (reqStart = autoFetchCFiltersThrough+1) --
// already-scanned history -- and BRCFScanLedgerRecordRequested re-inserts those
// heights as outstanding, dragging scannedThrough back down: the persisted scan
// progress is thrown away and the whole birth->tip descent restarts.
//
// Call this ONCE, immediately after restoring the ledger, to snap the cursor up
// to BRCFScanLedgerLowestNeededHeight - 1 (NOT LowestNeededHeight itself --
// reqStart is autoFetchCFiltersThrough+1, so snapping to LowestNeededHeight would
// make the next fetch start one height too high and silently skip it forever,
// the exact bug class this ledger subsystem exists to prevent). Folds in the
// ledger's abandonedBelow hard floor via LowestNeededHeight, so an abandoned
// prefix is never re-requested either. A no-op on a not-yet-armed ledger
// (LowestNeededHeight == 0).
//
// ⚠️ IT IS NO LONGER RAISE-ONLY (paced-convoy fix wave, C-1) — do not "restore"
// that. On a RESUME, BRPeerManagerEnableAutoCompactFilterFetch's resolvability
// clamp lands on the SAVED-BLOCKS TIP, because a resumed manager's in-memory chain
// is only the checkpoints plus the persisted
// [savedTip-(SAVE_BLOCK_COUNT-1) .. savedTip] run, so a deep birth height cannot
// resolve. (Fix wave R2 lowered that floor from the saved tip itself, where the old
// FORWARD chaining left it, to savedTip-299 — still ~a full convoy window above a
// resumed deep descent's frontier, so nothing here changes.) Both `autoFetchCFiltersStart` and the cursor therefore start
// ~CF_CONVOY_WINDOW ABOVE the restored scan frontier, and every forward-fetch site
// clamps reqStart UP to autoFetchCFiltersStart — so a raise-only snap could never
// pull them back down and the next forward request began at the clamped tip, which
// made _cfLedgerAdvance sail scannedThrough over ~CF_CONVOY_WINDOW never-requested
// heights with abandonedBelow still 0 (no WARN, no banner, wallet reports Synced).
// This function therefore now:
//   1. SURFACES any still-needed history below the in-memory block floor
//      (BRCFScanLedgerAbandonUnscannableBelow + WARN) — that band is unservable for
//      the whole session, so it becomes skipped-and-surfaced-and-recoverable
//      instead of silently skipped;
//   2. lowers autoFetchCFiltersStart to the frontier and clamps the cursor down to
//      cfLedger.requestedThrough (a cursor above what was actually requested is
//      what lets a non-contiguous RecordRequested sail), then raises it to
//      LowestNeededHeight - 1 as before.
//
// LOCKING: unlike the file-static _cfConvoy*/B1-driver helpers (which run INSIDE
// an already-locked BRPeerManagerKeepAlive pass and must NOT take the lock),
// this is a public entry point meant to be called from the JNI layer OUTSIDE any
// lock, so it takes manager->lock itself. Do NOT call it from any already-locked
// path -- manager->lock is NON-recursive.
void BRPeerManagerSnapAutoFetchThroughToScanFrontier(BRPeerManager *manager);

// ---- Runtime-readable convoy constants (spec Part C: "ideally runtime-readable")
//
// CF_CONVOY_WINDOW and CF_CONVOY_REARM_MAX are consumed on BOTH sides of the JNI
// boundary: the native gate/valve use them directly, and the Kotlin tip-stall +
// BIP158 watchdogs need them to decide "the header tip is frozen BY DESIGN"
// (isConvoyWindowFull) and "the valve still owns this stall" (isConvoySuppressed,
// bounded at CF_CONVOY_REARM_MAX + 1). Hand-mirroring them in Kotlin is a DRIFT
// TRAP with teeth, and the spec's own tuning signal tells the operator to raise
// CF_CONVOY_REARM_MAX here when an abandoned height later reconciles:
//   * REARM_MAX raised natively only -> Kotlin releases its suppression at 4 while
//     the valve is legitimately still working cycles 4..N, so the tip-stall
//     watchdog escalates INTO a productive valve and tier 2 recreates the manager;
//   * WINDOW lowered natively only -> Kotlin reads "window not full", drops the
//     tip-frozen conjunct, and arms tier 1/tier 2 during a HEALTHY paced descent.
// These accessors exist so Kotlin DERIVES both values at runtime and there is no
// second copy to drift. Pure constant readers: no manager, no lock, safe anywhere.
uint32_t BRPeerManagerConvoyWindow(void);
uint32_t BRPeerManagerConvoyRearmMax(void);

// ----------- end BIP 158 opt-in -----------

// frees memory allocated for manager (call BRPeerManagerDisconnect() first if connected)
// Persist / restore the re-dial penalty set across process restarts, so a cold start
// doesn't re-dial peers the last session already learned were behind. Deadlines are
// absolute: a blob whose windows have all lapsed restores nothing.
// Serialize returns bytes written (0 if bufLen is too small); Load returns entries restored.
size_t BRPeerManagerSerializePenalties(BRPeerManager *manager, uint8_t *buf, size_t bufLen);
size_t BRPeerManagerLoadPenalties(BRPeerManager *manager, const uint8_t *buf, size_t bufLen);

// Returns 1 if the manager was freed now. Returns 0 if peer/dns threads are still alive: the manager
// is then parked (no dials, no reconnects) and the LAST thread to exit frees it. The caller must drop
// its pointer either way -- after this call the manager is not the caller's to touch.
int BRPeerManagerFree(BRPeerManager *manager);
	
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

BRPeerManager* BPPeerManagerMainNetNewEx(BRWallet *wallet, uint32_t earliestKeyTime, BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount, BRMerkleBlock* startBlock);

BRPeerManager* BPPeerManagerTestNetNewEx(BRWallet *wallet, uint32_t earliestKeyTime, BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount, BRMerkleBlock* startBlock);
    
// function to create Peermanager under for the mainnet directly
BRPeerManager *BPPeerManagerMainNetNew(BRWallet *wallet, uint32_t earliestKeyTime,
									   BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount);

// function to create Peermanager under for the testnet directly
BRPeerManager *BPPeerManagerTestNetNew(BRWallet *wallet, uint32_t earliestKeyTime,
									   BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount);


#ifdef __cplusplus
}
#endif

#endif // BRPeerManager_h

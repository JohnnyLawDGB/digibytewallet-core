//
//  BRSendGate.h
//
//  The send gate (TX-QUEUE): no new send from this wallet starts while a send from this wallet has fewer than
//  BR_SEND_GATE_CONFIRMATIONS confirmations proven by the wallet's own sync, and none starts while the wallet's
//  history is not complete. This header carries the numbers, the count and the answer types; the rule itself is
//  one function in BRWallet.c, under the wallet lock (BRWalletSendGate, BRWalletSendGateForTx).
//
//  THE COUNT. A transaction with no height has 0 confirmations. One with a height has mark - height + 1, where
//  the MARK is the highest tip this wallet has verified on the chain it follows now (BRWalletVerifiedMark). It
//  rises with each verified tip and each height the wallet proves. It is LOWERED whenever blocks above a height
//  are given up: by a reorg, to the join height (BRWalletSetTxUnconfirmedAfter), and by the peer manager, to the
//  height it stands on, when it moves its tip back for a rescan, starts on a wallet object that already has a
//  mark, or adopts a fork whose join point it no longer holds (BRWalletLowerVerifiedMark). So a tip the wallet
//  once stood on, on a branch it has since left, never counts towards a confirmation. The price: after a rescan
//  a send confirmed above the new tip counts 0 until the HEADERS have climbed back past it (the mark follows the
//  header tip; it does not wait for the filter scan). A mark below the height counts 0: heights are unsigned and
//  the subtraction would wrap. A height a server reported (BRWalletUpdateTransactionsUnproven) counts 0 until
//  the wallet proves it.
//
//  WHAT CLOSES THE GATE. A transaction in the wallet's list that is valid, spends at least one of this wallet's
//  coins and has fewer than BR_SEND_GATE_CONFIRMATIONS confirmations. It is read from the wallet's own
//  transactions, so a send made on another device with the same phrase closes it once this wallet sees it. A
//  receive does not close it, and neither does a transaction the wallet holds as invalid.
//
//  WHAT MUST WAIT. A transaction that spends at least one of this wallet's coins and that the wallet does not
//  already hold. A transaction that spends none of them (a sweep of another phrase's coins) is not held back by
//  another send. While the history is not complete the wallet cannot tell whose coins a transaction spends, so
//  nothing it does not already hold may start.
//
//  WHERE IT IS ENFORCED (all three read the one rule):
//    G1  at the signer:        BRSignedSpendGate (BRSpendGate.h), through BRWalletSendGateSignerAllows
//    G2  at the registration:  BR_WALLET_REGISTER_OWN_SEND (BRWallet.h) -> BR_WALLET_REGISTER_GATE_CLOSED
//    G3  at the publish:       BRPeerManagerPublishTx / BRPeerManagerStemPublishTx answer BR_SEND_GATE_EPUBLISH,
//                              and the two peer handlers that can register a listed transaction
//
//  ENFORCED FROM CREATION (TX-CORE-4). A wallet object is created with "history complete" off and the gate
//  enforced: until the platform says the wallet's scan has reached the tip (BRWalletSetHistoryComplete), nothing
//  the wallet does not already hold may be signed through the signer gate, registered as an own send, or
//  published. A platform that never states the history therefore cannot send: the refusing side (design section
//  8.5, "an unwired platform finds the gate closed"). From core #105 until TX-CORE-4 the gate was inert until the
//  platform first stated the history, so that the core could be pinned before the wiring; that shape survives
//  only as the comparison arm SEND_GATE_RED_INERT_DEFAULT. `enforced` in the answer is 1 in a production build.
//
//  Host KAT: digibytewallet-android native/src/test/host/send_gate_kat/.
//  Comparison arms for that KAT only, never defined in a production build: SEND_GATE_RED_TWO_CONFIRMATIONS (two
//  confirmations open the gate), SEND_GATE_RED_NO_GUARD (the count is not guarded against a mark below the
//  height), SEND_GATE_RED_UNCONFIRMED_RULE (the 20 blocks are counted from the first sight only). The arms in
//  BRWallet.c, BRSpendGate.h and BRPeerManager.c are listed in BRWallet.c above _BRWalletSendGate.
//  Header-only, static inline; no lock, clock or I/O of its own.
//

#ifndef BRSendGate_h
#define BRSendGate_h

#include "BRInt.h"
#include "BRTransaction.h"   // TX_UNCONFIRMED
#include "BRPublishOutcome.h" // BR_SEND_GATE_EPUBLISH and the row that maps it (BRPublishKindGateRefused)
#include <errno.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// The owner's number: a send needs this many confirmations before the next one may start.
#ifdef SEND_GATE_RED_TWO_CONFIRMATIONS
#define BR_SEND_GATE_CONFIRMATIONS 2
#else
#define BR_SEND_GATE_CONFIRMATIONS 3
#endif

// "Not confirmed yet": a valid send with no height is in that state after this many blocks verified at the tip.
#define BR_SEND_GATE_UNCONFIRMED_BLOCKS 20

// BR_SEND_GATE_EPUBLISH, what BRPeerManagerPublishTx and BRPeerManagerStemPublishTx answer for a transaction the
// gate keeps off the network (G3), is defined in BRPublishOutcome.h beside the row that maps it to an action
// (BRPublishKindGateRefused). One definition, included above.

// Confirmations of a transaction at txHeight (TX_UNCONFIRMED: none) counted against the verified mark.
static inline uint32_t BRSendGateConfirmations(uint32_t txHeight, uint32_t mark)
{
    if (txHeight == TX_UNCONFIRMED) return 0;
#ifndef SEND_GATE_RED_NO_GUARD
    if (txHeight > TX_UNCONFIRMED) return 0;                 // not a height
    if (mark < txHeight) return 0;                           // unsigned: the subtraction below would wrap
    if (mark - txHeight == UINT32_MAX) return UINT32_MAX;    // and so would the + 1
#endif
    return mark - txHeight + 1;
}

// True when a transaction at txHeight has the confirmations the gate asks for.
static inline int BRSendGateSettled(uint32_t txHeight, uint32_t mark)
{
    return BRSendGateConfirmations(txHeight, mark) >= BR_SEND_GATE_CONFIRMATIONS;
}

// The "Not confirmed yet" rule. All of: the wallet is at the tip (the platform's one definition); the send is
// valid and has no height; and at least BR_SEND_GATE_UNCONFIRMED_BLOCKS blocks have been verified at the tip
// since the wallet first saw the send, or since it last reached the tip, whichever is LATER.
//   tipNow          the verified tip now
//   tipWhenSeen     the verified tip when this wallet first saw the send
//   tipWhenReached  the verified tip when this wallet last reached the tip
// The platform counts in blocks it verified in this process; a restart starts the count again.
static inline int BRSendGateNotConfirmedYet(int atTip, int valid, uint32_t txHeight, uint32_t tipNow,
                                            uint32_t tipWhenSeen, uint32_t tipWhenReached)
{
#ifdef SEND_GATE_RED_UNCONFIRMED_RULE
    uint32_t from = tipWhenSeen;
    (void)tipWhenReached;
#else
    uint32_t from = (tipWhenSeen > tipWhenReached) ? tipWhenSeen : tipWhenReached;
#endif

    if (! atTip || ! valid || txHeight != TX_UNCONFIRMED) return 0;
    if (tipNow < from) return 0;   // the tip moved back: no blocks counted
    return tipNow - from >= BR_SEND_GATE_UNCONFIRMED_BLOCKS;
}

// ---- the answers ---------------------------------------------------------------------------

typedef enum {
    BR_SEND_GATE_OPEN = 0,             // a send may start
    BR_SEND_GATE_WAITING,              // a send of this wallet has fewer than BR_SEND_GATE_CONFIRMATIONS
    BR_SEND_GATE_HISTORY_INCOMPLETE,   // the platform has not said this wallet's history is complete
} BRSendGateState;

// The gate for the wallet. When WAITING, txHash and confirmations name the send it waits for: the one with the
// fewest confirmations, and of several with the same count the latest in the wallet's order.
typedef struct {
    BRSendGateState state;
    UInt256 txHash;           // WAITING only; zero otherwise
    uint32_t confirmations;   // WAITING only; 0 otherwise
    int enforced;             // 1 in a production build: the gate is enforced from creation (see above)
} BRSendGateAnswer;

typedef enum {
    BR_SEND_GATE_TX_MAY_START = 0,          // not held back: the wallet already holds it as its own, or it
                                            // spends no coin of this wallet, or the gate is open
    BR_SEND_GATE_TX_WAIT,                   // it spends a wallet coin and the gate is WAITING
    BR_SEND_GATE_TX_HISTORY_INCOMPLETE,     // the wallet does not hold it and the history is not complete
} BRSendGateTxVerdict;

// The gate for one transaction.
typedef struct {
    int spendsWalletCoin;          // an input spends an output of a transaction the wallet holds, to its address
    int held;                      // the wallet holds a record of its hash as one of its own transactions
    int heldValid;                 // ...and does not hold it as invalid
    BRSendGateTxVerdict verdict;
    BRSendGateAnswer gate;         // the wallet's gate at the same moment (same hold of the wallet lock)
} BRSendGateTxAnswer;

#ifdef __cplusplus
}
#endif

#endif // BRSendGate_h

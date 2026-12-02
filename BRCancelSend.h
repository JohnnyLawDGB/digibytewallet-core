//
//  BRCancelSend.h
//
//  "Cancel this send" (TX-QUEUE, core part 3). The types of the cancel plan and of the one entry that
//  cancels, BRPeerManagerCancelSend (BRPeerManager.h).
//
//  A cancel is a payment from the wallet to itself that spends coins an unconfirmed send X of this wallet
//  spends. Only one of the two can confirm. The entry takes the txid of X and builds the cancel itself: it
//  takes no transaction, no input, no output and no address from its caller, so it can only ever sign "the
//  plain inputs of X, paid to one fresh change address of this wallet".
//
//  WHY IT HAS ITS OWN SIGNING ENTRY. X is still in the wallet when the cancel is signed, so every input of
//  the cancel is a coin the wallet holds as spent, and every other signer refuses exactly that
//  (BRSpendGuardInputsUnspent, BRSpendGate.h; BRWalletOutpointSelectable for a prepared send). Those guards
//  are unchanged. The cancel entry does not ask them and does not ask the send gate (BRSendGate.h): it
//  starts no new send, it replaces the one in flight, and the gate is then closed on the cancel.
//
//  WHICH INPUTS OF X QUALIFY (all of these; an input that cannot be classified does not qualify):
//    - the wallet holds the transaction that made the output, as one of its own, valid, at a height the
//      wallet proved, and (for a coin-generation output) mature;
//    - the output pays a derived address of this wallet with a script the signer spends, and is not empty;
//    - the output is not in the wallet's asset list (assetUtxos, which is not pruned of spends), is not an
//      outpoint the asset layer registered, and no asset instruction of its own transaction names it;
//    - the output is not a DigiDollar output and not held by the one-family rule;
//    - the output is not the LAST output of a transaction that carries asset data: that is where DigiAssets puts
//      the units no instruction assigns, and no instruction names it. This holds for every X, plain sends too,
//      and is read from the funding transaction's own bytes, whatever the lists say;
//    - when X is a DigiAsset or DigiDollar send (it carries asset data or the DigiDollar marker, or one of
//      its inputs is a token output): the transaction that made the output carries no asset data and no
//      DigiDollar marker at all. An output can hold asset units as implicit change, which the core knows
//      only from a list the platform replays after each start; this rule reads the funding transaction's
//      own bytes instead, so it does not depend on the replay.
//  Nothing here is keyed by key tree: an input on an account tree (BRWallet.h, BR_WALLET_ACCOUNT_*)
//  qualifies and is signed by the same rules as any other.
//
//  IF THE NETWORK ALREADY HAS X, THE CANCEL IS FUTILE. Replacement is off on DigiByte: a node that accepted X
//  refuses the cancel, X confirms and the cancel dies (it then pays no fee). The core does not refuse a cancel
//  because peers relayed X back: it cannot know every mempool, and the wallet follows whichever confirms. The
//  platform must say so before the user approves, and must not tell the user the payment was stopped until the
//  cancel has confirmed.
//
//  THE CANCEL. Every qualifying input of X, in X's order, and ONE output to the wallet's first unused
//  BIP84 change address. Its fee is the wallet's rate (BRWalletFeePerKb: the default unless connected peers'
//  feefilters asked for more, in which case the default would not be relayed; never below the relay minimum)
//  for its size, where each input counts its signed virtual size by script (P2WPKH 68, P2TR 58,
//  P2SH-P2WPKH 91, P2PKH 148). What comes back must be above the dust line.
//
//  Host KAT: digibytewallet-android native/src/test/host/cancel_send_kat/.
//

#ifndef BRCancelSend_h
#define BRCancelSend_h

#include "BRTransaction.h"
#include "BRInt.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Why a cancel was refused, or BR_CANCEL_OK. On every answer but BR_CANCEL_OK the wallet and the publish
// list are exactly as they were, nothing signed exists outside the call, and no coin is left claimed.
typedef enum {
    BR_CANCEL_OK = 0,
    BR_CANCEL_ARGUMENTS,              // a missing argument
    BR_CANCEL_NO_MANAGER,             // no peer manager is paired with the wallet: try again in a moment
    BR_CANCEL_NOT_HELD,               // the wallet does not hold the send as one of its transactions
    BR_CANCEL_CONFIRMED,              // the send has a height
    BR_CANCEL_INVALID,                // the wallet holds the send as invalid: the chain or another send beat it
    BR_CANCEL_HISTORY_INCOMPLETE,     // the platform has not said the wallet's history is complete
    BR_CANCEL_ASSETS_NOT_DETECTED,    // the platform has not said asset detection ran to completion
    BR_CANCEL_NOT_OWN_SEND,           // the send spends no coin of this wallet
    BR_CANCEL_NOT_OLDEST,             // an input comes from a transaction without a height: cancel that one
    BR_CANCEL_CONFLICT,               // another transaction the wallet holds spends one of the send's inputs
    BR_CANCEL_LATER_SEND_CONFIRMED,   // a send built on this one has a height, so this one is in a block too
    BR_CANCEL_NO_QUALIFYING_INPUT,    // no input of the send is a plain coin the cancel may spend
    BR_CANCEL_DUST,                   // what would come back is not above the dust line
    BR_CANCEL_NOT_APPROVED,           // the fee, the amount or the set of later sends is not the one the user approved
    BR_CANCEL_OUTPUT_NOT_OWN,         // the one output would not pay an address of this wallet
    BR_CANCEL_SIGN_FAILED,            // no seed, or a key could not be derived
    BR_CANCEL_RESERVED,               // another signed send holds one of the coins (the coin reservation)
    BR_CANCEL_CHANGED,                // between the first check and the swap the send's chain or plan changed
    BR_CANCEL_NO_MEMORY,
} BRCancelSendResult;

// What a cancel of one send would be, for the dialog. Read `result` first: the other fields are what was
// worked out before the refusal and are complete only for BR_CANCEL_OK.
typedef struct {
    BRCancelSendResult result;
    size_t inputCount;       // the inputs of the send that qualify
    uint64_t inputTotal;     // their value
    size_t vsize;            // the size the fee is for
    uint64_t fee;            // what the cancel costs if it confirms
    uint64_t amount;         // what comes back: inputTotal - fee
    size_t laterCount;       // sends built on this one, which are cancelled with it
} BRCancelPlan;

// What the caller of BRPeerManagerCancelSend passes in beside the send and the approved figures.
//
// THE COIN RESERVATION is the caller's, because there are two tables and a claim in one is invisible to the
// signers that use the other: Android passes its bridge's (coin_reservation_claim / _release and
// coin_reservation_now()), another platform passes the core's (BRCoinReservationClaim / Release and the
// one clock its other signers use, BRCoinReservation.h). The claim is made for the SIGNED cancel's txid,
// after signing, and released on every way out of the call.
//
// assetDetectionComplete: the platform says asset detection ran to completion in this process (non-zero).
//
// cancelAdded: optional. Called once when the cancel has replaced the send, after both of the core's locks
// are released, between the wallet's txDeleted calls for the removed transactions and its balanceChanged.
// It carries the cancel's txid, never a transaction: the wallet's txAdded is NOT called for a cancel.
typedef struct {
    int (*claim)(UInt256 owner, const BRTxInput *inputs, size_t inCount, double now);
    void (*release)(UInt256 owner);
    double now;
    int assetDetectionComplete;
    void *info;
    void (*cancelAdded)(void *info, UInt256 cancelHash);
} BRCancelSendPlatform;

#ifdef __cplusplus
}
#endif

#endif // BRCancelSend_h

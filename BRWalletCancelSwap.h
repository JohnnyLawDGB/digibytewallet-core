//
//  BRWalletCancelSwap.h
//
//  The wallet's halves of "Cancel this send" (BRCancelSend.h), FOR THE PEER MANAGER ONLY.
//
//  NOT A PLATFORM HEADER. No platform, bridge or other core unit includes this file or calls what it
//  declares: the one caller of each function is BRPeerManagerCancelSend (BRPeerManager.c). cancel_send_kat
//  fails when one of them has a second caller.
//
//  Why they are not public:
//    - BRWalletCancelBuildSigned signs a transaction whose every input the wallet holds as spent, outside
//      the spend guard every other signer asks. It is safe only as the first half of the one call that
//      then swaps or frees what it signed.
//    - BRWalletCancelSwap frees wallet transactions. The publish list of the peer manager holds plain
//      pointers to wallet transactions, so a swap under the wallet lock alone leaves the list pointing at
//      freed memory. The manager calls it inside one hold of its own lock, between the snapshot and the
//      purge its existing removal uses (BRPeerManagerRemoveTransaction).
//

#ifndef BRWalletCancelSwap_h
#define BRWalletCancelSwap_h

#include "BRWallet.h"
#include "BRCancelSend.h"

#ifdef __cplusplus
extern "C" {
#endif

// Steps 1 to 3 of the cancel: check and build under the wallet lock, then sign outside it. On BR_CANCEL_OK
// *txOut is the signed cancel (the caller's until BRWalletCancelSwap takes it) and *laterOut the txids of
// the sends built on txHash as of the check (malloc'd, the caller's; NULL when there are none). On any other
// answer nothing is handed out and nothing signed is left. approvedLater: the txids of the later sends the user
// was shown; a different set is BR_CANCEL_NOT_APPROVED.
BRCancelSendResult BRWalletCancelBuildSigned(BRWallet *wallet, UInt256 txHash, uint64_t approvedFee,
                                             uint64_t approvedAmount, const UInt256 approvedLater[],
                                             size_t approvedLaterCount, int assetDetectionComplete,
                                             const void *seed, size_t seedLen, BRTransaction **txOut,
                                             UInt256 **laterOut, size_t *laterCountOut);

// Step 5.2 of the cancel, in one hold of the wallet lock: everything of the first check again, on the
// signed transaction; then, with everything allocated and nothing left that can fail, txHash and everything
// built on it leave the wallet and are freed, and `cancel` is put in. On BR_CANCEL_OK the wallet owns
// `cancel`, *removedOut lists the removed txids (malloc'd, the caller's; the sends built on txHash first,
// txHash last) and *balanceOut is the balance after. On any other answer nothing changed and `cancel` is
// still the caller's. Calls none of the wallet's callbacks. The caller holds the peer manager's lock.
BRCancelSendResult BRWalletCancelSwap(BRWallet *wallet, UInt256 txHash, BRTransaction *cancel,
                                      const UInt256 later[], size_t laterCount, int assetDetectionComplete,
                                      UInt256 **removedOut, size_t *removedCountOut, uint64_t *balanceOut);

// Step 6: tells the platform, by txid only. The wallet's txDeleted for each removed transaction, then
// cancelAdded (when given), then the wallet's balanceChanged. The caller holds no lock of the core.
void BRWalletCancelDeliver(BRWallet *wallet, const UInt256 removed[], size_t removedCount, UInt256 cancelHash,
                           uint64_t balance, void *info, void (*cancelAdded)(void *info, UInt256 cancelHash));

#ifdef __cplusplus
}
#endif

#endif // BRWalletCancelSwap_h

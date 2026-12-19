//
//  BRWallet.c
//
//  Created by Aaron Voisine on 9/1/15.
//  Copyright (c) 2015 breadwallet LLC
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

#include "BRWallet.h"
#include "BRSet.h"
#include "BRAddress.h"
#include "BRArray.h"
#include "BRBech32.h"
#include "BRDigiAsset.h"
#include "BRAssetHold.h"
#include "BRDigiDollar.h"
#include "BRNetwork.h"
#include "BRWalletCancelSwap.h"    // the cancel halves, for the peer manager only
#include "BRSavedTransactions.h"   // BR_SAVED_TRANSACTIONS_MAX_COUNT, the writer's limit too
#include <stdlib.h>
#include <inttypes.h>
#include <limits.h>
#include <float.h>
#include <pthread.h>
#include <assert.h>

struct BRWalletStruct {
    uint64_t balance, totalSent, totalReceived, feePerKb, *balanceHist;
    uint32_t blockHeight;
    // The send gate (BRSendGate.h), all three under wallet->lock.
    // verifiedMark: the highest tip verified since a height was last taken away from a transaction; what
    // confirmations are counted against. Unlike blockHeight it does not fall when a rescan moves the tip back.
    // historyComplete: set and cleared by the platform only; off in a new wallet object. sendGateEnforced: 1 from
    // creation (TX-CORE-4: a platform that never states the history finds the gate closed, the refusing side).
    // The comparison arm SEND_GATE_RED_INERT_DEFAULT keeps the PR 1 shape: 0 until the platform first states it.
    uint32_t verifiedMark;
    int historyComplete;
    int sendGateEnforced;
    // Hashes of transactions whose present height was written by BRWalletUpdateTransactionsUnproven (a server
    // reported it). The send gate counts such a height as no confirmation. An entry leaves when the wallet proves
    // a height for the hash (BRWalletUpdateTransactions) or a reorg takes the height away. Hashes, not pointers:
    // a removed transaction leaves nothing dangling. Empty in production (nothing calls the unproven update).
    UInt256 *unprovenHeights;
    BRUTXO *utxos;
    BRUTXO *assetUtxos;
    // Outpoints an out-of-band authority (the Kotlin asset layer) has told us carry
    // DigiAsset units that BRTxOutputIsAsset cannot see from the transaction alone --
    // chiefly implicit change, where the units the transfer instructions did not assign
    // ride on the tx's LAST output. Unlike assetUtxos this list is NOT rebuilt from the
    // transaction set, so the exclusion survives every _BRWalletUpdateBalance.
    BRUTXO *assetOverrides;
    BRUTXO *ddUtxos;      // DigiDollar token UTXOs (zero-value P2TR, cents-denominated)
    uint64_t ddBalance;   // DigiDollar balance in CENTS (never mixed with the sat balance)
    // Coin-generation outputs paid to this wallet are spendable only once the chain tip is at
    // least the maturity depth past the coin's own height. Until then their value is carried
    // here and NOT in balance/utxos. nextMaturityHeight is the lowest tip at which one of them
    // becomes spendable (UINT32_MAX when none is held); coinbaseOutputs counts every owned
    // coin-generation output, mature or not, so BRWalletSetBlockHeight can decide in O(1)
    // whether a new tip can change the balance at all. All three are refilled by every rebuild.
    uint64_t immatureBalance;
    uint32_t nextMaturityHeight;
    size_t coinbaseOutputs;
    BRTransaction **transactions;
    BRMasterPubKey masterPubKey;
    BRAddress *internalChain, *externalChain;
    BRAddress *internalChainSegwit, *externalChainSegwit;
    // Monotonic stamp for "the enumerated address set changed". Sourced from a
    // process-global counter so a REPLACEMENT wallet can never collide with a
    // predecessor's value, even if malloc hands back the same chunk. See
    // BRWalletAddrSetKey.
    uint64_t addrGen;
    // Legacy key support: populated by BRWalletNewDual for recovery scanning of old m/0H addresses
    BRMasterPubKey legacyPubKey;
    int hasLegacyKey;
    BRAddress *legacyExternalChain;
    BRAddress *legacyInternalChain;
    BRAddress *legacyExternalChainSegwit;
    BRAddress *legacyInternalChainSegwit;
    // Taproot (BIP86 / P2TR) support: derived from taprootPubKey (m/86'), dormant until installed
    BRMasterPubKey taprootPubKey;
    int hasTaprootKey;
    BRAddress *taprootExternalChain;
    BRAddress *taprootInternalChain;
    // Account trees (BRWallet.h, BR_WALLET_ACCOUNT_*): m/44'/20'/0' as P2PKH and m/49'/20'/0' as
    // P2SH-P2WPKH, for a seed first used in another wallet app. `accounts` holds the installed
    // bits; 0 (never set by BRWalletNew) means no account tree, and then every chain below stays
    // empty and no code path derives, lists or signs for one. One array per tree and direction:
    // unlike BIP84, an account key is written in one encoding only.
    uint32_t accounts;
    BRMasterPubKey account44PubKey, account49PubKey;
    BRAddress *account44ExternalChain, *account44InternalChain;
    BRAddress *account49ExternalChain, *account49InternalChain;
    // Explicitly-watched addresses persisted independently of the derived chains
    // (every address ever shown on the Receive screen). Always included in the
    // BIP158 match set (BRWalletAllAddrs) and containment checks, so a receive to an
    // address that later falls outside the gap-limit window is never missed. Kept as
    // a PLAIN array iterated directly — never inserted into the allAddrs BRSet as
    // &watchedAddrs[i], to avoid the realloc-dangling use-after-free class.
    BRAddress *watchedAddrs;
    BRSet *allTx, *invalidTx, *pendingTx, *spentOutputs, *usedAddrs, *allAddrs;
    // The non-wallet records allTx keeps (an unconfirmed tx a peer relayed that is not the wallet's,
    // held for the validity and pending checks of the wallet's own unconfirmed txs), and their
    // serialized size in bytes. The wallet owns them: they are not in `transactions`.
    BRSet *foreignTx;
    size_t foreignBytes;
    void *callbackInfo;
    void (*balanceChanged)(void *info, uint64_t balance);
    void (*txAdded)(void *info, BRTransaction *tx);
    void (*txUpdated)(void *info, const UInt256 txHashes[], size_t txCount, uint32_t blockHeight, uint32_t timestamp);
    void (*txDeleted)(void *info, UInt256 txHash, int notifyUser, int recommendRescan);
    pthread_mutex_t lock;
};

// The non-wallet unconfirmed records the wallet keeps are bounded by count and by serialized bytes.
// Past either bound a further one is not kept (the caller still owns it, as for any refused tx); the
// wallet's own transactions are never affected. Honest traffic stays far below both: peers announce
// no mempool to this wallet, so such records are only the few unconfirmed txs it is shown.
#define WALLET_FOREIGN_TX_MAX_COUNT 1000
#define WALLET_FOREIGN_TX_MAX_BYTES (2*1000*1000)

inline static uint64_t _txFee(uint64_t feePerKb, size_t size)
{
    // standard fee based on tx size
    uint64_t standardFee = size*TX_FEE_PER_KB/1000,
    // fee using feePerKb, rounded up to nearest 100 satoshi
    fee = (((size*feePerKb/1000) + 99)/100)*100;
    
    return (fee > standardFee) ? fee : standardFee;
}

// chain position of first tx output address that appears in chain
inline static size_t _txChainIndex(const BRTransaction *tx, const BRAddress *addrChain)
{
    for (size_t i = array_count(addrChain); i > 0; i--) {
        for (size_t j = 0; j < tx->outCount; j++) {
            if (BRAddressEq(tx->outputs[j].address, &addrChain[i - 1])) return i - 1;
        }
    }
    
    return SIZE_MAX;
}

// The number of input-chain links a single comparison will walk before it stops and
// lets the chain-position tie-break decide. It is far above the ancestor depth of any
// honest unconfirmed chain, so the order the wallet presents is unchanged for real
// transactions; it exists only so that a peer-relayed chain of unconfirmed
// transactions cannot make the walk scale with the chain length -- and so the
// insertion sort that drives it cannot become cubic -- and so that a crafted cycle in
// the input graph cannot recurse without end.
#ifndef WALLET_ASCENDING_DEPTH_UNFIXED
#define WALLET_MAX_ASCENDING_STEPS 256
#endif

#ifdef KAT_ASCENDING_COUNTER
// Test-only instrumentation (never defined in an app build): counts the input-chain
// links walked by the current comparison and records the largest any one comparison
// walked, so a host KAT can prove the walk is bounded per comparison rather than
// scaling with the chain length. Inert unless the KAT build defines the macro.
size_t _kat_asc_steps = 0, _kat_asc_max = 0;
#endif

inline static int _BRWalletTxIsAscendingBudget(BRWallet *wallet, const BRTransaction *tx1,
                                               const BRTransaction *tx2, unsigned *budget)
{
    if (! tx1 || ! tx2) return 0;
#ifdef KAT_ASCENDING_COUNTER
    _kat_asc_steps++;
#endif
    if (tx1->blockHeight > tx2->blockHeight) return 1;
    if (tx1->blockHeight < tx2->blockHeight) return 0;

    for (size_t i = 0; i < tx1->inCount; i++) {
        if (UInt256Eq(tx1->inputs[i].txHash, tx2->txHash)) return 1;
    }

    for (size_t i = 0; i < tx2->inCount; i++) {
        if (UInt256Eq(tx2->inputs[i].txHash, tx1->txHash)) return 0;
    }

    for (size_t i = 0; i < tx1->inCount; i++) {
#ifndef WALLET_ASCENDING_DEPTH_UNFIXED
        // bound the total number of links walked per comparison, across depth and
        // breadth alike; when the budget is spent the walk stops and the result falls
        // through to the chain-position ordering, exactly as an exhausted honest walk
        // would.
        if (*budget == 0) return 0;
        (*budget)--;
#endif
        if (_BRWalletTxIsAscendingBudget(wallet, BRSetGet(wallet->allTx, &(tx1->inputs[i].txHash)), tx2, budget)) return 1;
    }

    return 0;
}

inline static int _BRWalletTxIsAscending(BRWallet *wallet, const BRTransaction *tx1, const BRTransaction *tx2)
{
#ifndef WALLET_ASCENDING_DEPTH_UNFIXED
    unsigned budget = WALLET_MAX_ASCENDING_STEPS;
#else
    unsigned budget = 0; // the comparison arm does not bound the walk
#endif
#ifdef KAT_ASCENDING_COUNTER
    _kat_asc_steps = 0;
    int r = _BRWalletTxIsAscendingBudget(wallet, tx1, tx2, &budget);
    if (_kat_asc_steps > _kat_asc_max) _kat_asc_max = _kat_asc_steps;
    return r;
#else
    return _BRWalletTxIsAscendingBudget(wallet, tx1, tx2, &budget);
#endif
}

inline static int _BRWalletTxCompare(BRWallet *wallet, const BRTransaction *tx1, const BRTransaction *tx2)
{
    size_t i, j;

    if (_BRWalletTxIsAscending(wallet, tx1, tx2)) return 1;
    if (_BRWalletTxIsAscending(wallet, tx2, tx1)) return -1;
    i = _txChainIndex(tx1, wallet->internalChain);
    j = _txChainIndex(tx2, (i == SIZE_MAX) ? wallet->externalChain : wallet->internalChain);
    if (i == SIZE_MAX && j != SIZE_MAX) i = _txChainIndex((BRTransaction *)tx1, wallet->externalChain);
    if (i != SIZE_MAX && j != SIZE_MAX && i != j) return (i > j) ? 1 : -1;
    return 0;
}

// inserts tx into wallet->transactions, keeping wallet->transactions sorted by date, oldest first (insertion sort)
inline static void _BRWalletInsertTx(BRWallet *wallet, BRTransaction *tx)
{
    size_t i = array_count(wallet->transactions);
    
    array_set_count(wallet->transactions, i + 1);
    
    while (i > 0 && _BRWalletTxCompare(wallet, wallet->transactions[i - 1], tx) > 0) {
        wallet->transactions[i] = wallet->transactions[i - 1];
        i--;
    }
    
    wallet->transactions[i] = tx;
}

// non-threadsafe version of BRWalletContainsTransaction()
static int _BRWalletContainsTx(BRWallet *wallet, const BRTransaction *tx)
{
    int r = 0;
    
    for (size_t i = 0; ! r && i < tx->outCount; i++) {
        if (BRSetContains(wallet->allAddrs, tx->outputs[i].address)) r = 1;
//        else if (tx->outputs[i].scriptLen == 22) {
//            // try to extract P2WPKH (?)
//            char address[91];
//            BRBech32Encode(&address[0], DIGIBYTE_PUBKEY_BECH32, tx->outputs[i].script);
//            if (BRSetContains(wallet->allAddrs, &address[0])) r = 1;
//        }
    }
    
    for (size_t i = 0; ! r && i < tx->inCount; i++) {
        BRTransaction *t = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        uint32_t n = tx->inputs[i].index;
        
        if (t && n < t->outCount && BRSetContains(wallet->allAddrs, t->outputs[n].address)) r = 1;
    }
    
    return r;
}

//static int _BRWalletTxIsSend(BRWallet *wallet, BRTransaction *tx)
//{
//    int r = 0;
//    
//    for (size_t i = 0; ! r && i < tx->inCount; i++) {
//        if (BRSetContains(wallet->allAddrs, tx->inputs[i].address)) r = 1;
//    }
//    
//    return r;
//}

// Process-global, monotonic, never reused. Stamped into wallet->addrGen at construction
// and re-stamped on every append to an enumerated address chain, so a cached derivative of
// the address set (see the compact-filter element cache in BRPeerManager) can detect a
// change with one comparison — including a change of WALLET, which a count cannot see: two
// different seeds produce identical address counts with fully disjoint address sets
// (measured: 1045 == 1045, 0 shared).
//
// Guarded by its own leaf mutex rather than wallet->lock: the bump sites already hold
// wallet->lock, and taking it here would be a recursive acquire.
static pthread_mutex_t g_addrGenLock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_addrGenCounter = 0;

static uint64_t _brNextAddrGen(void)
{
    uint64_t g;

    pthread_mutex_lock(&g_addrGenLock);
    g = ++g_addrGenCounter;
    pthread_mutex_unlock(&g_addrGenLock);
    return g;
}

// Has an outpoint been registered as asset-bearing out of band? See assetOverrides.
// Caller holds wallet->lock (or is still inside BRWalletNew).
static int _BRWalletIsAssetOverride(BRWallet *wallet, UInt256 txHash, uint32_t n)
{
    for (size_t i = 0; i < array_count(wallet->assetOverrides); i++) {
        if (UInt256Eq(wallet->assetOverrides[i].hash, txHash) && wallet->assetOverrides[i].n == n)
            return 1;
    }

    return 0;
}

// ONE-FAMILY: an output belongs to at most one token family.
//
// DigiByte Core decides DigiDollar by consensus: a transaction with the DD nVersion marker is validated by
// ValidateDigiDollarTransaction, and its zero-value P2TR outputs bound to amount slots ARE DigiDollar. The
// DigiAsset layer is an indexer convention on top of the same chain (DigiAsset Core reads no nVersion and
// credits any output its instructions name, whatever it holds). So DigiDollar wins over any DigiAsset
// reading of an output, and a transaction marked as both is decided by neither: it is held, credited to
// no balance, and offered to no send at all -- the way an UNDECIDED carrier is held. Spending such an
// output by either path would destroy what the other family reads on it (consensus lets a transaction
// without the marker spend a DD output; validation.cpp ValidateDigiDollarTransaction passes it through).
//
// _BRTxIsDualFamily: tx carries a DigiDollar marking (BRDigiDollarTxMarked) AND a DigiAsset tag
// (BRTxAssetCarrier is not NONE). _BRTxOutputOneFamilyHeld: output n may be spent by no asset send, no
// plain send and no sweep -- it is a DigiDollar output (spendable only by the DD builder, from ddUtxos),
// or its transaction is dual-family (spendable by nothing).
static int _BRTxIsDualFamily(const BRTransaction *tx)
{
#ifdef ONE_FAMILY_UNFIXED
    (void)tx;
    return 0;   // comparison arm: no cross-family exclusion anywhere
#else
    return tx && BRDigiDollarTxMarked(tx) && BRTxAssetCarrier(tx, NULL) != DA_TX_NONE;
#endif
}

static int _BRTxOutputOneFamilyHeld(const BRTransaction *tx, uint32_t n)
{
#ifdef ONE_FAMILY_UNFIXED
    (void)tx; (void)n;
    return 0;   // comparison arm
#else
    return tx && (_BRTxIsDualFamily(tx) || BRDigiDollarOutputAmount(tx, n) >= 0);
#endif
}

// A coin-generation transaction: exactly one input whose previous output is the null outpoint
// (all-zero hash, index 0xffffffff). Same shape as the reference client's IsCoinBase().
static int _BRTxIsCoinbase(const BRTransaction *tx)
{
    return tx->inCount == 1 && UInt256IsZero(tx->inputs[0].txHash) && tx->inputs[0].index == 0xffffffff;
}

// Blocks a coin-generation output must be buried under before it may be spent, keyed on the
// coin's OWN height (consensus/consensus.h COINBASE_MATURITY = 8 below 145,000, else 100).
// Testnet's mempool applies 100 at every height, so the wallet never assumes less there: a coin
// the wallet counted as spendable must never be one the network refuses to relay.
static uint32_t _BRCoinbaseMaturity(uint32_t coinHeight)
{
    return (coinHeight < 145000 && ! BRNetworkIsTestnet()) ? 8 : 100;
}

#ifdef WALLET_KAT_COUNT_REBUILD
// Host-KAT-only: counts full balance rebuilds so a gate can assert the rebuild is SKIPPED when a
// pushed tip cannot change any balance. A gate on wall-clock could not tell a skipped rebuild
// from a fast machine. Never defined in production.
unsigned long _walletKatRebuilds = 0;
#endif

// Money range (MAX_MONEY, BRTransaction.h). A transaction whose outputs are out of range is not a
// transaction any node accepts: no output above MAX_MONEY and outputs summing to at most MAX_MONEY.
// Each output is bounded before it is added, so the running sum cannot wrap.
static int _BRWalletTxMoneyRangeOK(const BRTransaction *tx)
{
    uint64_t total = 0;

    for (size_t i = 0; i < tx->outCount; i++) {
        if (tx->outputs[i].amount > MAX_MONEY) return 0;
        total += tx->outputs[i].amount;
        if (total > MAX_MONEY) return 0;
    }

    return 1;
}

// Sums of wallet amounts saturate instead of wrapping: a wallet total is never smaller than a part
// of it, nor larger than its parts after a subtraction.
static uint64_t _BRMoneyAdd(uint64_t a, uint64_t b) { return (b > UINT64_MAX - a) ? UINT64_MAX : a + b; }
static uint64_t _BRMoneySub(uint64_t a, uint64_t b) { return (b > a) ? 0 : a - b; }

static int _BRWalletSpendsSigned(BRWallet *wallet, BRTransaction *tx, int always);
static BRTransaction *_BRWalletTxForRead(BRWallet *wallet, UInt256 txHash);   // a copy to read outside the lock
static void _BRWalletTxReadDone(BRTransaction *t);
static void _BRWalletSigCheckForget(BRTransaction *tx);

static void _BRWalletUpdateBalance(BRWallet *wallet)
{
    int isInvalid, isPending, isCoinbase, immature;
    uint64_t balance = 0, prevBalance = 0;
    uint64_t ddBalance = 0;
    uint64_t immatureBalance = 0;
    uint32_t matureAt = 0, nextMaturity = UINT32_MAX;
    uint32_t ddFloor = BRNetworkDigiDollarActivationHeight();
    size_t coinbaseOutputs = 0;
    time_t now = time(NULL);
    size_t i, j;
    BRTransaction *tx, *t;
    BRTxOutput o;

#ifdef WALLET_KAT_COUNT_REBUILD
    _walletKatRebuilds++;   // host-KAT only; never defined in production
#endif
    array_clear(wallet->utxos);
    array_clear(wallet->assetUtxos);
    array_clear(wallet->ddUtxos);
    array_clear(wallet->balanceHist);
    BRSetClear(wallet->spentOutputs);
    BRSetClear(wallet->invalidTx);
    BRSetClear(wallet->pendingTx);
    BRSetClear(wallet->usedAddrs);
    wallet->totalSent = 0;
    wallet->totalReceived = 0;

    for (i = 0; i < array_count(wallet->transactions); i++) {
        tx = wallet->transactions[i];

        // check if any inputs are invalid or already spent, or a wallet coin is spent without a valid
        // signature (an unconfirmed tx that does not sign it is no spend of it, whatever order it came in)
        if (tx->blockHeight == TX_UNCONFIRMED) {
            for (j = 0, isInvalid = 0; ! isInvalid && j < tx->inCount; j++) {
                if (BRSetContains(wallet->spentOutputs, &tx->inputs[j]) ||
                    BRSetContains(wallet->invalidTx, &tx->inputs[j].txHash))
                    isInvalid = 1;
            }
            if (! isInvalid && ! _BRWalletSpendsSigned(wallet, tx, 0)) isInvalid = 1;
        
            if (isInvalid) {
                BRSetAdd(wallet->invalidTx, tx);
                array_add(wallet->balanceHist, balance);
                continue;
            }
        }
        else if (! _BRWalletSpendsSigned(wallet, tx, 0)) { // a height a server reported, checked the same way
            BRSetAdd(wallet->invalidTx, tx);
            array_add(wallet->balanceHist, balance);
            continue;
        }

        // add inputs to spent output set
        for (j = 0; j < tx->inCount; j++) {
            BRSetAdd(wallet->spentOutputs, &tx->inputs[j]);
        }

        // check if tx is pending
        if (tx->blockHeight == TX_UNCONFIRMED) {
            isPending = (BRTransactionSize(tx) > TX_MAX_SIZE) ? 1 : 0; // check tx size is under TX_MAX_SIZE
            
            for (j = 0; ! isPending && j < tx->outCount; j++) {
                if (tx->outputs[j].amount < TX_MIN_OUTPUT_AMOUNT) isPending = 1; // check that no outputs are dust
            }

            for (j = 0; ! isPending && j < tx->inCount; j++) {
                if (tx->inputs[j].sequence < UINT32_MAX - 1) isPending = 1; // check for replace-by-fee
                if (tx->inputs[j].sequence < UINT32_MAX && tx->lockTime < TX_MAX_LOCK_HEIGHT &&
                    tx->lockTime > wallet->blockHeight + 1) isPending = 1; // future lockTime
                if (tx->inputs[j].sequence < UINT32_MAX && tx->lockTime > now) isPending = 1; // future lockTime
                if (BRSetContains(wallet->pendingTx, &tx->inputs[j].txHash)) isPending = 1; // check for pending inputs
            }
            
            if (isPending) {
                BRSetAdd(wallet->pendingTx, tx);

                // A pending tx's outputs are not credited -- but the wallet must still record
                // which of its addresses were PAID, or an unconfirmed receive never marks the
                // address used and the Receive screen keeps handing out the same address.
                //
                // This matters disproportionately for DigiDollar: a DD token output is
                // zero-value by protocol (the dollar amount lives in the OP_RETURN), so it
                // ALWAYS trips the dust check above. Before this, the `continue` skipped the
                // whole output loop and an unconfirmed DD receive left no trace at all in the
                // wallet's address bookkeeping. A plain DGB receive is credited at 0-conf, so
                // for DGB a late confirmation is only cosmetic -- which is exactly why the
                // "missed receive" symptom looked DigiDollar-specific.
                //
                // Credit is still withheld until the tx confirms; only the used-address
                // bookkeeping happens here.
                for (j = 0; j < tx->outCount; j++) {
                    if (tx->outputs[j].address[0] != '\0')
                        BRSetAdd(wallet->usedAddrs, tx->outputs[j].address);
                }

                array_add(wallet->balanceHist, balance);
                continue;
            }
        }

        // A coin-generation output is spendable only once the tip is at least the maturity
        // depth past the coin's own height (tip >= H + maturity; the reference wallet's
        // convention). An unconfirmed one is immature by definition. Decided once per tx.
#ifdef COINBASE_MATURITY_UNFIXED
        isCoinbase = 0;   // comparison arm: coin-generation outputs credited like any other
#else
        isCoinbase = _BRTxIsCoinbase(tx);
#endif
        immature = 0;
        if (isCoinbase) {
            if (tx->blockHeight == TX_UNCONFIRMED) {
                immature = 1;
            }
            else {
                matureAt = tx->blockHeight + _BRCoinbaseMaturity(tx->blockHeight);
                immature = (wallet->blockHeight < matureAt) ? 1 : 0;
            }
        }

        // add outputs to UTXO set
        // TODO: don't add outputs below TX_MIN_OUTPUT_AMOUNT
        for (j = 0; j < tx->outCount; j++) {
            if (tx->outputs[j].address[0] != '\0') {
                BRSetAdd(wallet->usedAddrs, tx->outputs[j].address);

                if (BRSetContains(wallet->allAddrs, tx->outputs[j].address)) {
                    if (isCoinbase) {
                        coinbaseOutputs++;

                        if (immature) {
                            // carried separately; never in utxos/ddUtxos/assetUtxos or balance.
                            // The address is still recorded as used (above).
                            immatureBalance = _BRMoneyAdd(immatureBalance, tx->outputs[j].amount);
                            if (tx->blockHeight != TX_UNCONFIRMED && matureAt < nextMaturity) nextMaturity = matureAt;
                            continue;
                        }
                    }

                    // If the tx contains an asset, we will skip the DUST transactions,
                    // otherwise there would be a chance of burning the received assets.
                    // Hence, skip adding the 600 dsatoshi transactions to the utxos.
#if DEBUG
                    printf("ASSETS: Checking %s:%d\n", u256hex(UInt256Reverse(tx->txHash)), j);
#endif
                    // A DigiDollar-shaped output is credited only when confirmed at or above the
                    // network's DigiDollar activation floor (BRNetworkDigiDollarActivationHeight,
                    // keyed on the coin's height like the reference client). Below it the output
                    // is ordinary history: it falls through to the asset and plain branches.
#ifdef DD_ACTIVATION_FLOOR_UNFIXED
                    int64_t ddCents = BRDigiDollarOutputAmount(tx, (uint32_t)j);   // comparison arm: no floor
#else
                    int64_t ddCents = (tx->blockHeight != TX_UNCONFIRMED && tx->blockHeight >= ddFloor) ?
                                      BRDigiDollarOutputAmount(tx, (uint32_t)j) : -1;
#endif
                    if (_BRTxIsDualFamily(tx)) {
                        // ONE-FAMILY: marked DigiDollar AND tagged DigiAsset. Held: kept out of the plain
                        // coins (assetUtxos), out of ddUtxos and ddBalance, credited to neither family.
                        array_add(wallet->assetUtxos, ((BRUTXO) { tx->txHash, (uint32_t)j }));
                        balance += 0;
                    } else
#ifndef DD_COINBASE_UNFIXED
                    if (ddCents >= 0 && _BRTxIsCoinbase(tx)) {
                        // A coinbase is never DigiDollar (consensus T5-02; 4.1.2 row 18, dhikariski11
                        // 1a14c645): its DD-marked outputs were credited once mature -- a confirmed dollar
                        // balance no transaction backs, for the cost of one block. Not DigiDollar, and not a
                        // plain coin either (a zero-value output is no coin): nothing is credited.
                    } else
#endif
                    if (ddCents >= 0) {
                        array_add(wallet->ddUtxos, ((BRUTXO) { tx->txHash, (uint32_t)j }));
                        ddBalance += (uint64_t)ddCents;
                        balance += 0; // DD tokens are zero-value; never touch the DGB balance
                    } else if (BRTxOutputIsAsset(tx, &tx->outputs[j]) ||
                               _BRWalletIsAssetOverride(wallet, tx->txHash, (uint32_t)j)) {
                        // Held: an output an asset instruction names, one the asset layer
                        // registered, or any output of a transaction whose DigiAsset carrier
                        // cannot be classified (BRTxOutputIsAsset fails closed on those).
                        array_add(wallet->assetUtxos, ((BRUTXO) { tx->txHash, (uint32_t)j }));
                        balance += 0;
                    } else {
                        // Add the UTXO to the internal list of utxos and add the balance
                        array_add(wallet->utxos, ((BRUTXO) { tx->txHash, (uint32_t)j }));
                        balance = _BRMoneyAdd(balance, tx->outputs[j].amount);
                    }
                }
            } else {
                balance += 0;
            }
        }
        // transaction ordering is not guaranteed, so check the entire UTXO set against the entire spent output set
        for (j = array_count(wallet->utxos); j > 0; j--) {
            t = BRSetGet(wallet->allTx, &wallet->utxos[j - 1].hash);
            o = t->outputs[wallet->utxos[j - 1].n];
            if (BRSetContains(wallet->spentOutputs, &wallet->utxos[j - 1])) {
                balance = _BRMoneySub(balance, o.amount);
                array_rm(wallet->utxos, j - 1);
            }
        }
        
        if (prevBalance < balance) wallet->totalReceived += balance - prevBalance;
        if (balance < prevBalance) wallet->totalSent += prevBalance - balance;
        array_add(wallet->balanceHist, balance);
        prevBalance = balance;
    }

    //No longer applicable, balance is not for all transactions considering assets
    assert(array_count(wallet->balanceHist) == array_count(wallet->transactions));

#ifndef PENDING_PRUNE_UNFIXED
    // The in-loop prune runs only at the end of a non-pending transaction, and a pending one `continue`s
    // past it: a coin a pending send spends stayed in utxos and the balance -- selectable for a second,
    // conflicting send -- unless a later non-pending transaction happened to prune it (4.1.2 row 21,
    // kahalihan6 1a14cdaa). spentOutputs is complete here, so prune once more, as the DD prune below does.
    for (j = array_count(wallet->utxos); j > 0; j--) {
        if (BRSetContains(wallet->spentOutputs, &wallet->utxos[j - 1])) {
            t = BRSetGet(wallet->allTx, &wallet->utxos[j - 1].hash);
            if (t) balance = _BRMoneySub(balance, t->outputs[wallet->utxos[j - 1].n].amount);
            array_rm(wallet->utxos, j - 1);
        }
    }
#endif

    // prune spent DD UTXOs so ddBalance is spendable, not cumulative (spentOutputs is
    // fully populated after the tx loop). Mirrors the DGB utxo prune at :269-276.
    for (j = array_count(wallet->ddUtxos); j > 0; j--) {
        if (BRSetContains(wallet->spentOutputs, &wallet->ddUtxos[j - 1])) {
            BRTransaction *dt = BRSetGet(wallet->allTx, &wallet->ddUtxos[j - 1].hash);
            int64_t c = dt ? BRDigiDollarOutputAmount(dt, wallet->ddUtxos[j - 1].n) : -1;
            if (c > 0 && ddBalance >= (uint64_t)c) ddBalance -= (uint64_t)c;
            array_rm(wallet->ddUtxos, j - 1);
        }
    }
    wallet->ddBalance = ddBalance;
    wallet->immatureBalance = immatureBalance;
    wallet->nextMaturityHeight = nextMaturity;
    wallet->coinbaseOutputs = coinbaseOutputs;
    wallet->balance = balance;
}

// Raises wallet->blockHeight to the highest confirmed height among the loaded transactions so a
// restored wallet evaluates maturity against a tip it has evidence for, rather than 0, until the
// peer manager pushes the real tip. Never lowers it. Caller holds wallet->lock (or is inside
// BRWalletNew before the wallet is shared).
static void _BRWalletSeedBlockHeight(BRWallet *wallet)
{
    for (size_t i = 0; i < array_count(wallet->transactions); i++) {
        uint32_t h = wallet->transactions[i]->blockHeight;

        if (h != TX_UNCONFIRMED && h > wallet->blockHeight) wallet->blockHeight = h;
    }

    // The verified mark starts from the same evidence: a height the wallet holds is one it proved.
    if (wallet->blockHeight > wallet->verifiedMark) wallet->verifiedMark = wallet->blockHeight;
}

// allocates and populates a BRWallet struct which must be freed by calling BRWalletFree()
BRWallet *BRWalletNew(BRTransaction *transactions[], size_t txCount, BRMasterPubKey mpk)
{
    BRWallet *wallet = NULL;
    BRTransaction *tx;

    assert(transactions != NULL || txCount == 0);
    wallet = calloc(1, sizeof(*wallet));
    assert(wallet != NULL);
    array_new(wallet->utxos, 100);
    array_new(wallet->assetUtxos, 30);
    array_new(wallet->assetOverrides, 10);
    array_new(wallet->ddUtxos, 30);
    array_new(wallet->transactions, txCount + 100);
    array_new(wallet->unprovenHeights, 1);
#ifndef SEND_GATE_RED_INERT_DEFAULT
    // The send gate is enforced from creation, with "history complete" off (TX-CORE-4): nothing this wallet does
    // not already hold may be signed through the signer gate, registered as an own send or published until the
    // platform says the wallet's scan has reached the tip (BRWalletSetHistoryComplete).
    wallet->sendGateEnforced = 1;
#endif
    wallet->feePerKb = DEFAULT_FEE_PER_KB;
    wallet->masterPubKey = mpk;
    wallet->addrGen = _brNextAddrGen();   // distinct from every prior wallet in this process
    array_new(wallet->internalChain, 50);
    array_new(wallet->externalChain, 50);
    array_new(wallet->internalChainSegwit, 50);
    array_new(wallet->externalChainSegwit, 50);
    wallet->hasLegacyKey = 0;
    array_new(wallet->legacyExternalChain, 50);
    array_new(wallet->legacyInternalChain, 50);
    array_new(wallet->legacyExternalChainSegwit, 50);
    array_new(wallet->legacyInternalChainSegwit, 50);
    array_new(wallet->taprootExternalChain, 50);
    array_new(wallet->taprootInternalChain, 50);
    // What a tree installs at once, its window plus the look-ahead cushion: the array holds that
    // without moving (a move rebuilds all of allAddrs), and moves only when the chain grows.
    array_new(wallet->account44ExternalChain, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD);
    array_new(wallet->account44InternalChain, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD);
    array_new(wallet->account49ExternalChain, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD);
    array_new(wallet->account49InternalChain, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD);
    array_new(wallet->watchedAddrs, 16);
    wallet->hasTaprootKey = 0;
    array_new(wallet->balanceHist, txCount + 100);
    wallet->allTx = BRSetNew(BRTransactionHash, BRTransactionEq, txCount + 100);
    wallet->foreignTx = BRSetNew(BRTransactionHash, BRTransactionEq, 16);
    wallet->foreignBytes = 0;
    wallet->invalidTx = BRSetNew(BRTransactionHash, BRTransactionEq, 10);
    wallet->pendingTx = BRSetNew(BRTransactionHash, BRTransactionEq, 10);
    wallet->spentOutputs = BRSetNew(BRUTXOHash, BRUTXOEq, txCount + 100);
    wallet->usedAddrs = BRSetNew(BRAddressHash, BRAddressEq, txCount + 100);
    wallet->allAddrs = BRSetNew(BRAddressHash, BRAddressEq, txCount + 100);
    pthread_mutex_init(&wallet->lock, NULL);

    for (size_t i = 0; transactions && i < txCount; i++) {
        tx = transactions[i];
        if (! BRTransactionIsSigned(tx) || BRSetContains(wallet->allTx, tx)) continue;
        if (! _BRWalletTxMoneyRangeOK(tx)) continue;   // never a valid transaction: not loaded
        BRSetAdd(wallet->allTx, tx);
        _BRWalletInsertTx(wallet, tx);

        for (size_t j = 0; j < tx->outCount; j++) {
            if (tx->outputs[j].address[0] != '\0') BRSetAdd(wallet->usedAddrs, tx->outputs[j].address);
        }
    }

    _BRWalletSeedBlockHeight(wallet);

    // +100 buffer past each chain's standard gap limit so in-flight
    // change addresses generated by a publishTransaction that happened
    // *after* the last saved_transactions snapshot are still in
    // allAddrs when the peer relays the tx back post-restart.
    // Without the +100, a force-stop between broadcast and the next
    // sync-complete save would leave the change address outside the
    // watch set; BRWalletRegisterTransaction would then silently
    // reject the relayed tx, and the user's balance regresses by
    // the full input value (not just the send amount). Matches the
    // bloom-filter look-ahead at BRPeerManager.c:318-321.
    BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 1);
    BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 1);
    BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 0);
    BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 0);
    _BRWalletUpdateBalance(wallet);

    if (txCount > 0 && ! _BRWalletContainsTx(wallet, transactions[0])) { // verify transactions match master pubKey
        BRWalletFree(wallet);
        wallet = NULL;
    }
    
    return wallet;
}

// internal helper: generate up to 'count' addresses from mpk on chain/nativeSegwit,
// add them to addrChain and wallet->allAddrs
static void _BRWalletPregenLegacyChain(BRWallet *wallet, BRAddress **addrChainPtr,
                                        BRMasterPubKey mpk, uint32_t chain,
                                        int nativeSegwit, uint32_t count)
{
    BRAddress *addrChain = *addrChainPtr;
    uint32_t startCount = (uint32_t)array_count(addrChain);
    for (uint32_t idx = startCount; idx < count; idx++) {
        BRKey key;
        BRAddress address = BR_ADDRESS_NONE;
        uint8_t pubKey[BRBIP32PubKey(NULL, 0, mpk, chain, idx)];
        size_t len = BRBIP32PubKey(pubKey, sizeof(pubKey), mpk, chain, idx);
        if (! BRKeySetPubKey(&key, pubKey, len)) break;
        if (nativeSegwit) {
            if (! BRKeySegwitAddress(&key, address.s, sizeof(address), OP_0) ||
                BRAddressEq(&address, &BR_ADDRESS_NONE)) break;
        } else {
            if (! BRKeyAddress(&key, address.s, sizeof(address)) ||
                BRAddressEq(&address, &BR_ADDRESS_NONE)) break;
        }
        array_add(addrChain, address);
        wallet->addrGen = _brNextAddrGen();   // enumerated address set changed
    }
    // Add to allAddrs only AFTER the array has reached its final size. array_add()
    // above reallocs the chain when it grows past its initial capacity (50); with
    // count=150 (SEQUENCE_GAP_LIMIT_EXTERNAL_LEGACY) that realloc ALWAYS happens
    // mid-loop. Storing &addrChain[i] into allAddrs inside the loop left pointers into
    // the pre-realloc (freed) block — a use-after-free that crashed
    // BRWalletContainsAddress (strlen on freed memory) and corrupted address matching
    // once the freed block was reused. Re-point from the final base here. This chain
    // starts empty at init (startCount==0), so every entry is (re)added from the
    // stable location. Regression-guarded by legacy_gap_uaf_kat (ASan).
    for (uint32_t idx = startCount; idx < (uint32_t)array_count(addrChain); idx++) {
        BRSetAdd(wallet->allAddrs, &addrChain[idx]);
    }
    *addrChainPtr = addrChain;
}

// allocates a wallet with dual master key support for BIP84 migration
// mpkBIP84  — BIP84 master pub key (m/84'/20'/0', "Bitcoin seed") — primary key for new addresses
// mpkLegacy — legacy master pub key (m/0H, "DigiByte seed") — used only for recovery scanning
BRWallet *BRWalletNewDual(BRTransaction *transactions[], size_t txCount,
                          BRMasterPubKey mpkBIP84, BRMasterPubKey mpkLegacy)
{
    // CRITICAL: Create wallet EMPTY first, then register legacy addresses,
    // THEN add transactions. If transactions are passed to BRWalletNew before
    // legacy addresses exist, old transactions (which reference m/0H addresses)
    // are rejected because the wallet only knows BIP84 addresses at that point.
    BRWallet *wallet = BRWalletNew(NULL, 0, mpkBIP84);
    if (! wallet) return NULL;

    // Install legacy key and pre-generate legacy addresses BEFORE adding transactions
    wallet->legacyPubKey = mpkLegacy;
    wallet->hasLegacyKey = 1;

    pthread_mutex_lock(&wallet->lock);

    _BRWalletPregenLegacyChain(wallet, &wallet->legacyExternalChain,
                               mpkLegacy, SEQUENCE_EXTERNAL_CHAIN, 0,
                               SEQUENCE_GAP_LIMIT_EXTERNAL_LEGACY);
    _BRWalletPregenLegacyChain(wallet, &wallet->legacyInternalChain,
                               mpkLegacy, SEQUENCE_INTERNAL_CHAIN, 0,
                               SEQUENCE_GAP_LIMIT_INTERNAL_LEGACY);
    _BRWalletPregenLegacyChain(wallet, &wallet->legacyExternalChainSegwit,
                               mpkLegacy, SEQUENCE_EXTERNAL_CHAIN, 1,
                               SEQUENCE_GAP_LIMIT_EXTERNAL_LEGACY);
    _BRWalletPregenLegacyChain(wallet, &wallet->legacyInternalChainSegwit,
                               mpkLegacy, SEQUENCE_INTERNAL_CHAIN, 1,
                               SEQUENCE_GAP_LIMIT_INTERNAL_LEGACY);

    pthread_mutex_unlock(&wallet->lock);

    // NOW bulk-add saved transactions — use the same trusted approach as
    // BRWalletNew: add ALL transactions to allTx and usedAddrs first,
    // THEN update balance. This avoids _BRWalletContainsTx rejecting
    // child transactions whose parent txs haven't been registered yet
    // (which caused send transactions to be silently dropped).
    if (transactions && txCount > 0) {
        pthread_mutex_lock(&wallet->lock);
        for (size_t i = 0; i < txCount; i++) {
            BRTransaction *tx = transactions[i];
            if (! tx || ! BRTransactionIsSigned(tx) || BRSetContains(wallet->allTx, tx)) continue;
            if (! _BRWalletTxMoneyRangeOK(tx)) continue;   // never a valid transaction: not loaded
            BRSetAdd(wallet->allTx, tx);
            _BRWalletInsertTx(wallet, tx);

            for (size_t j = 0; j < tx->outCount; j++) {
                if (tx->outputs[j].address[0] != '\0') BRSetAdd(wallet->usedAddrs, tx->outputs[j].address);
            }
        }
        _BRWalletSeedBlockHeight(wallet);
        pthread_mutex_unlock(&wallet->lock);

        // Extend BIP84 chains past every used address before computing balance.
        // Without this, _BRWalletUpdateBalance skips outputs whose addresses
        // are beyond the gap-limit window pre-genned by BRWalletNew(NULL,0,…)
        // above — the wallet shows full tx history but balance == 0 until a
        // later SPV register fires this same extension as a side effect.
        // +100 buffer past the standard gap matches the bloom-filter
        // look-ahead so in-flight change addresses from a publishTransaction
        // that didn't make it into saved_transactions are still in allAddrs
        // when the peer relays the tx back post-restart.
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 1);
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 1);
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 0);
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 0);

        pthread_mutex_lock(&wallet->lock);
        _BRWalletUpdateBalance(wallet);
        pthread_mutex_unlock(&wallet->lock);
    }

    return wallet;
}

// installs the BIP86 Taproot master pub key and pre-generates the P2TR external + internal
// gap windows. See BRWallet.h for the fund-safety contract (taprootMpk must be the m/86'
// twin of the wallet's own seed). Call once, right after wallet creation, before syncing.
void BRWalletSetTaprootKey(BRWallet *wallet, BRMasterPubKey taprootMpk)
{
    assert(wallet != NULL);

    wallet->taprootPubKey = taprootMpk;
    wallet->hasTaprootKey = 1;

    // Pre-generate gap+100 P2TR receive (external) + change (internal) addresses over the
    // m/86' key (scriptType 2). The +100 look-ahead mirrors BRWalletNew's BIP84/legacy
    // pre-gen so a taproot address that a relayed-back tx pays is already in allAddrs
    // post-restart. Uses the PLAIN gap constants (matches BRWallet.c:345-348). Do NOT hold
    // wallet->lock here — BRWalletUnusedAddrs takes it internally (non-recursive).
    BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0, 2);
    BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1, 2);

    // Re-run the balance computation now that the taproot (m/86') addresses are in
    // wallet->allAddrs. On the recover path (recoverWalletFromBytes → BRWalletNewDual →
    // BRWalletSetTaprootKey), BRWalletNewDual has already bulk-loaded the saved
    // transactions and run _BRWalletUpdateBalance while hasTaprootKey==0 and the taproot
    // chains were empty — so any saved P2TR output failed
    // BRSetContains(wallet->allAddrs, output.address) and was dropped from utxos/balance
    // (the "post-upgrade zero-balance" failure class, here for Taproot receives; a resync
    // does NOT recover it because the relayed-back tx is already in allTx and
    // BRWalletRegisterTransaction early-returns without recomputing). Now that the P2TR
    // addresses are registered, re-scan the wallet's transactions so those outputs are
    // credited immediately, without waiting for an unrelated balance event. On the
    // fresh-create path (BRWalletNew, no transactions) this is a harmless no-op.
    // _BRWalletUpdateBalance does not lock internally, so hold wallet->lock here (matches
    // the BRWalletNewDual call site at BRWallet.c:453-455).
    pthread_mutex_lock(&wallet->lock);
    _BRWalletUpdateBalance(wallet);
    pthread_mutex_unlock(&wallet->lock);
}

// installs account trees; see BRWallet.h for the contract
void BRWalletSetAccountKeys(BRWallet *wallet, uint32_t accounts, const BRMasterPubKey *bip44,
                            const BRMasterPubKey *bip49)
{
    uint32_t add = 0;

    assert(wallet != NULL);
    if (! wallet || (accounts & ~BR_WALLET_ACCOUNTS_ALL)) return;   // an unknown bit installs nothing at all

    pthread_mutex_lock(&wallet->lock);

    // Only a tree that is not installed yet, and only with a real key: deriving over a zeroed key
    // trips the assert in BRBIP32PubKey. "No key" is read from the key's content, so an empty key
    // with anything in the struct's padding is still no key. An installed tree keeps its key
    // whatever is passed.
    if ((accounts & BR_WALLET_ACCOUNT_COINOMI_44) && ! (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_44) &&
        ! BRMasterPubKeyIsNone(bip44)) {
        wallet->account44PubKey = *bip44;
        add |= BR_WALLET_ACCOUNT_COINOMI_44;
    }
    if ((accounts & BR_WALLET_ACCOUNT_COINOMI_49) && ! (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_49) &&
        ! BRMasterPubKeyIsNone(bip49)) {
        wallet->account49PubKey = *bip49;
        add |= BR_WALLET_ACCOUNT_COINOMI_49;
    }
    wallet->accounts |= add;

    pthread_mutex_unlock(&wallet->lock);
    if (! add) return;

    // The windows plus the look-ahead cushion (BRBIP32Sequence.h, SEQUENCE_ACCOUNT_LOOKAHEAD), the
    // shape of the wallet's own chains: the cushion here and in the peer manager's look-ahead
    // restore, the bare window at register time. Without it every first use of an account address
    // grew the address set and rewound the compact-filter scan. Do NOT hold wallet->lock here:
    // BRWalletUnusedAddrs takes it (non-recursive).
    if (add & BR_WALLET_ACCOUNT_COINOMI_44) {
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 0, 3);
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 1, 3);
    }
    if (add & BR_WALLET_ACCOUNT_COINOMI_49) {
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 0, 4);
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT + SEQUENCE_ACCOUNT_LOOKAHEAD, 1, 4);
    }

    // Re-run the balance now that the account addresses are in allAddrs, for the reason
    // BRWalletSetTaprootKey gives: the saved transactions were loaded, and the balance computed,
    // while these chains were empty, so a saved output on an account address was not credited,
    // and no later registration recomputes it (the tx is already in allTx).
    pthread_mutex_lock(&wallet->lock);
    _BRWalletUpdateBalance(wallet);
    pthread_mutex_unlock(&wallet->lock);
}

// the account trees installed, as BR_WALLET_ACCOUNT_* bits
uint32_t BRWalletAccounts(BRWallet *wallet)
{
    uint32_t accounts;

    assert(wallet != NULL);
    if (! wallet) return 0;
    pthread_mutex_lock(&wallet->lock);
    accounts = wallet->accounts;
    pthread_mutex_unlock(&wallet->lock);
    return accounts;
}

// Is addr on one of the account chains? Caller holds wallet->lock.
static int _BRWalletAddrOnAccountChainLocked(BRWallet *wallet, const char *addr)
{
    BRAddress *const chains[] = { wallet->account44ExternalChain, wallet->account44InternalChain,
                                  wallet->account49ExternalChain, wallet->account49InternalChain };

    for (size_t c = 0; c < sizeof(chains)/sizeof(*chains); c++) {
        for (size_t j = 0; j < array_count(chains[c]); j++) {
            if (BRAddressEq(addr, &chains[c][j])) return 1;
        }
    }
    return 0;
}

// satoshis of the plain coins (the ones BRWalletBalance counts) that sit on account addresses
uint64_t BRWalletAccountsBalance(BRWallet *wallet)
{
    uint64_t balance = 0;

    assert(wallet != NULL);
    if (! wallet) return 0;
    pthread_mutex_lock(&wallet->lock);

    for (size_t i = 0; wallet->accounts != 0 && i < array_count(wallet->utxos); i++) {
        BRTransaction *tx = BRSetGet(wallet->allTx, &wallet->utxos[i].hash);

        if (! tx || wallet->utxos[i].n >= tx->outCount) continue;
        if (_BRWalletAddrOnAccountChainLocked(wallet, tx->outputs[wallet->utxos[i].n].address)) {
            balance = _BRMoneyAdd(balance, tx->outputs[wallet->utxos[i].n].amount);
        }
    }

    pthread_mutex_unlock(&wallet->lock);
    return balance;
}

// returns non-zero if any UTXO in the wallet belongs to the legacy key chains (old m/0H addresses)
int BRWalletHasLegacyFunds(BRWallet *wallet)
{
    assert(wallet != NULL);
    if (! wallet->hasLegacyKey) return 0;

    int r = 0;
    pthread_mutex_lock(&wallet->lock);

    for (size_t i = 0; ! r && i < array_count(wallet->utxos); i++) {
        BRTransaction *tx = BRSetGet(wallet->allTx, &wallet->utxos[i].hash);
        if (! tx || wallet->utxos[i].n >= tx->outCount) continue;
        const char *addr = tx->outputs[wallet->utxos[i].n].address;

        for (size_t j = 0; ! r && j < array_count(wallet->legacyExternalChain); j++) {
            if (strcmp(addr, wallet->legacyExternalChain[j].s) == 0) r = 1;
        }
        for (size_t j = 0; ! r && j < array_count(wallet->legacyInternalChain); j++) {
            if (strcmp(addr, wallet->legacyInternalChain[j].s) == 0) r = 1;
        }
        for (size_t j = 0; ! r && j < array_count(wallet->legacyExternalChainSegwit); j++) {
            if (strcmp(addr, wallet->legacyExternalChainSegwit[j].s) == 0) r = 1;
        }
        for (size_t j = 0; ! r && j < array_count(wallet->legacyInternalChainSegwit); j++) {
            if (strcmp(addr, wallet->legacyInternalChainSegwit[j].s) == 0) r = 1;
        }
    }

    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// not thread-safe, set callbacks once after BRWalletNew(), before calling other BRWallet functions
// info is a void pointer that will be passed along with each callback call
// void balanceChanged(void *, uint64_t) - called when the wallet balance changes
// void txAdded(void *, BRTransaction *) - called when transaction is added to the wallet
// void txUpdated(void *, const UInt256[], size_t, uint32_t, uint32_t)
//   - called when the blockHeight or timestamp of previously added transactions are updated
// void txDeleted(void *, UInt256) - called when a previously added transaction is removed from the wallet
// NOTE: if a transaction is deleted, and BRWalletAmountSentByTx() is greater than 0, recommend the user do a rescan
void BRWalletSetCallbacks(BRWallet *wallet, void *info,
                          void (*balanceChanged)(void *info, uint64_t balance),
                          void (*txAdded)(void *info, BRTransaction *tx),
                          void (*txUpdated)(void *info, const UInt256 txHashes[], size_t txCount, uint32_t blockHeight,
                                            uint32_t timestamp),
                          void (*txDeleted)(void *info, UInt256 txHash, int notifyUser, int recommendRescan))
{
    assert(wallet != NULL);
    wallet->callbackInfo = info;
    wallet->balanceChanged = balanceChanged;
    wallet->txAdded = txAdded;
    wallet->txUpdated = txUpdated;
    wallet->txDeleted = txDeleted;
}

// wallets are composed of chains of addresses
// each chain is traversed until a gap of a number of addresses is found that haven't been used in any transactions
// this function writes to addrs an array of <gapLimit> unused addresses following the last used address in the chain
// the internal chain is used for change addresses and the external chain for receive addresses
// addrs may be NULL to only generate addresses for BRWalletContainsAddress()
// returns the number addresses written to addrs
size_t BRWalletUnusedAddrs(BRWallet *wallet, BRAddress addrs[], uint32_t gapLimit, int internal, int scriptType)
{
    // scriptType: 0 = P2PKH (legacy), 1 = P2WPKH (native segwit / BIP84), 2 = P2TR (taproot / BIP86),
    //             3 = the BIP44 account tree as P2PKH, 4 = the BIP49 account tree as P2SH-P2WPKH
    BRAddress *addrChain;
    size_t i, j = 0, count, startCount;
    uint32_t chain = (internal) ? SEQUENCE_INTERNAL_CHAIN : SEQUENCE_EXTERNAL_CHAIN;

    assert(wallet != NULL);
    assert(gapLimit > 0);
    assert(scriptType >= 0 && scriptType <= 4);
    pthread_mutex_lock(&wallet->lock);

    // No BIP86 key installed → there is no taproot chain to walk. Return early
    // instead of deriving over a zeroed master pubkey, which trips the
    // assert(mpk != BR_MASTER_PUBKEY_NONE) in BRBIP32PubKey under a debug build.
    // Callers that pre-gen the P2TR window before a key exists (bloom filter load,
    // compact-filter peer connect) rely on this being a clean no-op.
    if (scriptType == 2 && ! wallet->hasTaprootKey) {
        pthread_mutex_unlock(&wallet->lock);
        return 0;
    }

    // The same for an account tree that is not installed: nothing is derived and 0 comes back, so
    // a caller may ask for types 3 and 4 on any wallet. Also the answer for a type outside 0..4
    // where the assert above is compiled out.
    if ((scriptType == 3 && ! (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_44)) ||
        (scriptType == 4 && ! (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_49)) ||
        scriptType < 0 || scriptType > 4) {
        pthread_mutex_unlock(&wallet->lock);
        return 0;
    }

    if (scriptType == 4) {
        addrChain = (internal) ? wallet->account49InternalChain : wallet->account49ExternalChain;
    } else if (scriptType == 3) {
        addrChain = (internal) ? wallet->account44InternalChain : wallet->account44ExternalChain;
    } else if (scriptType == 2) {
        addrChain = (internal) ? wallet->taprootInternalChain : wallet->taprootExternalChain;
    } else if (scriptType == 1) {
        addrChain = (internal) ? wallet->internalChainSegwit : wallet->externalChainSegwit;
    } else {
        addrChain = (internal) ? wallet->internalChain : wallet->externalChain;
    }
    
    i = count = startCount = array_count(addrChain);
    
    // keep only the trailing contiguous block of addresses with no transactions
    while (i > 0 && ! BRSetContains(wallet->usedAddrs, &addrChain[i - 1])) i--;
    
    // YOSHI: To this point we should be good to go
    // The usedAddrs will contain any addresses (in any format)
    
    while (i + gapLimit > count) { // generate new addresses up to gapLimit
        BRKey key;
        BRAddress address = BR_ADDRESS_NONE;
        
        // Taproot MUST derive over the m/86' taprootPubKey — deriving P2TR over the
        // m/84' masterPubKey would yield unrecoverable (fund-loss) addresses.
        // An account chain MUST derive over its own account key, for the same reason.
        BRMasterPubKey mpk = (scriptType == 2) ? wallet->taprootPubKey : wallet->masterPubKey;

        if (scriptType == 3) mpk = wallet->account44PubKey;
        if (scriptType == 4) mpk = wallet->account49PubKey;

        // Generate the pubkey from seed and write it into pubKey
        uint8_t pubKey[BRBIP32PubKey(NULL, 0, mpk, chain, count)];
        size_t len = BRBIP32PubKey(pubKey, sizeof(pubKey), mpk, chain, (uint32_t)count);

        // Convert pubKey to internal format
        if (! BRKeySetPubKey(&key, pubKey, len)) break;

        if (scriptType == 4) {
            // Generate the P2SH-P2WPKH (BIP49), in the form an output's address is read in on this network
            if (!BRKeyP2SHSegwitAddress(&key, address.s, sizeof(address)) ||
                BRAddressEq(&address, &BR_ADDRESS_NONE)) break;
        } else if (scriptType == 3) {
            // Generate the P2PKH of the BIP44 account key
            if (!BRKeyAddress(&key, address.s, sizeof(address)) ||
                BRAddressEq(&address, &BR_ADDRESS_NONE)) break;
        } else if (scriptType == 2) {
            // Generate the P2TR (taproot, dgb1p...)
            if (!BRKeyTaprootAddress(&key, address.s, sizeof(address)) ||
                BRAddressEq(&address, &BR_ADDRESS_NONE)) break;
        } else if (scriptType == 1) {
            // Generate the P2WPKH
            if (!BRKeySegwitAddress(&key, address.s, sizeof(address), OP_0) ||
                BRAddressEq(&address, &BR_ADDRESS_NONE)) break;
        } else {
            // Generate the P2PKH
            if (!BRKeyAddress(&key, address.s, sizeof(address)) ||
                BRAddressEq(&address, &BR_ADDRESS_NONE)) break;
        }
        
        array_add(addrChain, address);
#ifdef ACCOUNT_KEYS_NO_ADDRGEN_BUMP_UNFIXED
        // Comparison arm only (account_trees_kat); never defined in a production build: an account
        // chain grows without the stamp moving, so a cache keyed on it goes on serving the old set.
        if (scriptType < 3)
#endif
        wallet->addrGen = _brNextAddrGen();   // enumerated address set changed
        count++;
        
        // Address is already used
        if (BRSetContains(wallet->usedAddrs, &address)) i = count;
    }

    if (addrs && i + gapLimit <= count) {
        for (j = 0; j < gapLimit; j++) {
            addrs[j] = addrChain[i + j];
        }
    }
    
    // was addrChain moved to a new memory location?
    if (addrChain == (internal ? wallet->internalChain : wallet->externalChain) ||
        addrChain == (internal ? wallet->internalChainSegwit : wallet->externalChainSegwit) ||
        addrChain == (internal ? wallet->taprootInternalChain : wallet->taprootExternalChain) ||
        addrChain == (internal ? wallet->account44InternalChain : wallet->account44ExternalChain) ||
        addrChain == (internal ? wallet->account49InternalChain : wallet->account49ExternalChain)) {
        for (i = startCount; i < count; i++) {
            BRSetAdd(wallet->allAddrs, &addrChain[i]);
        }
    }
    else {
        // Reassign the addressChain, if it got reallocated
        if (scriptType == 4) {
            if (internal) wallet->account49InternalChain = addrChain;
            if (! internal) wallet->account49ExternalChain = addrChain;
        } else if (scriptType == 3) {
            if (internal) wallet->account44InternalChain = addrChain;
            if (! internal) wallet->account44ExternalChain = addrChain;
        } else if (scriptType == 2) {
            if (internal) wallet->taprootInternalChain = addrChain;
            if (! internal) wallet->taprootExternalChain = addrChain;
        } else if (scriptType == 1) {
            if (internal) wallet->internalChainSegwit = addrChain;
            if (! internal) wallet->externalChainSegwit = addrChain;
        } else {
            if (internal) wallet->internalChain = addrChain;
            if (! internal) wallet->externalChain = addrChain;
        }
        
        // Clear and rebuild allAddrs
        BRSetClear(wallet->allAddrs);

        for (i = array_count(wallet->internalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->internalChain[i - 1]);
        }
        
        for (i = array_count(wallet->externalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->externalChain[i - 1]);
        }
        
        for (i = array_count(wallet->internalChainSegwit); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->internalChainSegwit[i - 1]);
        }

        for (i = array_count(wallet->externalChainSegwit); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->externalChainSegwit[i - 1]);
        }

        // Legacy chains (previously OMITTED — any array-growth realloc silently evicted
        // recovery addresses from allAddrs, hiding incoming funds on old m/0H paths).
        for (i = array_count(wallet->legacyInternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->legacyInternalChain[i - 1]);
        }

        for (i = array_count(wallet->legacyExternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->legacyExternalChain[i - 1]);
        }

        for (i = array_count(wallet->legacyInternalChainSegwit); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->legacyInternalChainSegwit[i - 1]);
        }

        for (i = array_count(wallet->legacyExternalChainSegwit); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->legacyExternalChainSegwit[i - 1]);
        }

        // Taproot chains (empty/dormant until the BIP86 key is installed).
        for (i = array_count(wallet->taprootInternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->taprootInternalChain[i - 1]);
        }

        for (i = array_count(wallet->taprootExternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->taprootExternalChain[i - 1]);
        }

#ifndef ACCOUNT_CHAINS_NOT_IN_ALLADDRS_UNFIXED
        // Account chains (empty until their tree is installed). Left out here, as the legacy
        // chains once were, they would drop out of allAddrs the first time ANY chain's array
        // moved, and every coin on them would leave the balance.
        for (i = array_count(wallet->account44InternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->account44InternalChain[i - 1]);
        }

        for (i = array_count(wallet->account44ExternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->account44ExternalChain[i - 1]);
        }

        for (i = array_count(wallet->account49InternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->account49InternalChain[i - 1]);
        }

        for (i = array_count(wallet->account49ExternalChain); i > 0; i--) {
            BRSetAdd(wallet->allAddrs, &wallet->account49ExternalChain[i - 1]);
        }
#endif
    }

    pthread_mutex_unlock(&wallet->lock);
    return j;
}

// current wallet balance, not including transactions known to be invalid
uint64_t BRWalletBalance(BRWallet *wallet)
{
    uint64_t balance;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    balance = wallet->balance;
    pthread_mutex_unlock(&wallet->lock);
    return balance;
}

// DigiDollar balance in CENTS (USD). Separate from BRWalletBalance (satoshis).
uint64_t BRWalletDigiDollarBalance(BRWallet *wallet)
{
    uint64_t b;
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    b = wallet->ddBalance;
    pthread_mutex_unlock(&wallet->lock);
    return b;
}

// value of the wallet's coin-generation outputs that are not yet spendable (the chain tip is
// below coin height + maturity). Not part of BRWalletBalance; moves into it as the tip advances.
uint64_t BRWalletImmatureBalance(BRWallet *wallet)
{
    uint64_t b;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    b = wallet->immatureBalance;
    pthread_mutex_unlock(&wallet->lock);
    return b;
}

// writes unspent outputs to utxos and returns the number of outputs written, or total number available if utxos is NULL
size_t BRWalletUTXOs(BRWallet *wallet, BRUTXO *utxos, size_t utxosCount)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (! utxos || array_count(wallet->utxos) < utxosCount) utxosCount = array_count(wallet->utxos);

    for (size_t i = 0; utxos && i < utxosCount; i++) {
        utxos[i] = wallet->utxos[i];
    }

    pthread_mutex_unlock(&wallet->lock);
    return utxosCount;
}

// populates utxos with the wallet's unspent DigiDollar token outputs and returns their
// number. Returns the count if utxos is NULL. (Pair each with BRDigiDollarOutputAmount for cents.)
size_t BRWalletDigiDollarUTXOs(BRWallet *wallet, BRUTXO *utxos, size_t utxosCount)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (! utxos || array_count(wallet->ddUtxos) < utxosCount) utxosCount = array_count(wallet->ddUtxos);
    for (size_t i = 0; utxos && i < utxosCount; i++) utxos[i] = wallet->ddUtxos[i];
    pthread_mutex_unlock(&wallet->lock);
    return utxosCount;
}

// ASSET-SIGN-GATE: a copy, taken under the wallet's lock, of the outputs the wallet holds out of the
// plain coins as DigiAsset holdings (assetUtxos). Not pruned of spends: pair each with
// BRWalletOutpointAssetState, which answers spent, conflicted and other-family. Returns the number
// written, or the total when utxos is NULL.
size_t BRWalletAssetUTXOs(BRWallet *wallet, BRUTXO *utxos, size_t utxosCount)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (! utxos || array_count(wallet->assetUtxos) < utxosCount) utxosCount = array_count(wallet->assetUtxos);
    for (size_t i = 0; utxos && i < utxosCount; i++) utxos[i] = wallet->assetUtxos[i];
    pthread_mutex_unlock(&wallet->lock);
    return utxosCount;
}

// true if the outpoint (txHash, n) is in the spentOutputs set. spentOutputs is
// cleared and rebuilt on every _BRWalletUpdateBalance from every registered
// tx's inputs (see BRSetAdd(wallet->spentOutputs, &tx->inputs[j])), so it is
// authoritative for spends of ALL output kinds including DigiAsset markers —
// unlike wallet->assetUtxos, which is never pruned of spends.
int BRWalletOutpointSpent(BRWallet *wallet, UInt256 txHash, uint32_t n)
{
    assert(wallet != NULL);
    BRUTXO o = { txHash, n };
    pthread_mutex_lock(&wallet->lock);
    int spent = BRSetContains(wallet->spentOutputs, &o) ? 1 : 0;
    pthread_mutex_unlock(&wallet->lock);
    return spent;
}

// writes transactions registered in the wallet, sorted by date, oldest first, to the given transactions array
// returns the number of transactions written, or total number available if transactions is NULL
size_t BRWalletTransactions(BRWallet *wallet, BRTransaction *transactions[], size_t txCount)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (! transactions || array_count(wallet->transactions) < txCount) txCount = array_count(wallet->transactions);

    for (size_t i = 0; transactions && i < txCount; i++) {
        transactions[i] = wallet->transactions[i];
    }

    pthread_mutex_unlock(&wallet->lock);
    return txCount;
}

// Readers outside the wallet take what they need while the wallet holds its lock. The pointers
// BRWalletTransactions and BRWalletTransactionForHash return are the wallet's own objects, handed out
// after the lock is released; BRWalletRemoveTransaction frees such an object once it has left the
// wallet's set, from any thread. The three accessors below copy under the lock instead, so nothing a
// caller holds can be freed by the wallet. BRTransactionCopy is a pure read of the tx (no wallet
// re-entry, no callback, no other lock), so holding wallet->lock across it adds no lock ordering.

// writes deep copies of the transactions registered in the wallet, sorted by date, oldest first, all
// taken in one lock hold; same count rules as BRWalletTransactions. The caller frees each copy written
// with BRTransactionFree().
size_t BRWalletCopyTransactions(BRWallet *wallet, BRTransaction *transactions[], size_t txCount)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (! transactions || array_count(wallet->transactions) < txCount) txCount = array_count(wallet->transactions);

    for (size_t i = 0; transactions && i < txCount; i++) {
        transactions[i] = BRTransactionCopy(wallet->transactions[i]);
    }

    pthread_mutex_unlock(&wallet->lock);
    return txCount;
}

// writes the hashes of the transactions registered in the wallet, in BRWalletTransactions order, taken in
// one lock hold; same count rules as BRWalletTransactions
size_t BRWalletTransactionHashes(BRWallet *wallet, UInt256 hashes[], size_t count)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (! hashes || array_count(wallet->transactions) < count) count = array_count(wallet->transactions);

    for (size_t i = 0; hashes && i < count; i++) {
        hashes[i] = wallet->transactions[i]->txHash;
    }

    pthread_mutex_unlock(&wallet->lock);
    return count;
}

// returns a deep copy, taken under the wallet lock, of the transaction with the given hash, or NULL if the
// wallet does not hold it; the caller frees it with BRTransactionFree()
BRTransaction *BRWalletCopyTransactionForHash(BRWallet *wallet, UInt256 txHash)
{
    BRTransaction *tx, *cpy = NULL;

    assert(wallet != NULL);
    if (UInt256IsZero(txHash)) return NULL;
    pthread_mutex_lock(&wallet->lock);
    tx = BRSetGet(wallet->allTx, &txHash);
    if (tx) cpy = BRTransactionCopy(tx);
    pthread_mutex_unlock(&wallet->lock);
    return cpy;
}

// Serializes ALL registered transactions into `buf` as a single persistence blob,
// oldest-first, holding wallet->lock across BOTH the sizing pass and the write pass.
//
// This is the lock-safe replacement for the old getSerializedTransactions JNI shape
// (BRWalletTransactions to COPY raw BRTransaction* pointers, unlock, then serialize the
// copies) — the SAME lock-release-then-use class as the saveBlocks race. Because a
// BRTransaction can be freed under wallet->lock by BRWalletRemoveTransaction (at-tip
// cleanup / reconcile), serializing a copied-out pointer with the lock released is a
// use-after-free. Here every dereference of wallet->transactions[i] happens inside one
// lock hold, so no tx can be freed mid-serialize. BRTransactionSerialize is a pure read
// of the tx (no wallet re-entry, no callback, no other lock), so holding wallet->lock
// across it introduces no lock-ordering inversion.
//
// Wire layout (byte-identical to the previous getSerializedTransactions output, so
// persisted `saved_transactions` blobs stay round-trip compatible with
// loadSerializedTransactions):
//   [4] tx count (LE)
//   per tx: [4] serialized length (LE)  [4] blockHeight (LE)  [4] timestamp (LE)  [N] tx bytes
//
// Two-pass (size then fill) contract: if buf == NULL, or bufLen is too small to hold the
// whole blob, nothing is written and the total number of bytes REQUIRED is returned (query
// the size with buf == NULL, malloc it, then call again). When the blob fits, it is written
// and the number of bytes WRITTEN is returned (== the required size). The caller distinguishes
// "written" from "needs a bigger buffer" by comparing the return value against bufLen.
size_t BRWalletSerializeTransactions(BRWallet *wallet, uint8_t *buf, size_t bufLen)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);

    size_t txCount = array_count(wallet->transactions);

#ifndef TX_CKPT_CAP_UNFIXED
    // TX-CKPT-CAP: never write a blob the reader refuses (BRSavedTransactions.h). Above the
    // shared limit nothing is written and 0 is returned -- never a valid size, which is at
    // least the 4-byte count -- so the caller keeps its previous checkpoint.
    if (txCount > BR_SAVED_TRANSACTIONS_MAX_COUNT) {
        pthread_mutex_unlock(&wallet->lock);
        return 0;
    }
#endif

    // size pass (under the lock): count header + per-tx (len + height + timestamp + data)
    size_t totalSize = 4;
    for (size_t i = 0; i < txCount; i++) {
        totalSize += 4 + 4 + 4 + BRTransactionSerialize(wallet->transactions[i], NULL, 0);
    }

    // size-only query, or buffer too small: report the required size, write nothing.
    if (! buf || bufLen < totalSize) {
        pthread_mutex_unlock(&wallet->lock);
        return totalSize;
    }

    // write pass (same lock hold — the size just computed cannot go stale)
    size_t pos = 0;
    UInt32SetLE(&buf[pos], (uint32_t)txCount); pos += 4;
    for (size_t i = 0; i < txCount; i++) {
        BRTransaction *tx = wallet->transactions[i];
        size_t len = BRTransactionSerialize(tx, NULL, 0);
        UInt32SetLE(&buf[pos], (uint32_t)len);       pos += 4;
        UInt32SetLE(&buf[pos], tx->blockHeight);     pos += 4;
        UInt32SetLE(&buf[pos], tx->timestamp);       pos += 4;
        BRTransactionSerialize(tx, &buf[pos], len);  pos += len;
    }

    pthread_mutex_unlock(&wallet->lock);
    return pos; // == totalSize
}

// writes transactions registered in the wallet, and that were unconfirmed before blockHeight, to the transactions array
// returns the number of transactions written, or total number available if transactions is NULL
size_t BRWalletTxUnconfirmedBefore(BRWallet *wallet, BRTransaction *transactions[], size_t txCount,
                                   uint32_t blockHeight)
{
    size_t total, n = 0;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    total = array_count(wallet->transactions);
    while (n < total && wallet->transactions[(total - n) - 1]->blockHeight >= blockHeight) n++;
    if (! transactions || n < txCount) txCount = n;

    for (size_t i = 0; transactions && i < txCount; i++) {
        transactions[i] = wallet->transactions[(total - n) + i];
    }

    pthread_mutex_unlock(&wallet->lock);
    return txCount;
}

// total amount spent from the wallet (exluding change)
uint64_t BRWalletTotalSent(BRWallet *wallet)
{
    uint64_t totalSent;
    
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    totalSent = wallet->totalSent;
    pthread_mutex_unlock(&wallet->lock);
    return totalSent;
}

// total amount received by the wallet (exluding change)
uint64_t BRWalletTotalReceived(BRWallet *wallet)
{
    uint64_t totalReceived;
    
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    totalReceived = wallet->totalReceived;
    pthread_mutex_unlock(&wallet->lock);
    return totalReceived;
}

// fee-per-kb of transaction size to use when creating a transaction
uint64_t BRWalletFeePerKb(BRWallet *wallet)
{
    uint64_t feePerKb;
    
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    feePerKb = wallet->feePerKb;
    pthread_mutex_unlock(&wallet->lock);
    return feePerKb;
}

void BRWalletSetFeePerKb(BRWallet *wallet, uint64_t feePerKb)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    wallet->feePerKb = feePerKb;
    pthread_mutex_unlock(&wallet->lock);
}

// returns the first unused external address
BRAddress BRWalletReceiveAddress(BRWallet *wallet, int useSegwitAddress)
{
    BRAddress addr = BR_ADDRESS_NONE;

#ifndef ACCOUNT_RECEIVE_UNCLAMPED_UNFIXED
    // Receive hands out the wallet's own trees only: script types 0, 1 and 2. BRWalletUnusedAddrs
    // also knows types 3 and 4, the account trees, and this wallet must never ask to be paid on
    // one: a wallet later opened without the tree would not see the coin. Any other value,
    // 3 and 4 included, gets BR_ADDRESS_NONE (the empty address), on every wallet.
    if (useSegwitAddress < 0 || useSegwitAddress > 2) return addr;
#endif
    BRWalletUnusedAddrs(wallet, &addr, 1, 0, useSegwitAddress);
    return addr;
}

// returns the first unused internal address
BRAddress BRWalletInternalChangeAddress(BRWallet *wallet)
{
    BRAddress addr = BR_ADDRESS_NONE;
    
    BRWalletUnusedAddrs(wallet, &addr, 1, 1, 1);
    return addr;
}

// Is watched entry i emitted in the watched tail? CALLER MUST HOLD wallet->lock.
//
// Each address is listed once. BRWalletAddWatchedAddress first resolves a pin into the derived
// set when it belongs to one of the wallet's chains, and a derived address is already emitted by
// its chain, so the tail carries only pins that are NOT derived. allAddrs is exactly the union of
// the derived chains enumerated below (legacy chains are populated only with the legacy key,
// taproot chains only with the BIP86 key), so membership in it is "already emitted above"; a
// skipped pin therefore loses no address and no filter element.
static int _BRWalletWatchedTailEmitsLocked(BRWallet *wallet, size_t i)
{
#ifdef ADDR_SET_DISTINCT_UNFIXED
    (void)wallet; (void)i;   // comparison arm only (host KAT): the tail emitted whole
    return 1;
#else
    return BRSetContains(wallet->allAddrs, wallet->watchedAddrs[i].s) ? 0 : 1;
#endif
}

// How many chains _BRWalletCollectAddrsLocked can list: four BIP84, four legacy, two Taproot and
// the four account chains (two per account tree).
#ifdef ACCOUNT_COLLECT_TEN_SLOTS_UNFIXED
// Comparison arm only (account_trees_kat, under the address sanitizer); never defined in a
// production build. The earlier bound, with no compile-time check.
#define WALLET_CHAIN_SLOTS 10
#define WALLET_CHAIN_SLOTS_HOLD(n)
#else
#define WALLET_CHAIN_SLOTS 14
#define WALLET_CHAIN_SLOTS_HOLD(n) \
    _Static_assert((n) <= WALLET_CHAIN_SLOTS, "_BRWalletCollectAddrsLocked lists more chains than its arrays hold")
#endif

// Enumerate every address chain in the canonical emission order:
//   primary BIP84 (internal segwit, internal legacy, external segwit, external legacy),
//   then the legacy m/0H chains, then the BIP86 taproot chains, then the account chains of the
//   trees that are installed (BIP44 internal, external; BIP49 internal, external), then the
//   explicitly-watched tail. The taproot chains are the SOLE source of P2TR (and therefore DigiDollar) filter
//   elements, so they MUST be enumerated or a received P2TR is never watched/credited.
//
// Every address appears once: the watched tail holds only the pins that are not derived
// (_BRWalletWatchedTailEmitsLocked). Pinned by addr_set_distinct_kat.
//
// CALLER MUST HOLD wallet->lock.
//
// out == NULL : returns the TOTAL available, unclamped (outCount ignored).
// out != NULL : writes at most outCount entries — every write bounds-checked against
//               outCount, so a set larger than the caller's buffer TRUNCATES rather than
//               overrunning it — and returns the number actually written.
// origins, if non-NULL, receives the derived/watched split of whatever was counted or written.
static size_t _BRWalletCollectAddrsLocked(BRWallet *wallet, BRAddress *out, size_t outCount,
                                          BRWalletAddrOrigins *origins)
{
    // Every chain the wallet can list, in the canonical emission order, each with whether it is
    // installed. chains[]/counts[] below hold the installed ones. The table is the one place a new
    // chain is listed, and its length is checked against the slots at compile time: until 2026-12
    // the two arrays were a literal 10, all ten in use, and an eleventh chain would have written
    // past both.
    const struct { BRAddress *chain; int on; } listed[] = {
        { wallet->internalChainSegwit, 1 },
        { wallet->internalChain, 1 },
        { wallet->externalChainSegwit, 1 },
        { wallet->externalChain, 1 },
        { wallet->legacyInternalChainSegwit, wallet->hasLegacyKey },   // populated only by BRWalletNewDual
        { wallet->legacyInternalChain, wallet->hasLegacyKey },
        { wallet->legacyExternalChainSegwit, wallet->hasLegacyKey },
        { wallet->legacyExternalChain, wallet->hasLegacyKey },
        { wallet->taprootInternalChain, wallet->hasTaprootKey },       // populated only by BRWalletSetTaprootKey
        { wallet->taprootExternalChain, wallet->hasTaprootKey },
        // account trees, after everything a wallet without them lists: populated only by BRWalletSetAccountKeys
        { wallet->account44InternalChain, (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_44) != 0 },
        { wallet->account44ExternalChain, (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_44) != 0 },
        { wallet->account49InternalChain, (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_49) != 0 },
        { wallet->account49ExternalChain, (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_49) != 0 },
    };
    WALLET_CHAIN_SLOTS_HOLD(sizeof(listed)/sizeof(*listed));
    BRAddress *chains[WALLET_CHAIN_SLOTS];
    size_t counts[WALLET_CHAIN_SLOTS];
    size_t nchains = 0, total = 0, derivedTotal = 0, watchedTotal = 0, c, i;

    for (c = 0; c < sizeof(listed)/sizeof(*listed); c++) {
        if (! listed[c].on) continue;
        chains[nchains] = listed[c].chain;
        counts[nchains++] = array_count(listed[c].chain);
    }

    // everything enumerated so far is derived (and signable); the watched tail follows
    for (c = 0; c < nchains; c++) derivedTotal += counts[c];
    for (i = 0; i < array_count(wallet->watchedAddrs); i++) {
        if (_BRWalletWatchedTailEmitsLocked(wallet, i)) watchedTotal++;
    }
    total = derivedTotal + watchedTotal;

    if (! out) {
        if (origins) { origins->derived = derivedTotal; origins->watched = watchedTotal; }
        return total;
    }

    size_t written = 0, writtenDerived = 0;
    for (c = 0; c < nchains && written < outCount; c++) {
        for (i = 0; i < counts[c] && written < outCount; i++) {
            out[written++] = chains[c][i];
            writtenDerived++;
        }
    }
    for (i = 0; i < array_count(wallet->watchedAddrs) && written < outCount; i++) {
        if (_BRWalletWatchedTailEmitsLocked(wallet, i)) out[written++] = wallet->watchedAddrs[i];
    }

    if (origins) { origins->derived = writtenDerived; origins->watched = written - writtenDerived; }
    return written;
}

// writes all addresses previously genereated with BRWalletUnusedAddrs() to addrs
// see BRWallet.h for the two-branch return contract (addrs==NULL sizes, addrs!=NULL fills)
size_t BRWalletAllAddrs(BRWallet *wallet, BRAddress addrs[], size_t addrsCount)
{
    size_t r;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    r = _BRWalletCollectAddrsLocked(wallet, addrs, addrs ? addrsCount : 0, NULL);
    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// Single-call snapshot — no window between sizing and filling. See BRWallet.h for the
// deadlock rationale behind allocating inside the lock.
size_t BRWalletAllAddrsCount(BRWallet *wallet)
{
    size_t n;

    if (! wallet) return 0;
    pthread_mutex_lock(&wallet->lock);
    n = _BRWalletCollectAddrsLocked(wallet, NULL, 0, NULL);   // sizing pass only: no encode, no malloc
    pthread_mutex_unlock(&wallet->lock);
    return n;
}

void BRWalletAddrSetKey(BRWallet *wallet, uint64_t *outGen, size_t *outCount)
{
    if (outGen) *outGen = 0;
    if (outCount) *outCount = 0;
    if (! wallet) return;

    // BOTH fields under ONE hold: read separately they could straddle an append and
    // produce a pair that never actually existed, which is exactly the stale-key hazard
    // this accessor is meant to close.
    pthread_mutex_lock(&wallet->lock);
    if (outGen) *outGen = wallet->addrGen;
    if (outCount) *outCount = _BRWalletCollectAddrsLocked(wallet, NULL, 0, NULL);
    pthread_mutex_unlock(&wallet->lock);
}

BRAddress *BRWalletCopyAllAddrs(BRWallet *wallet, size_t *countOut, BRWalletAddrOrigins *originsOut)
{
    BRAddress *addrs = NULL;
    size_t total, written = 0;

    if (countOut) *countOut = 0;
    if (originsOut) { originsOut->derived = 0; originsOut->watched = 0; }
    if (! wallet) return NULL;

    pthread_mutex_lock(&wallet->lock);
    // Both calls run under the SAME hold, so `total` cannot go stale before the fill.
    total = _BRWalletCollectAddrsLocked(wallet, NULL, 0, NULL);
    if (total > 0) {
        addrs = (BRAddress *)malloc(total * sizeof(*addrs));
        if (addrs) written = _BRWalletCollectAddrsLocked(wallet, addrs, total, originsOut);
    }
    pthread_mutex_unlock(&wallet->lock);

    if (! addrs || written == 0) {
        free(addrs);                  // NULL-safe; also covers the total>0 but written==0 case
        if (originsOut) { originsOut->derived = 0; originsOut->watched = 0; }
        return NULL;
    }

    if (countOut) *countOut = written;
    return addrs;
}

// true if the address was previously generated by BRWalletUnusedAddrs() (even if it's now used)
int BRWalletContainsAddress(BRWallet *wallet, const char *addr)
{
    int r = 0;

    assert(wallet != NULL);
    assert(addr != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (addr) {
        r = BRSetContains(wallet->allAddrs, addr);
        // Also check the explicitly-watched set (Receive-screen addresses that may
        // have fallen outside the derived gap window). Linear scan — this set is
        // small and BRAddress.s is a fixed inline buffer, so no dangling risk.
        for (size_t i = 0; ! r && i < array_count(wallet->watchedAddrs); i++) {
            if (strncmp(wallet->watchedAddrs[i].s, addr, sizeof(wallet->watchedAddrs[i].s)) == 0) r = 1;
        }
    }
    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// Register an address to watch permanently, independent of gap-limit derivation.
// Idempotent: no-op if already watched. Used to pin every address ever shown on
// the Receive screen into the BIP158 match set so a receive to it is never missed.
// Is this address in the DERIVED set (as opposed to merely watched)? Caller must hold
// wallet->lock. Being derived is what makes an address creditable AND signable.
static int _BRWalletIsDerivedLocked(BRWallet *wallet, const char *addr)
{
    return BRSetContains(wallet->allAddrs, addr) ? 1 : 0;
}

// How far past the current chain end we are willing to derive while trying to resolve a
// watched address to a real chain index. Bounded on purpose: each step is EC point maths
// over 6 chain/scriptType combinations, and every derived address also becomes a compact-
// filter element, so an unbounded search would cost both CPU and filter bandwidth.
#define WATCH_RESOLVE_MAX_SPAN 200

// Try to make a watched address DERIVED by extending whichever chain it belongs to.
//
// WHY THIS MATTERS: a watch-only address is enumerated by BRWalletAllAddrs, so it becomes a
// BIP158 filter element and a payment to it DOES get its block downloaded — but the credit
// side never consults watchedAddrs (_BRWalletContainsTx and _BRWalletUpdateBalance both gate
// on the allAddrs BRSet), so the transaction is then discarded. Half a feature.
//
// It cannot be fixed by simply OR-ing a watchedAddrs scan into those gates: BRWalletSignTransaction
// resolves an address to a key INDEX by scanning the derived chain arrays, and never looks at
// watchedAddrs. Crediting a watch-only address would therefore produce balance the wallet can
// see, select for spending, and then fail to sign — unspendable funds, strictly worse than the
// current behaviour. The invariant to preserve is: credit if and only if derived.
//
// So instead of widening the credit gate, we widen the DERIVED set. Caller must NOT hold
// wallet->lock — BRWalletUnusedAddrs takes it internally and it is non-recursive (BRWallet.c:517).
// Returns 1 if the address ended up derived.
static int _BRWalletResolveWatchedToDerived(BRWallet *wallet, const char *addr)
{
    int derived;

    pthread_mutex_lock(&wallet->lock);
    derived = _BRWalletIsDerivedLocked(wallet, addr);
    pthread_mutex_unlock(&wallet->lock);
    if (derived) return 1;   // the common case: it was handed out by BRWalletUnusedAddrs

    for (uint32_t span = 50; span <= WATCH_RESOLVE_MAX_SPAN; span += 50) {
        // types 3 and 4 are the account trees: a no-op for one that is not installed
        for (int scriptType = 0; scriptType <= 4; scriptType++) {
            for (int internal = 0; internal <= 1; internal++)
                BRWalletUnusedAddrs(wallet, NULL, span, internal, scriptType);
        }

        pthread_mutex_lock(&wallet->lock);
        derived = _BRWalletIsDerivedLocked(wallet, addr);
        pthread_mutex_unlock(&wallet->lock);
        if (derived) return 1;
    }

    // Not ours, or further out than we are willing to derive. It stays watch-only: it will
    // still match compact filters, but a payment to it cannot be credited. Kept rather than
    // rejected so the match is not lost outright.
    return 0;
}

void BRWalletAddWatchedAddress(BRWallet *wallet, const char *addr)
{
    assert(wallet != NULL);
    assert(addr != NULL);
    if (! addr || ! addr[0]) return;
    if (! BRAddressIsValid(addr)) return;

    // Before pinning, try to bring it into the derived set so a payment to it can actually
    // be credited and later spent — not merely matched.
    _BRWalletResolveWatchedToDerived(wallet, addr);

    pthread_mutex_lock(&wallet->lock);
    int known = 0;
    for (size_t i = 0; i < array_count(wallet->watchedAddrs); i++) {
        if (strncmp(wallet->watchedAddrs[i].s, addr, sizeof(wallet->watchedAddrs[i].s)) == 0) { known = 1; break; }
    }
    if (! known) {
        BRAddress a = BR_ADDRESS_NONE;
        strncpy(a.s, addr, sizeof(a.s) - 1);
        array_add(wallet->watchedAddrs, a);   // plain array; no &array[i] stored anywhere
        wallet->addrGen = _brNextAddrGen();   // enumerated address set changed
    }
    pthread_mutex_unlock(&wallet->lock);
}

// true if the address was previously used as an output in any wallet transaction
int BRWalletAddressIsUsed(BRWallet *wallet, const char *addr)
{
    int r = 0;

    assert(wallet != NULL);
    assert(addr != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (addr) r = BRSetContains(wallet->usedAddrs, addr);
    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// returns an unsigned transaction that sends the specified amount from the wallet to the given address
// result must be freed by calling BRTransactionFree()
BRTransaction *BRWalletCreateTransaction(BRWallet *wallet, uint64_t amount, const char *addr)
{
    BRTxOutput o = BR_TX_OUTPUT_NONE;
    
    assert(wallet != NULL);
    assert(amount > 0);
    assert(addr != NULL && BRAddressIsValid(addr));
    o.amount = amount;
    BRTxOutputSetAddress(&o, addr);
    BRTransaction *tx = BRWalletCreateTxForOutputs(wallet, &o, 1);
    if (o.script) array_free(o.script);   // the builder copied it into its own output
    return tx;
}

// True when the output's script is one of the exact templates BRTransactionSign spends for a wallet
// key: P2PKH, P2SH (BIP49 P2SH-P2WPKH), P2WPKH or P2TR. Coin selection skips any other output, so an
// output credited by mistake is left unspent instead of failing every send it is picked for.
static int _BRWalletOutputSignable(const BRTxOutput *out)
{
    const uint8_t *s = out->script;
    size_t n = out->scriptLen;

    if (! s) return 0;
    if (n == 25) return s[0] == OP_DUP && s[1] == OP_HASH160 && s[2] == 20 && s[23] == OP_EQUALVERIFY &&
                        s[24] == OP_CHECKSIG;                                       // P2PKH
    if (n == 23) return s[0] == OP_HASH160 && s[1] == 20 && s[22] == OP_EQUAL;      // P2SH
    if (n == 22) return s[0] == OP_0 && s[1] == 20;                                 // P2WPKH
    if (n == 34) return s[0] == OP_1 && s[1] == 32;                                 // P2TR
    return 0;
}

// The virtual size an input spending `out` adds once signed, by its script (an output that is not
// signable is never selected; 148, the P2PKH size, is the fallback).
static size_t _BRWalletInputVSize(const BRTxOutput *out)
{
    if (out->scriptLen == 22) return 68;    // P2WPKH: 41 base + 107/4 witness, rounded up
    if (out->scriptLen == 34) return 58;    // P2TR key path: 41 base + 66/4 witness, rounded up
    if (out->scriptLen == 23) return 91;    // P2SH-P2WPKH: 64 base + 107/4 witness, rounded up
    return TX_INPUT_SIZE;                   // P2PKH
}

// 1 if spending `out` at `feePerKb` brings in more than the fee its own input adds (4.1.3 G3). A coin that
// does not is worth less than nothing to a send: it is taken only when nothing else covers the send.
static int _BRWalletOutputEconomic(const BRTxOutput *out, uint64_t feePerKb)
{
#ifndef EFFECTIVE_VALUE_UNFIXED
    return out->amount > _txFee(feePerKb, _BRWalletInputVSize(out));
#else
    (void)out; (void)feePerKb;
    return 1;
#endif
}

// True when an unconfirmed tx is the wallet's own: every input spends an output paying a wallet address
// that is itself confirmed or, in turn, the wallet's own unconfirmed tx, and it pays out no more than it
// spends. That is a send or its change. It cannot be counterfeited: an unconfirmed tx that spends a
// wallet output is registered only with a valid signature for that output (_BRWalletInputsSigned), or
// through BRWalletRegisterTransactionTrusted (a tx this wallet signed, or one a block delivered), so
// such a tx was signed with the wallet's keys. Anything else unconfirmed came from someone else and is
// not a coin until a block confirms it. `budget` is shared by every check in one selection (a shared
// ancestor would otherwise be visited once per path, per coin); running out answers "not own".
// Caller holds wallet->lock.
#ifdef WALLET_KAT_COUNT_WALK
// Host-KAT-only: counts input visits of the own-unconfirmed walk, so a gate can bound the work of one
// selection without timing it. Never defined in production.
unsigned long _walletKatWalkVisits = 0;
#endif

static int _BRWalletTxIsOwnUnconfirmed(BRWallet *wallet, const BRTransaction *tx, int depth, int *budget)
{
    uint64_t in = 0, out = 0;

    if (depth <= 0 || tx->inCount == 0) return 0;

    for (size_t i = 0; i < tx->inCount; i++) {
        BRTransaction *p = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        uint32_t n = tx->inputs[i].index;

        if (--*budget < 0) return 0;
#ifdef WALLET_KAT_COUNT_WALK
        _walletKatWalkVisits++;
#endif
        if (! p || n >= p->outCount || ! BRSetContains(wallet->allAddrs, p->outputs[n].address)) return 0;
        if (p->blockHeight == TX_UNCONFIRMED && ! _BRWalletTxIsOwnUnconfirmed(wallet, p, depth - 1, budget)) return 0;
        in = _BRMoneyAdd(in, p->outputs[n].amount);
    }

    for (size_t i = 0; i < tx->outCount; i++) out = _BRMoneyAdd(out, tx->outputs[i].amount);
    return out <= in;   // a send never pays out more than it spends
}

#define SELECT_WALK_BUDGET 10000   // input visits per selection, for every own-unconfirmed check together

// SELECT-DEPTH: the generations the own-unconfirmed walk may read, the coin's own transaction counted
// as the first. The one definition: every selection (the plain send, BRWalletSelectableUTXOs,
// BRWalletOutpointSelectable, BRWalletMaxOutputAmount, the DigiDollar send's fee coins) asks
// _BRWalletUtxoSelectable, which passes it. With BR_WALLET_MAX_UNCONFIRMED_ANCESTORS (24) a coin is
// selectable when its transaction has at most 23 unconfirmed generations above it, so the send that
// spends it has at most 24 and is at most the 25th transaction of its chain. A node refuses a
// transaction when its unconfirmed ancestors plus itself are more than 25. Until TX-QUEUE this was 25:
// a coin whose transaction had 24 was taken, and the send was the 26th.
#ifdef SELECT_DEPTH_UNFIXED
// RED ARM SEAM (unconfirmed_ancestry_kat): the walk before the fix, one generation too deep.
#define SELECT_WALK_DEPTH (BR_WALLET_MAX_UNCONFIRMED_ANCESTORS + 1)
#else
#define SELECT_WALK_DEPTH BR_WALLET_MAX_UNCONFIRMED_ANCESTORS
#endif

// Coin selection takes confirmed coins on its first pass and the wallet's own unconfirmed change on
// its second; an unconfirmed coin received from someone else is never selected. `budget` is the one
// SELECT_WALK_BUDGET of the calling selection. Caller holds wallet->lock.
static int _BRWalletUtxoSelectable(BRWallet *wallet, const BRTransaction *tx, int pass, int *budget)
{
    if (tx->blockHeight != TX_UNCONFIRMED) return pass == 0;
    return pass == 1 && _BRWalletTxIsOwnUnconfirmed(wallet, tx, SELECT_WALK_DEPTH, budget);
}

// Either pass: confirmed, or the wallet's own unconfirmed. Caller holds wallet->lock.
static int _BRWalletUtxoSelectableAny(BRWallet *wallet, const BRTransaction *tx, int *budget)
{
    return _BRWalletUtxoSelectable(wallet, tx, 0, budget) || _BRWalletUtxoSelectable(wallet, tx, 1, budget);
}

// The UTXOs coin selection would draw from, in its order: confirmed coins, then the wallet's own
// unconfirmed change -- never an asset-held or unsignable output, nor an unconfirmed coin someone else
// sent. For builders outside this file (the DigiAsset send's DGB fee inputs) so they spend by the same
// rule. Returns the number written, or the total when utxos is NULL.
size_t BRWalletSelectableUTXOs(BRWallet *wallet, BRUTXO *utxos, size_t utxosCount)
{
    size_t n, k, w = 0;
    int budget = SELECT_WALK_BUDGET;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    n = array_count(wallet->utxos);

    // Three passes, in selection's order: confirmed economic coins, the wallet's own unconfirmed economic
    // change, then any of those a send would lose fee on (4.1.3 G3), last.
    for (k = 0; k < 3*n && (! utxos || w < utxosCount); k++) {
        BRUTXO *o = &wallet->utxos[k % n];
        BRTransaction *tx = BRSetGet(wallet->allTx, o);
        size_t pass = k / n;

        if (! tx || o->n >= tx->outCount) continue;
        if (BRWalletUtxoIsAsset(wallet, o)) continue;
        if (_BRTxOutputOneFamilyHeld(tx, o->n)) continue;   // ONE-FAMILY: never a plain or fee coin
        if (! _BRWalletOutputSignable(&tx->outputs[o->n])) continue;
        if ((pass < 2) != _BRWalletOutputEconomic(&tx->outputs[o->n], wallet->feePerKb)) continue;
        if (pass < 2 ? ! _BRWalletUtxoSelectable(wallet, tx, (int)pass, &budget)
                     : ! _BRWalletUtxoSelectableAny(wallet, tx, &budget)) continue;
        if (utxos) utxos[w] = *o;
        w++;
    }

    pthread_mutex_unlock(&wallet->lock);
    return w;
}

// SEND-GATE-SET: 1 when the outpoint (txHash, n) is one of the coins BRWalletSelectableUTXOs lists -- the same
// predicate, any of its three passes -- asked of that one outpoint, with its own SELECT_WALK_BUDGET. A gate
// checking a few inputs asks this instead of enumerating the whole set: the enumeration spends one budget
// on every unconfirmed coin it meets, so it can run out before it reaches a coin that selection, which
// stops once covered, already took.
int BRWalletOutpointSelectable(BRWallet *wallet, UInt256 txHash, uint32_t n)
{
    int r = 0, budget = SELECT_WALK_BUDGET;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);

    for (size_t i = 0; i < array_count(wallet->utxos); i++) {
        BRUTXO *o = &wallet->utxos[i];
        BRTransaction *tx;

        if (o->n != n || ! UInt256Eq(o->hash, txHash)) continue;
        tx = BRSetGet(wallet->allTx, o);
        r = tx && o->n < tx->outCount && ! BRWalletUtxoIsAsset(wallet, o) &&
            ! _BRTxOutputOneFamilyHeld(tx, o->n) && _BRWalletOutputSignable(&tx->outputs[o->n]) &&
            _BRWalletUtxoSelectableAny(wallet, tx, &budget);
        break;
    }

    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// BRWalletMinOutputAmount at a given rate.
static uint64_t _BRMinOutputAmountAt(uint64_t feePerKb)
{
    uint64_t amount = (TX_MIN_OUTPUT_AMOUNT*feePerKb + MIN_FEE_PER_KB - 1)/MIN_FEE_PER_KB;

    return (amount > TX_MIN_OUTPUT_AMOUNT) ? amount : TX_MIN_OUTPUT_AMOUNT;
}

static BRTransaction *_BRWalletCreateTxForOutputsAt(BRWallet *wallet, const BRTxOutput outputs[], size_t outCount,
                                                    int force, uint64_t feePerKb);

// The same as BRWalletCreateTransaction, at `feePerKb` for this one build (0: the wallet's rate). The
// wallet's own rate is neither read for the fee nor changed, so a custom rate cannot outlive its send
// and no concurrent build or feefilter update can mix into it.
BRTransaction *BRWalletCreateTransactionAtFeePerKb(BRWallet *wallet, uint64_t amount, const char *addr,
                                                   uint64_t feePerKb)
{
    BRTxOutput o = BR_TX_OUTPUT_NONE;
    BRTransaction *tx;

    assert(wallet != NULL);
    assert(amount > 0);
    assert(addr != NULL && BRAddressIsValid(addr));
    o.amount = amount;
    BRTxOutputSetAddress(&o, addr);
    tx = _BRWalletCreateTxForOutputsAt(wallet, &o, 1, 0, feePerKb ? feePerKb : BRWalletFeePerKb(wallet));
    if (o.script) array_free(o.script);
    return tx;
}

BRTransaction *BRWalletCreateTxForOutputsEx(BRWallet *wallet, const BRTxOutput outputs[], size_t outCount, int force) {
    return _BRWalletCreateTxForOutputsAt(wallet, outputs, outCount, force, BRWalletFeePerKb(wallet));
}

static BRTransaction *_BRWalletCreateTxForOutputsAt(BRWallet *wallet, const BRTxOutput outputs[], size_t outCount,
                                                    int force, uint64_t feePerKb)
{
    BRTransaction *tx, *transaction = BRTransactionNew();
    uint64_t feeAmount, amount = 0, balance = 0, minAmount;
    size_t i, j, k, nUtxos, cpfpSize = 0;
    int budget = SELECT_WALK_BUDGET;
    BRUTXO *o;
    BRAddress addr = BR_ADDRESS_NONE;
    
    assert(wallet != NULL);
    assert(outputs != NULL && outCount > 0);
    
    for (i = 0; outputs && i < outCount; i++) {
        assert(outputs[i].script != NULL && outputs[i].scriptLen > 0);
        BRTransactionAddOutput(transaction, outputs[i].amount, outputs[i].script,
                               outputs[i].scriptLen);
        amount += outputs[i].amount;
    }
    
    minAmount = _BRMinOutputAmountAt(feePerKb);
    pthread_mutex_lock(&wallet->lock);
    feeAmount = _txFee(feePerKb, BRTransactionVSize(transaction) + TX_OUTPUT_SIZE);
    
    // TODO: use up all UTXOs for all used addresses to avoid leaving funds in addresses whose public key is revealed
    // TODO: avoid combining addresses in a single transaction when possible to reduce information leakage
    // TODO: use up UTXOs received from any of the output scripts that this transaction sends funds to, to mitigate an
    //       attacker double spending and requesting a refund
    // Three passes over the UTXOs: confirmed coins first, then the wallet's own unconfirmed change
    // (_BRWalletUtxoSelectable) -- each taking only coins worth more than their own input's fee -- and last
    // any coin that is not, so a send never pays to spend dust while an economic coin would do (4.1.3 G3).
    for (k = 0, nUtxos = array_count(wallet->utxos); k < 3*nUtxos; k++) {
        size_t pass = k / nUtxos;

        i = k % nUtxos;
        o = &wallet->utxos[i];
        tx = BRSetGet(wallet->allTx, o);
        
        if (! tx || o->n >= tx->outCount) continue;
        if (BRWalletUtxoIsAsset(wallet, o)) continue;
        if (_BRTxOutputOneFamilyHeld(tx, o->n)) continue;   // ONE-FAMILY: never a plain coin
        if (! _BRWalletOutputSignable(&tx->outputs[o->n])) continue;   // never select what cannot be signed
        if ((pass < 2) != _BRWalletOutputEconomic(&tx->outputs[o->n], feePerKb)) continue;
        // the last resort is for a send the economic coins do not cover, never for rounding up to change
        if (pass == 2 && balance >= amount + feeAmount) break;
        if (pass < 2 ? ! _BRWalletUtxoSelectable(wallet, tx, (int)pass, &budget)
                     : ! _BRWalletUtxoSelectableAny(wallet, tx, &budget)) continue;

        BRTransactionAddInput(transaction, tx->txHash, o->n, tx->outputs[o->n].amount,
                              tx->outputs[o->n].script, tx->outputs[o->n].scriptLen, NULL, 0, NULL, 0, TXIN_SEQUENCE);
        
        if (BRTransactionVSize(transaction) + TX_OUTPUT_SIZE > TX_MAX_SIZE) { // transaction size-in-bytes too large
            BRTransactionFree(transaction);
            transaction = NULL;
#ifndef SEND_SIZE_CAP_UNFIXED
            // The coins that fit TX_MAX_SIZE do not cover the outputs: refuse the build. Selection never
            // changes or drops an output the caller asked for, so a send either pays exactly what was
            // approved or is not built at all (the wallet must consolidate its coins first).
            break;
#else
            // Comparison arm only (send_size_cap_kat); never defined in a production build. The earlier
            // shape rebuilt the send with its last output lowered, or removed.
            // check for sufficient total funds before building a smaller transaction
            if (wallet->balance < amount + _txFee(feePerKb, 10 + array_count(wallet->utxos)*TX_INPUT_SIZE +
                                                  (outCount + 1)*TX_OUTPUT_SIZE + cpfpSize)) break;
            pthread_mutex_unlock(&wallet->lock);
            
            if (outputs[outCount - 1].amount > amount + feeAmount + minAmount - balance) {
                BRTxOutput newOutputs[outCount];
                
                for (j = 0; j < outCount; j++) {
                    newOutputs[j] = outputs[j];
                }
                
                newOutputs[outCount - 1].amount -= amount + feeAmount - balance; // reduce last output amount
                transaction = _BRWalletCreateTxForOutputsAt(wallet, newOutputs, outCount, 0, feePerKb);
            }
            else transaction = _BRWalletCreateTxForOutputsAt(wallet, outputs, outCount - 1, 0, feePerKb); // remove last output
            
            balance = amount = feeAmount = 0;
            pthread_mutex_lock(&wallet->lock);
            break;
#endif
        }
        
        balance = _BRMoneyAdd(balance, tx->outputs[o->n].amount);
        
        //        // size of unconfirmed, non-change inputs for child-pays-for-parent fee
        //        // don't include parent tx with more than 10 inputs or 10 outputs
        //        if (tx->blockHeight == TX_UNCONFIRMED && tx->inCount <= 10 && tx->outCount <= 10 &&
        //            ! _BRWalletTxIsSend(wallet, tx)) cpfpSize += BRTransactionSize(tx);
        
        // fee amount after adding a change output
        feeAmount = _txFee(feePerKb, BRTransactionVSize(transaction) + TX_OUTPUT_SIZE + cpfpSize);
        
        // increase fee to round off remaining wallet balance to nearest 100 satoshi
        if (wallet->balance > amount + feeAmount) feeAmount += (wallet->balance - (amount + feeAmount)) % 100;
        
        if (balance == amount + feeAmount || balance >= amount + feeAmount + minAmount) break;
    }
    
    pthread_mutex_unlock(&wallet->lock);
    
    if (transaction && (outCount < 1 || balance < amount + feeAmount) && !force) { // no outputs/insufficient funds
        BRTransactionFree(transaction);
        transaction = NULL;
    }
    else if (transaction && balance - (amount + feeAmount) > minAmount) { // add change output
        BRWalletUnusedAddrs(wallet, &addr, 1, 1, 1);
        uint8_t script[BR_VLA_LEN(BRAddressScriptPubKey(NULL, 0, addr.s))];
        size_t scriptLen = BRAddressScriptPubKey(script, sizeof(script), addr.s);
        
        BRTransactionAddOutput(transaction, balance - (amount + feeAmount), script, scriptLen);
        BRTransactionShuffleOutputs(transaction);
    }
    
    return transaction;
}

// returns an unsigned transaction that satisifes the given transaction outputs, without going to fail due to missing balance
// result must be freed by calling BRTransactionFree()
BRTransaction *BRWalletForceCreateTxForOutputs(BRWallet *wallet, const BRTxOutput outputs[], size_t outCount) {
    return BRWalletCreateTxForOutputsEx(wallet, outputs, outCount, 1);
}

#define DD_MIN_FEE 10000000ULL          // 0.1 DGB fee floor (matches DigiByte Core DD builder, wire spec §6)
#define DD_MIN_OUTPUT_CENTS 100LL       // $1.00 per-output minimum (consensus minOutputAmount)
#define DD_MAX_OUTPUT_CENTS 10000000LL  // $100,000 per-transfer-output max (digidollar/validation.cpp:1150)

// Allocation for the transfer builder's per-call working sets, sized with a checked multiply:
// returns NULL if count*size would wrap or the request is refused. A count of 0 still allocates one
// slot so the returned pointer is always valid to free.
static void *_ddAllocWork(size_t count, size_t size)
{
    size_t bytes;
    if (count == 0) count = 1;
    if (__builtin_mul_overflow(count, size, &bytes)) return NULL;
    return malloc(bytes);
}

// A DigiDollar change amount is acceptable when there is no change at all, or the change is itself a
// valid stand-alone output amount in [DD_MIN_OUTPUT_CENTS, DD_MAX_OUTPUT_CENTS]. Change below the
// $1.00 output floor, or above the per-output cap, is not acceptable.
static int _ddChangeAcceptable(uint64_t ddChange)
{
    if (ddChange == 0) return 1;
    return (int64_t)ddChange >= DD_MIN_OUTPUT_CENTS && (int64_t)ddChange <= DD_MAX_OUTPUT_CENTS;
}

// The widest coin that can never carry a running total from below the acceptable change band's floor
// to above its ceiling in one step -- the band is DD_MAX_OUTPUT_CENTS - DD_MIN_OUTPUT_CENTS + 1 cents
// wide, so a coin no wider than that always lands a total that reaches the floor inside the band.
#define DD_LOW_COIN_MAX (DD_MAX_OUTPUT_CENTS - DD_MIN_OUTPUT_CENTS + 1)

// One snapshotted DigiDollar coin of the transfer builder's working set (value by copy, so the set
// is usable after the wallet lock is dropped).
struct _ddSel { UInt256 hash; uint32_t n; int64_t c; uint8_t script[42]; size_t scriptLen; };

// Chooses a selection out of the working set `sel[0..m)` -- sorted ascending by cents -- that covers
// `cents` with an acceptable change, compacts the chosen coins to the front of the array in
// largest-first order, and sets *outCount to how many were chosen. Returns 1 on a selection, 0 when
// the holding admits none.
//
// THE INVARIANT THIS ESTABLISHES, together with the smallest-first prefix its caller has already
// tried: 0 is returned only where NO subset of the working set covers `cents` with an acceptable
// change -- for every holding whose coins are each at least DD_MIN_OUTPUT_CENTS, which is what a
// DigiDollar output amount always is. Two steps here, and why between them they account for every
// subset:
//   (1) a coin worth more than cents + DD_MAX_OUTPUT_CENTS is set aside. Every subset holding one
//       totals past that, so its change is above the cap: setting it aside cannot lose a selection.
//       The `hi` coins left each fit under that ceiling on their own.
//   (2) largest-first accumulation, taking the first running total whose change is acceptable.
//   (3) failing that: the largest "high part" that itself fits under the ceiling -- nothing at all,
//       the single largest coin, or the highest-summing pair -- topped up with "low" coins (each at
//       most DD_LOW_COIN_MAX) largest-first until the total reaches the band's floor. A low coin is
//       never wider than the band, so the first total to reach the floor is still under the ceiling
//       and that selection is acceptable. Three or more coins wider than DD_LOW_COIN_MAX already sum
//       past the ceiling, so those three candidates are every high part a selection can have; the
//       largest of them is the one that gets nearest the floor, so if it cannot reach it none can.
//   and that is all that is needed: if step (3) cannot reach the floor then every subset totals below
//   it, so the only acceptable change left is none at all -- and a selection with no change is every
//   low coin plus at most one high coin (two high coins already sum past `cents`), which is exactly
//   what the caller's smallest-first prefix takes, so the caller never reaches here for one.
static int _ddSelectAcceptable(struct _ddSel *sel, size_t m, uint64_t cents, size_t *outCount)
{
    uint64_t lim   = cents + (uint64_t)DD_MAX_OUTPUT_CENTS;   // no acceptable selection totals more
    uint64_t least = cents + (uint64_t)DD_MIN_OUTPUT_CENTS;   // ... and none with change totals less
    size_t hi = m;
    while (hi > 0 && (uint64_t)sel[hi - 1].c > lim) hi--;                                      // (1)
    size_t nlow = hi;                                         // low coins are sel[0..nlow)
    while (nlow > 0 && sel[nlow - 1].c > DD_LOW_COIN_MAX) nlow--;
    uint64_t tlow = 0;
    for (size_t i = 0; i < nlow; i++) tlow += (uint64_t)sel[i].c;

    size_t r0 = 0, r1 = 0, e0 = m, e1 = m;   // chosen = the range sel[r0,r1) plus sel[e0] and sel[e1]
    int found = 0;

    uint64_t s = 0;                                                                            // (2)
    for (size_t k = hi; k > 0 && ! found; k--) {
        s += (uint64_t)sel[k - 1].c;
        if (s >= cents && _ddChangeAcceptable(s - cents)) { r0 = k - 1; r1 = hi; found = 1; }
    }

    if (! found) {                                                                             // (3)
        uint64_t g = 0; size_t h0 = m, h1 = m;
        if (hi > nlow) { g = (uint64_t)sel[hi - 1].c; h0 = hi - 1; }          // the largest single
        if (hi > nlow + 1) {                                                 // the best-summing pair
            size_t i = nlow, j = hi - 1;
            while (i < j) {
                uint64_t t = (uint64_t)sel[i].c + (uint64_t)sel[j].c;
                if (t > lim) j--;
                else { if (t > g) { g = t; h0 = i; h1 = j; } i++; }
            }
        }
        if (g + tlow >= least) {
            uint64_t t = g; size_t i = nlow;
            while (t < least && i > 0) { i--; t += (uint64_t)sel[i].c; }      // low coins, largest-first
            r0 = i; r1 = nlow; e0 = h0; e1 = h1; found = 1;
        }
    }

    if (! found) return 0;

    size_t w = 0;                            // compact the chosen coins to the front in array order
    for (size_t i = 0; i < hi; i++) {        // (w <= i throughout, so nothing is overwritten unread)
        if (i != e0 && i != e1 && (i < r0 || i >= r1)) continue;
        if (w != i) sel[w] = sel[i];
        w++;
    }
    for (size_t i = 0, j = w; i + 1 < j; i++) {                       // ... then reverse the front,
        j--; struct _ddSel t = sel[i]; sel[i] = sel[j]; sel[j] = t;   // so the coins go largest-first
    }
    *outCount = w;
    return 1;
}

// Builds an UNSIGNED DigiDollar transfer paying `cents` to `recipientKey32`. Selects DD UTXOs to cover
// `cents` and DGB UTXOs for the fee, emits recipient DD + DD change + DGB change + OP_RETURN, version
// 0x02000770. Returns the unsigned tx (caller signs with BRWalletSignTransaction), or NULL on failure.
// All wallet reads happen under a SINGLE lock hold (inputs snapshotted by value incl. scriptPubKey bytes);
// the tx is then built unlocked -- BRWalletUnusedAddrs takes wallet->lock internally.
// The fee does not depend on BRWalletSetFeePerKb: it is DD_MIN_FEE (or the size at DEFAULT_FEE_PER_KB,
// if larger) plus any DGB change below TX_MIN_OUTPUT_AMOUNT.
BRTransaction *BRWalletCreateDigiDollarTransfer(BRWallet *wallet, const uint8_t recipientKey32[32],
                                                uint64_t cents)
{
    assert(wallet != NULL); assert(recipientKey32 != NULL);
    if (! wallet->hasTaprootKey) return NULL;
    if ((int64_t)cents < DD_MIN_OUTPUT_CENTS || (int64_t)cents > DD_MAX_OUTPUT_CENTS) return NULL;

    struct _feeSel { UInt256 hash; uint32_t n; uint64_t amt; uint8_t script[42]; size_t scriptLen; };

    pthread_mutex_lock(&wallet->lock);

    // --- snapshot our DD UTXOs (hash, n, cents, scriptPubKey bytes) on the HEAP, sort smallest-first.
    // The working set is sized on the heap with a checked multiply and released on EVERY return path
    // below -- including the early returns taken while wallet->lock is held. ---
    size_t ddN = array_count(wallet->ddUtxos);
    struct _ddSel *ddsel = _ddAllocWork(ddN, sizeof(*ddsel));
    if (! ddsel) { pthread_mutex_unlock(&wallet->lock); return NULL; }              // allocation refused
    size_t m = 0;
    for (size_t i = 0; i < ddN; i++) {
        BRTransaction *dt = BRSetGet(wallet->allTx, &wallet->ddUtxos[i].hash);
        if (! dt || _BRTxIsDualFamily(dt)) continue;   // ONE-FAMILY: a dual-family output is no DD coin
        uint32_t n = wallet->ddUtxos[i].n;
        if (n >= dt->outCount || dt->outputs[n].scriptLen > sizeof(ddsel[m].script)) continue;
        int64_t c = BRDigiDollarOutputAmount(dt, n);
        if (c <= 0) continue;
        ddsel[m].hash = wallet->ddUtxos[i].hash; ddsel[m].n = n; ddsel[m].c = c;
        ddsel[m].scriptLen = dt->outputs[n].scriptLen;
        // memcpy from NULL is undefined even for 0 bytes, so an empty script is not copied (a coin
        // with an amount always has its 34-byte script today; the copy must not depend on that)
        if (ddsel[m].scriptLen > 0) memcpy(ddsel[m].script, dt->outputs[n].script, ddsel[m].scriptLen);
        m++;
    }
    for (size_t i = 1; i < m; i++) { // insertion sort ascending by cents
        struct _ddSel k = ddsel[i]; size_t j = i;
        while (j > 0 && ddsel[j-1].c > k.c) { ddsel[j] = ddsel[j-1]; j--; }
        ddsel[j] = k;
    }
    uint64_t selDD = 0; size_t ddIn = 0;
    for (size_t i = 0; i < m && selDD < cents; i++) { selDD += (uint64_t)ddsel[i].c; ddIn++; }
    if (selDD < cents) { free(ddsel); pthread_mutex_unlock(&wallet->lock); return NULL; }   // insufficient DD
    uint64_t ddChange = selDD - cents;

    // The smallest-first prefix is what the wallet has always selected; keep it byte-for-byte when
    // its change is acceptable. Only when that change would fall in a refused band (below the $1.00
    // output floor, or above the per-output cap) does the builder look for another selection before
    // it refuses -- and it then refuses only where the holding admits no acceptable selection at all
    // (see _ddSelectAcceptable). This path is reached ONLY where the prior builder returned NULL, so
    // a send that already builds is untouched.
    if (! _ddChangeAcceptable(ddChange)) {
        size_t altIn = 0;
        if (! _ddSelectAcceptable(ddsel, m, cents, &altIn)) {
            free(ddsel); pthread_mutex_unlock(&wallet->lock); return NULL;   // no acceptable selection
        }
        selDD = 0;
        for (size_t i = 0; i < altIn; i++) selDD += (uint64_t)ddsel[i].c;
        ddIn = altIn; ddChange = selDD - cents;
    }

    // --- snapshot DGB fee UTXOs on the HEAP; DD_MIN_FEE floor dominates the size-based estimate ---
    // The rate is DEFAULT_FEE_PER_KB, never wallet->feePerKb: that one is whatever the last DGB send
    // or a peer's feefilter left there, and a DigiDollar send is confirmed showing the DD_MIN_FEE
    // floor. At the default rate the floor is what is paid, plus at most a sub-dust DGB change below.
    size_t feeN = array_count(wallet->utxos);
    struct _feeSel *feesel = _ddAllocWork(feeN, sizeof(*feesel));
    if (! feesel) { free(ddsel); pthread_mutex_unlock(&wallet->lock); return NULL; }    // allocation refused
    size_t fm = 0; uint64_t dgbIn = 0, fee = DD_MIN_FEE, feePerKb = DEFAULT_FEE_PER_KB;
    int budget = SELECT_WALK_BUDGET;
    for (size_t i = 0; i < feeN; i++) {
        BRUTXO *o = &wallet->utxos[i];
        BRTransaction *ut = BRSetGet(wallet->allTx, o);
        if (! ut || o->n >= ut->outCount || ut->outputs[o->n].scriptLen > sizeof(feesel[fm].script)) continue;
        if (_BRTxOutputOneFamilyHeld(ut, o->n)) continue;   // ONE-FAMILY: never a fee coin
        if (! _BRWalletOutputSignable(&ut->outputs[o->n])) continue;   // never select what cannot be signed
        if (! _BRWalletUtxoSelectableAny(wallet, ut, &budget)) continue;
        feesel[fm].hash = ut->txHash; feesel[fm].n = o->n; feesel[fm].amt = ut->outputs[o->n].amount;
        feesel[fm].scriptLen = ut->outputs[o->n].scriptLen;
        // as above: no copy from an empty script (a signable one is never empty today)
        if (feesel[fm].scriptLen > 0) memcpy(feesel[fm].script, ut->outputs[o->n].script, feesel[fm].scriptLen);
        dgbIn = _BRMoneyAdd(dgbIn, feesel[fm].amt); fm++;
        size_t est = 10 + ddIn*57 + fm*68 + 3*TX_OUTPUT_SIZE + 32; // DD in + fee in + ~3 outs + OP_RETURN
        fee = _txFee(feePerKb, est); if (fee < DD_MIN_FEE) fee = DD_MIN_FEE;
        if (dgbIn >= fee) break;
    }
    if (dgbIn < fee) { free(ddsel); free(feesel); pthread_mutex_unlock(&wallet->lock); return NULL; } // insufficient DGB for fee
    uint64_t dgbChange = dgbIn - fee;

    pthread_mutex_unlock(&wallet->lock);

    // --- build the tx UNLOCKED (these helpers take wallet->lock internally) ---
    // DGB change below this goes to the fee. It is the dust amount at the same DEFAULT_FEE_PER_KB
    // (BRWalletMinOutputAmount at that rate, = TX_MIN_OUTPUT_AMOUNT), not one scaled by a stale rate.
    uint64_t dust = TX_MIN_OUTPUT_AMOUNT;
    BRAddress ddCa = BR_ADDRESS_NONE, dgbCa = BR_ADDRESS_NONE;
    if (ddChange > 0) {
        BRWalletUnusedAddrs(wallet, &ddCa, 1, 1, 2);                 // internal taproot change (we own it)
        if (ddCa.s[0] == '\0') { free(ddsel); free(feesel); return NULL; }  // change addr must resolve -- fail closed
    }
    int emitDgb = (dgbChange >= dust);
    if (emitDgb) { BRWalletUnusedAddrs(wallet, &dgbCa, 1, 1, 1); emitDgb = (dgbCa.s[0] != '\0'); }

    BRTransaction *tx = BRTransactionNew();
    tx->version = 0x02000770;

    uint8_t rspk[34] = { 0x51, 0x20 }; memcpy(rspk + 2, recipientKey32, 32);
    BRTransactionAddOutput(tx, 0, rspk, 34);                         // vout0 recipient (verbatim, no re-tweak)
    if (ddChange > 0) {
        uint8_t cspk[42]; size_t cl = BRAddressScriptPubKey(cspk, sizeof(cspk), ddCa.s);
        BRTransactionAddOutput(tx, 0, cspk, cl);                     // vout1 DD change, value 0
    }
    if (emitDgb) {
        uint8_t dspk[42]; size_t dl = BRAddressScriptPubKey(dspk, sizeof(dspk), dgbCa.s);
        BRTransactionAddOutput(tx, dgbChange, dspk, dl);            // DGB change
    }
    // OP_RETURN LAST. Each variable-length push is bounded to orr's capacity before it is written, so
    // the metadata is never written past the buffer (a guard: with the two amounts the maximum is 26
    // bytes, well within the 32-byte capacity today; the bound holds if more amounts are ever added).
    uint8_t orr[32]; size_t ol = 0;
    orr[ol++]=0x6a; orr[ol++]=0x02; orr[ol++]=0x44; orr[ol++]=0x44; orr[ol++]=0x01; orr[ol++]=0x02;
    uint8_t enc[9]; size_t el = BRDigiDollarWriteScriptNum((int64_t)cents, enc);
    if (ol + 1 + el > sizeof(orr)) { BRTransactionFree(tx); free(ddsel); free(feesel); return NULL; }
    orr[ol++] = (uint8_t)el; memcpy(orr + ol, enc, el); ol += el;
    if (ddChange > 0) {
        el = BRDigiDollarWriteScriptNum((int64_t)ddChange, enc);
        if (ol + 1 + el > sizeof(orr)) { BRTransactionFree(tx); free(ddsel); free(feesel); return NULL; }
        orr[ol++] = (uint8_t)el; memcpy(orr + ol, enc, el); ol += el;
    }
    BRTransactionAddOutput(tx, 0, orr, ol);

    for (size_t i = 0; i < ddIn; i++)                                // DD inputs at value 0
        BRTransactionAddInput(tx, ddsel[i].hash, ddsel[i].n, 0, ddsel[i].script, ddsel[i].scriptLen,
                              NULL, 0, NULL, 0, TXIN_SEQUENCE);
    for (size_t i = 0; i < fm; i++)                                  // DGB fee inputs at real value
        BRTransactionAddInput(tx, feesel[i].hash, feesel[i].n, feesel[i].amt, feesel[i].script,
                              feesel[i].scriptLen, NULL, 0, NULL, 0, TXIN_SEQUENCE);

    free(ddsel); free(feesel);
    return tx;   // NO shuffle (output order is consensus-significant)
}

// returns an unsigned transaction that satisifes the given transaction outputs
// result must be freed by calling BRTransactionFree()
BRTransaction *BRWalletCreateTxForOutputs(BRWallet *wallet, const BRTxOutput outputs[], size_t outCount)
{
    return BRWalletCreateTxForOutputsEx(wallet, outputs, outCount, 0);
}

int BRWalletGetAddressPrivateKey(BRWallet* wallet, BRKey* key, const char* address, size_t addressLen, const void *seed, size_t seedLen) {
    assert(key != NULL && "Key must not be NULL");
    
    uint32_t j;
    uint32_t j1;
    
    for (j = (uint32_t)array_count(wallet->internalChainSegwit); j > 0; j--) {
        j1 = j - 1;
        if (BRAddressEq(address, &wallet->internalChainSegwit[j1])) {
            BRBIP32PrivKeyList(key, 1, seed, seedLen, SEQUENCE_INTERNAL_CHAIN, &j1);
            return 1;
        }
    }
    
    for (j = (uint32_t)array_count(wallet->internalChain); j > 0; j--) {
        j1 = j - 1;
        if (BRAddressEq(address, &wallet->internalChain[j1])) {
            BRBIP32PrivKeyList(key, 1, seed, seedLen, SEQUENCE_INTERNAL_CHAIN, &j1);
            return 1;
        }
    }
    
    for (j = (uint32_t)array_count(wallet->externalChainSegwit); j > 0; j--) {
        j1 = j - 1;
        if (BRAddressEq(address, &wallet->externalChainSegwit[j1])) {
            BRBIP32PrivKeyList(key, 1, seed, seedLen, SEQUENCE_EXTERNAL_CHAIN, &j1);
            return 1;
        }
    }

    for (j = (uint32_t)array_count(wallet->externalChain); j > 0; j--) {
        j1 = j - 1;
        if (BRAddressEq(address, &wallet->externalChain[j1])) {
            BRBIP32PrivKeyList(key, 1, seed, seedLen, SEQUENCE_EXTERNAL_CHAIN, &j1);
            return 1;
        }
    }
    
    return 0;
}

// signs any inputs in tx that can be signed using private keys from the wallet
// forkId is 0 for bitcoin, 0x40 for b-cash
// seed is the master private key (wallet seed) corresponding to the master public key given when the wallet was created
// returns true if all inputs were signed, or false if there was an error or not all inputs were able to be signed
int BRWalletSignTransaction(BRWallet *wallet, BRTransaction *tx, int forkId, const void *seed, size_t seedLen)
{
    // BIP84 (primary) chain indices — use BRBIP32PrivKeyListBIP84 for these
    uint32_t j, bip84InternalIdx[BR_VLA_LEN(tx->inCount)], bip84ExternalIdx[BR_VLA_LEN(tx->inCount)];
    size_t i, bip84InternalCount = 0, bip84ExternalCount = 0;
    // Legacy chain indices — use BRBIP32PrivKeyList (DigiByte seed, m/0H) for these
    uint32_t legacyInternalIdx[BR_VLA_LEN(tx->inCount)], legacyExternalIdx[BR_VLA_LEN(tx->inCount)];
    size_t legacyInternalCount = 0, legacyExternalCount = 0;
    // Taproot chain indices — use BRBIP32PrivKeyListBIP86 (m/86'/20'/0') for these
    uint32_t taprootInternalIdx[BR_VLA_LEN(tx->inCount)], taprootExternalIdx[BR_VLA_LEN(tx->inCount)];
    size_t taprootInternalCount = 0, taprootExternalCount = 0;
    // Account-tree chain indices — use BRBIP32PrivKeyListAccount (m/44'/20'/0' and m/49'/20'/0').
    // Filled only for a tree that is installed, so a wallet with none collects and derives nothing here.
    uint32_t account44InternalIdx[BR_VLA_LEN(tx->inCount)], account44ExternalIdx[BR_VLA_LEN(tx->inCount)];
    uint32_t account49InternalIdx[BR_VLA_LEN(tx->inCount)], account49ExternalIdx[BR_VLA_LEN(tx->inCount)];
    size_t account44InternalCount = 0, account44ExternalCount = 0;
    size_t account49InternalCount = 0, account49ExternalCount = 0;
    int r = 0;

    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);

    for (i = 0; tx && i < tx->inCount; i++) {
        // BIP84 primary chains (masterPubKey — m/84'/20'/0')
        for (j = (uint32_t)array_count(wallet->internalChainSegwit); j > 0; j--) {
            if (BRAddressEq(tx->inputs[i].address, &wallet->internalChainSegwit[j - 1]))
                bip84InternalIdx[bip84InternalCount++] = j - 1;
        }

        for (j = (uint32_t)array_count(wallet->internalChain); j > 0; j--) {
            if (BRAddressEq(tx->inputs[i].address, &wallet->internalChain[j - 1]))
                bip84InternalIdx[bip84InternalCount++] = j - 1;
        }

        for (j = (uint32_t)array_count(wallet->externalChainSegwit); j > 0; j--) {
            if (BRAddressEq(tx->inputs[i].address, &wallet->externalChainSegwit[j - 1]))
                bip84ExternalIdx[bip84ExternalCount++] = j - 1;
        }

        for (j = (uint32_t)array_count(wallet->externalChain); j > 0; j--) {
            if (BRAddressEq(tx->inputs[i].address, &wallet->externalChain[j - 1]))
                bip84ExternalIdx[bip84ExternalCount++] = j - 1;
        }

        // Legacy chains (legacyPubKey — m/0H, DigiByte seed)
        if (wallet->hasLegacyKey) {
            for (j = (uint32_t)array_count(wallet->legacyInternalChainSegwit); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->legacyInternalChainSegwit[j - 1]))
                    legacyInternalIdx[legacyInternalCount++] = j - 1;
            }

            for (j = (uint32_t)array_count(wallet->legacyInternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->legacyInternalChain[j - 1]))
                    legacyInternalIdx[legacyInternalCount++] = j - 1;
            }

            for (j = (uint32_t)array_count(wallet->legacyExternalChainSegwit); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->legacyExternalChainSegwit[j - 1]))
                    legacyExternalIdx[legacyExternalCount++] = j - 1;
            }

            for (j = (uint32_t)array_count(wallet->legacyExternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->legacyExternalChain[j - 1]))
                    legacyExternalIdx[legacyExternalCount++] = j - 1;
            }
        }

        // Taproot chains (taprootPubKey — m/86'/20'/0', same seed). P2TR inputs are
        // matched by their dgb1p… address; the actual output-key match + Schnorr
        // signing happens in BRTransactionSign's witness-v1 branch.
        if (wallet->hasTaprootKey) {
            for (j = (uint32_t)array_count(wallet->taprootInternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->taprootInternalChain[j - 1]))
                    taprootInternalIdx[taprootInternalCount++] = j - 1;
            }

            for (j = (uint32_t)array_count(wallet->taprootExternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->taprootExternalChain[j - 1]))
                    taprootExternalIdx[taprootExternalCount++] = j - 1;
            }
        }

#ifndef ACCOUNT_SIGN_KEYS_MISSING_UNFIXED
        // Account chains. A coin on one is credited and selected like any other (it is in allAddrs),
        // so its key MUST be collected here: a chain without its key list is a balance that cannot
        // be sent. P2PKH inputs match on the key hash and P2SH-P2WPKH inputs on the redeem-script
        // hash, both in BRTransactionSign.
        if (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_44) {
            for (j = (uint32_t)array_count(wallet->account44InternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->account44InternalChain[j - 1]))
                    account44InternalIdx[account44InternalCount++] = j - 1;
            }

            for (j = (uint32_t)array_count(wallet->account44ExternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->account44ExternalChain[j - 1]))
                    account44ExternalIdx[account44ExternalCount++] = j - 1;
            }
        }

        if (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_49) {
            for (j = (uint32_t)array_count(wallet->account49InternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->account49InternalChain[j - 1]))
                    account49InternalIdx[account49InternalCount++] = j - 1;
            }

            for (j = (uint32_t)array_count(wallet->account49ExternalChain); j > 0; j--) {
                if (BRAddressEq(tx->inputs[i].address, &wallet->account49ExternalChain[j - 1]))
                    account49ExternalIdx[account49ExternalCount++] = j - 1;
            }
        }
#endif
    }

    pthread_mutex_unlock(&wallet->lock);

    size_t totalKeys = bip84InternalCount + bip84ExternalCount + legacyInternalCount + legacyExternalCount +
                       taprootInternalCount + taprootExternalCount +
                       account44InternalCount + account44ExternalCount +
                       account49InternalCount + account49ExternalCount;
    BRKey keys[BR_VLA_LEN(totalKeys)];

    if (seed) {
        size_t keyOff = 0;
        // BIP84 keys: use "Bitcoin seed" + m/84'/20'/0'
        BRBIP32PrivKeyListBIP84(keys + keyOff, bip84InternalCount, seed, seedLen,
                                SEQUENCE_INTERNAL_CHAIN, bip84InternalIdx);
        keyOff += bip84InternalCount;
        BRBIP32PrivKeyListBIP84(keys + keyOff, bip84ExternalCount, seed, seedLen,
                                SEQUENCE_EXTERNAL_CHAIN, bip84ExternalIdx);
        keyOff += bip84ExternalCount;
        // Legacy keys: use "DigiByte seed" + m/0H
        BRBIP32PrivKeyList(keys + keyOff, legacyInternalCount, seed, seedLen,
                           SEQUENCE_INTERNAL_CHAIN, legacyInternalIdx);
        keyOff += legacyInternalCount;
        BRBIP32PrivKeyList(keys + keyOff, legacyExternalCount, seed, seedLen,
                           SEQUENCE_EXTERNAL_CHAIN, legacyExternalIdx);
        keyOff += legacyExternalCount;
        // Taproot keys: use "Bitcoin seed" + m/86'/20'/0' (BIP86). The child privkey
        // here is the INTERNAL key d; BRKeyTaprootSchnorrSign applies the BIP86 taptweak.
        BRBIP32PrivKeyListBIP86(keys + keyOff, taprootInternalCount, seed, seedLen,
                                SEQUENCE_INTERNAL_CHAIN, taprootInternalIdx);
        keyOff += taprootInternalCount;
        BRBIP32PrivKeyListBIP86(keys + keyOff, taprootExternalCount, seed, seedLen,
                                SEQUENCE_EXTERNAL_CHAIN, taprootExternalIdx);
        keyOff += taprootExternalCount;
        // Account-tree keys, appended AFTER the six lists above, which keep their order: the key
        // list of a wallet with no account tree is the list it always was. Each call is made only
        // when it has a key to derive.
        if (account44InternalCount > 0) {
            BRBIP32PrivKeyListAccount(keys + keyOff, account44InternalCount, seed, seedLen, BIP44_PURPOSE,
                                      SEQUENCE_INTERNAL_CHAIN, account44InternalIdx);
            keyOff += account44InternalCount;
        }
        if (account44ExternalCount > 0) {
            BRBIP32PrivKeyListAccount(keys + keyOff, account44ExternalCount, seed, seedLen, BIP44_PURPOSE,
                                      SEQUENCE_EXTERNAL_CHAIN, account44ExternalIdx);
            keyOff += account44ExternalCount;
        }
        if (account49InternalCount > 0) {
            BRBIP32PrivKeyListAccount(keys + keyOff, account49InternalCount, seed, seedLen, BIP49_PURPOSE,
                                      SEQUENCE_INTERNAL_CHAIN, account49InternalIdx);
            keyOff += account49InternalCount;
        }
        if (account49ExternalCount > 0) {
            BRBIP32PrivKeyListAccount(keys + keyOff, account49ExternalCount, seed, seedLen, BIP49_PURPOSE,
                                      SEQUENCE_EXTERNAL_CHAIN, account49ExternalIdx);
            keyOff += account49ExternalCount;
        }
        // TODO: XXX wipe seed callback
        seed = NULL;
        if (tx) r = BRTransactionSign(tx, forkId, keys, totalKeys);
        for (i = 0; i < totalKeys; i++) BRKeyClean(&keys[i]);
    }
    else r = -1; // user canceled authentication

    return r;
}

// true if the given transaction is associated with the wallet (even if it hasn't been registered)
int BRWalletContainsTransaction(BRWallet *wallet, const BRTransaction *tx)
{
    int r = 0;
    
    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);
    if (tx) r = _BRWalletContainsTx(wallet, tx);
    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// adds a transaction to the wallet, or returns false if it isn't associated with the wallet
// True when every input of tx that spends an output paying a wallet address carries a valid signature
// for that output (BRTransactionVerifyInput, against the prevout the wallet holds). An input it cannot
// verify -- a type or hash type it does not handle, or a P2TR spend beside an input whose prevout the
// wallet does not hold -- counts as unsigned. Inputs spending anything else are not the wallet's to
// judge. Caller holds wallet->lock.
static int _BRWalletInputsSigned(BRWallet *wallet, const BRTransaction *tx)
{
    BRTransaction *t = NULL;
    int r = 1;

    for (size_t i = 0; r && i < tx->inCount; i++) {
        BRTransaction *p = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        uint32_t n = tx->inputs[i].index;

        if (! p || n >= p->outCount || ! BRSetContains(wallet->allAddrs, p->outputs[n].address)) continue;

        if (! t) { // a copy carrying each prevout the wallet holds, as the signer sees them
            t = BRTransactionCopy(tx);
            if (! t) return 0;

            for (size_t k = 0; k < t->inCount; k++) {
                BRTransaction *pk = BRSetGet(wallet->allTx, &t->inputs[k].txHash);
                uint32_t nk = t->inputs[k].index;

                if (! pk || nk >= pk->outCount || ! pk->outputs[nk].script) continue;
                BRTxInputSetScript(&t->inputs[k], pk->outputs[nk].script, pk->outputs[nk].scriptLen);
                t->inputs[k].amount = pk->outputs[nk].amount;
            }
        }

        r = BRTransactionVerifyInput(t, i);
    }

    if (t) BRTransactionFree(t);
    return r;
}

// Each tx carries the wallet's record of its signature check (BRTransaction.walletSigCheck/walletSigOwned):
//   - WALLET_SIG_ALWAYS (bit 31 of walletSigCheck): its height was not proven by this wallet -- a server
//     reported it -- so it is checked at every height, not only while unconfirmed;
//   - the wallet-owned input set its signatures were last accepted for: walletSigOwned = how many + 1
//     (0: never accepted), and bits 0-30 of walletSigCheck = a SHA-256 digest of their positions.
// The record is never a standing exemption. It is only valid while the wallet-owned input set is
// exactly the one accepted -- a prevout arriving or being removed, or the address window growing into a
// prevout, changes the set and forces a fresh check -- and it is dropped when a confirmed tx goes back
// to unconfirmed (a reorg), so trust that came from a block does not outlive the block. A trusted
// registration (this wallet signed it, or a block delivered it) only records acceptance as of now.
#define WALLET_SIG_ALWAYS  0x80000000u
#define WALLET_SIG_PRINT   0x7fffffffu

// The wallet-owned inputs of tx: how many, and a digest of their positions. 0 when it cannot tell (an
// allocation failed): the caller then checks the signatures and records nothing.
static int _BRWalletOwnedInputs(BRWallet *wallet, const BRTransaction *tx, uint32_t *count, uint32_t *print)
{
    uint8_t *pos = malloc(sizeof(uint32_t)*(tx->inCount ? tx->inCount : 1));
    uint32_t n = 0;
    UInt256 h;

    if (! pos) return 0;

    for (size_t i = 0; i < tx->inCount; i++) {
        BRTransaction *p = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        uint32_t k = tx->inputs[i].index;

        if (p && k < p->outCount && BRSetContains(wallet->allAddrs, p->outputs[k].address))
            UInt32SetLE(&pos[sizeof(uint32_t)*n++], (uint32_t)i);
    }

    BRSHA256(&h, pos, sizeof(uint32_t)*n);
    free(pos);
    *count = n;
    *print = UInt32GetLE(h.u8) & WALLET_SIG_PRINT;
    return 1;
}

static void _BRWalletSigCheckRecord(BRTransaction *tx, uint32_t count, uint32_t print)
{
    tx->walletSigOwned = count + 1;
    tx->walletSigCheck = (tx->walletSigCheck & WALLET_SIG_ALWAYS) | print;
}

// A confirmed tx going back to unconfirmed: whatever accepted it (its block) no longer stands.
static void _BRWalletSigCheckForget(BRTransaction *tx)
{
    tx->walletSigOwned = 0;
}

// A trusted registration: accepted as of now, for the wallet-owned input set it has now.
static void _BRWalletSigCheckTrust(BRWallet *wallet, BRTransaction *tx)
{
    uint32_t count = 0, print = 0;

    if (_BRWalletOwnedInputs(wallet, tx, &count, &print)) _BRWalletSigCheckRecord(tx, count, print);
}

// True when tx validly signs every wallet output it spends, now -- or needs no check: it is confirmed
// at a height the wallet proved (and `always` is not asked for). Checked at registration and again at
// every balance rebuild (cheaply: only when the wallet-owned input set differs from the one accepted),
// so neither the order transactions arrive in, nor the address window growing into a coin, nor a load
// from storage, nor a reorg lets an unsigned spend mark a wallet coin spent. Fails closed: a set it
// cannot determine is checked in full and not recorded. Caller holds wallet->lock.
static int _BRWalletSpendsSigned(BRWallet *wallet, BRTransaction *tx, int always)
{
    uint32_t count = 0, print = 0;
    int known;

    if (tx->blockHeight != TX_UNCONFIRMED && ! always && ! (tx->walletSigCheck & WALLET_SIG_ALWAYS)) return 1;
    known = _BRWalletOwnedInputs(wallet, tx, &count, &print);
    if (known && tx->walletSigOwned == count + 1 && (tx->walletSigCheck & WALLET_SIG_PRINT) == print) return 1;
    if (! _BRWalletInputsSigned(wallet, tx)) return 0;
    if (known) _BRWalletSigCheckRecord(tx, count, print);
    return 1;
}

// Keeps a non-wallet unconfirmed tx in allTx when the kept set stays within its bounds; returns 1 when
// kept (the wallet then owns tx), 0 when not (the caller still owns it). Caller holds wallet->lock.
static int _BRWalletKeepForeignTx(BRWallet *wallet, BRTransaction *tx)
{
    size_t size = BRTransactionSize(tx);

    if (BRSetCount(wallet->foreignTx) >= WALLET_FOREIGN_TX_MAX_COUNT ||
        size > WALLET_FOREIGN_TX_MAX_BYTES - wallet->foreignBytes) return 0;
    BRSetAdd(wallet->allTx, tx);
    BRSetAdd(wallet->foreignTx, tx);
    wallet->foreignBytes += size;
    return 1;
}

// Drops tx from the kept non-wallet set, if it is there. Caller holds wallet->lock, and removes tx
// from allTx itself.
static void _BRWalletForgetForeignTx(BRWallet *wallet, const BRTransaction *tx)
{
    if (BRSetRemove(wallet->foreignTx, tx)) {
        size_t size = BRTransactionSize(tx);
        wallet->foreignBytes = (size < wallet->foreignBytes) ? wallet->foreignBytes - size : 0;
    }
}

// Registers tx. checkInputs: an UNCONFIRMED tx that spends a wallet output must sign it validly
// (_BRWalletInputsSigned), or it is refused until a block delivers it. A peer can relay any unconfirmed
// tx and nothing else checks it, so without this a tx with a junk scriptSig would mark the wallet's coin
// spent and stand in for it as unconfirmed change. A refused tx -- this, or out of the money range -- is
// not kept at all.
// checkInputs: 0 trusted (accepted as of now, rechecked if its wallet-owned inputs change or a reorg
// unconfirms it), 1 checked while unconfirmed, 2 checked at any height.
// The return value is the legacy answer (see BRWallet.h) and does not say who owns tx; *outcome does
// (REGISTER-RESULT). It is read from the wallet's sets before the lock is released, so it says what the
// wallet holds as of this registration, never what a later lookup happens to find: the wallet owns tx
// exactly when tx itself -- not another record of its hash -- is in allTx.
// ownSend: a send this wallet is starting now (BR_WALLET_REGISTER_OWN_SEND). It passes the send gate (G2) before
// either of the two places below that put a record among the wallet's transactions -- the insert and the promote
// branch -- in this same hold of the lock, so of two sends registered at the same instant the second one's check
// sees the first one's insert. Refused by the gate, tx is not kept in any form.
static int _BRWalletSendGateRefuses(BRWallet *wallet, const BRTransaction *tx);

static int _BRWalletRegisterTx(BRWallet *wallet, BRTransaction *tx, int checkInputs, int ownSend,
                               BRWalletRegisterOutcome *outcome)
{
    int wasAdded = 0, r = 1;
    int gateClosed = 0;   // G2 refused tx (own-send mode only)
#ifdef SEND_GATE_RED_ALL_MODES
    ownSend = 1;   // comparison arm only (send_gate_kat): every registration is held back by the gate
#endif
    BRTransaction *const passed = tx;   // the caller's object (tx may be re-pointed at the wallet's record)
    BRWalletRegisterOutcome held = BR_WALLET_REGISTER_REFUSED;
    
    assert(wallet != NULL);
    assert(tx != NULL && BRTransactionIsSigned(tx));
    
    if (tx && BRTransactionIsSigned(tx)) {
        pthread_mutex_lock(&wallet->lock);

        if (! BRSetContains(wallet->allTx, tx)) {
            if (! _BRWalletTxMoneyRangeOK(tx) ||
                (checkInputs && ! _BRWalletSpendsSigned(wallet, tx, checkInputs == 2))) {
                r = 0;   // refused and not kept, at any height
            }
#ifndef SEND_GATE_RED_REGISTER
            else if (ownSend && _BRWalletSendGateRefuses(wallet, tx)) {
                r = 0;   // G2: not inserted, and not kept as a non-wallet record either
                gateClosed = 1;
            }
#endif
            else {
                if (checkInputs == 2) tx->walletSigCheck |= WALLET_SIG_ALWAYS;
                if (checkInputs == 0) _BRWalletSigCheckTrust(wallet, tx);

                if (_BRWalletContainsTx(wallet, tx)) {
                    // TODO: handle tx replacement with input sequence numbers
                    //       (for now, replacements appear invalid until confirmation)
                    BRSetAdd(wallet->allTx, tx);
                    _BRWalletInsertTx(wallet, tx);
                    _BRWalletUpdateBalance(wallet);
                    wasAdded = 1;
                }
                else { // keep track of unconfirmed non-wallet tx for invalid tx checks and child-pays-for-parent fees
#ifndef WALLET_FOREIGN_TX_BOUND_UNFIXED
                    // Kept only within the count and byte bounds; past them it is not kept, and the
                    // caller, which still owns it, releases it.
                    if (tx->blockHeight == TX_UNCONFIRMED) _BRWalletKeepForeignTx(wallet, tx);
#else
                    // Comparison arm only (wallet_foreign_tx_bound_kat); never defined in a production
                    // build. The earlier shape kept every one, without bound or release.
                    if (tx->blockHeight == TX_UNCONFIRMED) BRSetAdd(wallet->allTx, tx);
#endif
                    r = 0;
                }
            }
        }
#ifndef WALLET_FOREIGN_PROMOTE_UNFIXED
        else {
            // The wallet already holds a record of this hash. A held non-wallet record (foreignTx) that touches
            // the wallet's current address set (for example when a block is delivered again after new addresses
            // were generated) is moved into the wallet's transactions, with the same money-range and signature
            // checks a new tx takes.
            BRTransaction *rec = BRSetGet(wallet->allTx, tx);

            if (rec && BRSetContains(wallet->foreignTx, rec) && _BRWalletContainsTx(wallet, rec)) {
#ifndef WALLET_PROMOTE_SAME_RECORD_UNFIXED
                if (rec == tx && checkInputs == 0) checkInputs = 1;   // the wallet's own record passed back is registered as checked
#endif
                if (! _BRWalletTxMoneyRangeOK(rec) ||
                    (checkInputs && ! _BRWalletSpendsSigned(wallet, rec, checkInputs == 2))) {
                    r = 0;   // refused: the record stays as it was, held as non-wallet
                }
#ifndef SEND_GATE_RED_PROMOTE
                else if (ownSend && _BRWalletSendGateRefuses(wallet, rec)) {
                    r = 0;   // G2: not promoted; the record stays as it was, held as non-wallet
                    gateClosed = 1;
                }
#endif
                else {
                    if (checkInputs == 2) rec->walletSigCheck |= WALLET_SIG_ALWAYS;
                    if (checkInputs == 0) _BRWalletSigCheckTrust(wallet, rec);
                    _BRWalletForgetForeignTx(wallet, rec);
                    _BRWalletInsertTx(wallet, rec);
                    _BRWalletUpdateBalance(wallet);
                    tx = rec;   // the callbacks below are handed the wallet's record, not the caller's copy
                    wasAdded = 1;
                }
            }
        }
#endif

#ifndef REGISTER_RESULT_UNFIXED
        {
            BRTransaction *rec = BRSetGet(wallet->allTx, passed);

            if (rec == passed) held = (BRSetGet(wallet->foreignTx, passed) == passed) ? BR_WALLET_REGISTER_KEPT_FOREIGN
                                                                                      : BR_WALLET_REGISTER_KEPT;
            else if (rec) held = BR_WALLET_REGISTER_DUPLICATE;
        }
#else
        // Comparison arm only (register_result_kat); never defined in a production build. The earlier
        // shape: the only answer was the return value, so a caller read "held" from it.
        held = r ? BR_WALLET_REGISTER_KEPT : BR_WALLET_REGISTER_REFUSED;
#endif
        // The gate's refusal is reported wherever the caller still owns tx. When tx is the wallet's own
        // non-wallet record passed back, the wallet still owns it and the outcome must go on saying so.
        if (gateClosed && ! BRWalletRegisterOutcomeHeld(held)) held = BR_WALLET_REGISTER_GATE_CLOSED;
    
        pthread_mutex_unlock(&wallet->lock);
    }
    else r = 0;

    if (outcome) *outcome = held;

    if (wasAdded) {
        // when a wallet address is used in a transaction, generate a new address to replace it
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL, 0, 1);
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL, 1, 1);
        // Legacy P2PKH (scriptType 0) must walk forward too. In bloom mode this
        // extension lived in _peerRelayedTx behind `if (manager->bloomFilter != NULL)`,
        // which never runs in COMPACT_FILTERS_ONLY — so the legacy watched window
        // froze at its initial pregen and a legacy receive past that cushion was
        // silently missed (block never cfilter-matched). Extend it here,
        // mode-independent, alongside the segwit chain.
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL, 0, 0);
        BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL, 1, 0);
        // Extend the taproot (P2TR / BIP86) gap too, so when a taproot address is
        // used the next taproot window is generated into allAddrs and stays watched
        // by bloom + BIP158 (BRWalletAllAddrs). No-op until the BIP86 key is installed.
        if (wallet->hasTaprootKey) {
            BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL, 0, 2);
            BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL, 1, 2);
        }
#ifndef ACCOUNT_WINDOW_NOT_EXTENDED_UNFIXED
        // The account trees walk forward too, or their window would freeze where it was installed
        // (the legacy m/0H tree's fixed window is the shape NOT to copy): the other wallet app may
        // pay any address up to its own gap past the last used one. Skipped whole for a wallet
        // with no account tree.
        if (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_44) {
            BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT, 0, 3);
            BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT, 1, 3);
        }
        if (wallet->accounts & BR_WALLET_ACCOUNT_COINOMI_49) {
            BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT, 0, 4);
            BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT, 1, 4);
        }
#endif
        // ⚠️ KNOWN HAZARD — lock-release-then-use, SAME CLASS as the saveBlocks race
        // (fixed in seq/saveblocks-serialize-under-lock / the 2026-07-26 spec). wallet->lock
        // was released at :1610, yet these callbacks are handed the LIVE `tx` pointer — owned
        // by wallet->allTx, freeable under the lock by BRWalletRemoveTransaction — so a
        // concurrent free during the JNI serialize of `tx` is a UAF on the credit path.
        // NOT yet fixed here (no crash record; BRTransaction is ref-counted/shared, so the fix
        // differs from the block path) — tracked as its own spec/review/TSan item. DO NOT
        // extend this release-then-dispatch-a-live-pointer pattern to new callbacks/sites.
        if (wallet->balanceChanged) wallet->balanceChanged(wallet->callbackInfo, wallet->balance);
        if (wallet->txAdded) wallet->txAdded(wallet->callbackInfo, tx);
    }

    return r;
}

int BRWalletRegisterTransactionOutcome(BRWallet *wallet, BRTransaction *tx, BRWalletRegisterCheck check,
                                       BRWalletRegisterOutcome *outcome)
{
    int ownSend = (check == BR_WALLET_REGISTER_OWN_SEND);   // checked as TRUSTED, behind the send gate
    int checkInputs = (check == BR_WALLET_REGISTER_TRUSTED || ownSend) ? 0 : (check == BR_WALLET_REGISTER_UNPROVEN) ? 2 : 1;

    assert(outcome != NULL);   // the outcome is the only answer that says who owns tx (REGISTER-RESULT)

    return _BRWalletRegisterTx(wallet, tx, checkInputs, ownSend, outcome);
}

int BRWalletRegisterTransaction(BRWallet *wallet, BRTransaction *tx)
{
    return _BRWalletRegisterTx(wallet, tx, 1, 0, NULL);
}

int BRWalletRegisterTransactionTrusted(BRWallet *wallet, BRTransaction *tx)
{
    return _BRWalletRegisterTx(wallet, tx, 0, 0, NULL);
}

int BRWalletRegisterTransactionUnproven(BRWallet *wallet, BRTransaction *tx)
{
    return _BRWalletRegisterTx(wallet, tx, 2, 0, NULL);
}

static void _BRWalletUpdateTransactions(BRWallet *wallet, const UInt256 txHashes[], size_t txCount,
                                        uint32_t blockHeight, uint32_t timestamp, int unproven);

// BRWalletUpdateTransactions for heights the wallet has not proven itself (a server reported them): each
// record keeps being checked at its new height (WALLET_SIG_ALWAYS), so a server-reported confirmation
// cannot make an unsigned spend count; and only a tx still pending is updated, so a height the wallet
// proved (or one a peer delivered meanwhile) is never replaced by a server's.
void BRWalletUpdateTransactionsUnproven(BRWallet *wallet, const UInt256 txHashes[], size_t txCount,
                                        uint32_t blockHeight, uint32_t timestamp)
{
    _BRWalletUpdateTransactions(wallet, txHashes, txCount, blockHeight, timestamp, 1);
}

// removes a tx from the wallet and calls BRTransactionFree() on it, along with any tx that depend on its outputs
void BRWalletRemoveTransaction(BRWallet *wallet, UInt256 txHash)
{
    BRTransaction *tx, *t;
    UInt256 *hashes = NULL;
    int notifyUser = 0, recommendRescan = 0;

    assert(wallet != NULL);
    assert(! UInt256IsZero(txHash));
    pthread_mutex_lock(&wallet->lock);
    tx = BRSetGet(wallet->allTx, &txHash);

    if (tx) {
        array_new(hashes, 0);

        for (size_t i = array_count(wallet->transactions); i > 0; i--) { // find depedent transactions
            t = wallet->transactions[i - 1];
            if (t->blockHeight < tx->blockHeight) break;
            if (BRTransactionEq(tx, t)) continue;
            
            for (size_t j = 0; j < t->inCount; j++) {
                if (! UInt256Eq(t->inputs[j].txHash, txHash)) continue;
                array_add(hashes, t->txHash);
                break;
            }
        }
        
        if (array_count(hashes) > 0) {
            pthread_mutex_unlock(&wallet->lock);
            
            for (size_t i = array_count(hashes); i > 0; i--) {
                BRWalletRemoveTransaction(wallet, hashes[i - 1]);
            }
            
            BRWalletRemoveTransaction(wallet, txHash);
        }
        else {
            BRSetRemove(wallet->allTx, tx);
            _BRWalletForgetForeignTx(wallet, tx);
            
            for (size_t i = array_count(wallet->transactions); i > 0; i--) {
                if (! BRTransactionEq(wallet->transactions[i - 1], tx)) continue;
                array_rm(wallet->transactions, i - 1);
                break;
            }
            
            _BRWalletUpdateBalance(wallet);
            pthread_mutex_unlock(&wallet->lock);
            
            // if this is for a transaction we sent, and it wasn't already known to be invalid, notify user
            if (BRWalletAmountSentByTx(wallet, tx) > 0 && BRWalletTransactionIsValid(wallet, tx)) {
                recommendRescan = notifyUser = 1;
                
                for (size_t i = 0; i < tx->inCount; i++) { // only recommend a rescan if all inputs are confirmed
                    t = _BRWalletTxForRead(wallet, tx->inputs[i].txHash);
                    int confirmed = t && t->blockHeight != TX_UNCONFIRMED;
                    _BRWalletTxReadDone(t);
                    if (confirmed) continue;
                    recommendRescan = 0;
                    break;
                }
            }

            BRTransactionFree(tx);
            if (wallet->balanceChanged) wallet->balanceChanged(wallet->callbackInfo, wallet->balance);
            if (wallet->txDeleted) wallet->txDeleted(wallet->callbackInfo, txHash, notifyUser, recommendRescan);
        }
        
        array_free(hashes);
    }
    else pthread_mutex_unlock(&wallet->lock);
}

// returns the transaction with the given hash if it's been registered in the wallet
BRTransaction *BRWalletTransactionForHash(BRWallet *wallet, UInt256 txHash)
{
    BRTransaction *tx;
    
    assert(wallet != NULL);
    if (UInt256IsZero(txHash)) { return NULL;}
    pthread_mutex_lock(&wallet->lock);
    tx = BRSetGet(wallet->allTx, &txHash);
    pthread_mutex_unlock(&wallet->lock);
    return tx;
}

// A wallet transaction to READ outside the lock (4.1.2 row 5, K2): a deep copy taken under it, freed with
// _BRWalletTxReadDone. BRWalletTransactionForHash hands out the wallet's own object and releases the lock
// before it returns; BRWalletRemoveTransaction (the at-tip cleanup on a peer thread, a JNI remove) can free
// that object at any moment after, so reading a parent through it while walking a child was a
// use-after-free. WALLET_TX_WALK_UNFIXED keeps the old raw pointer for wallet_tx_walk_kat's red arm, and
// WALLET_TX_READ_HOOK lets that KAT act at the point the lookup has returned.
#ifdef WALLET_TX_READ_HOOK
void wallet_tx_read_hook(BRWallet *wallet, UInt256 txHash);
#endif
static BRTransaction *_BRWalletTxForRead(BRWallet *wallet, UInt256 txHash)
{
#ifdef WALLET_TX_WALK_UNFIXED
    BRTransaction *t = BRWalletTransactionForHash(wallet, txHash);
#else
    BRTransaction *t = BRWalletCopyTransactionForHash(wallet, txHash);
#endif
#ifdef WALLET_TX_READ_HOOK
    wallet_tx_read_hook(wallet, txHash);
#endif
    return t;
}

static void _BRWalletTxReadDone(BRTransaction *t)
{
#ifndef WALLET_TX_WALK_UNFIXED
    if (t) BRTransactionFree(t);
#else
    (void)t;
#endif
}

// true if no previous wallet transaction spends any of the given transaction's inputs, and no inputs are invalid
#define TX_VALID_BUDGET 10000   // transactions one validity question may visit, ancestors included
#define TX_VALID_DEPTH  100     // unconfirmed generations it may descend (relay policy stops at 25)

static int _BRWalletTxIsValid(BRWallet *wallet, const BRTransaction *tx, int depth, int *budget);

int BRWalletTransactionIsValid(BRWallet *wallet, const BRTransaction *tx)
{
    int budget = TX_VALID_BUDGET;

    return _BRWalletTxIsValid(wallet, tx, TX_VALID_DEPTH, &budget);
}

// The validity walk visits unconfirmed ancestors, which a peer can chain without limit: it is bounded
// in depth (the stack) and in total visits (`budget`, shared by the whole question, so shared ancestors
// cannot multiply the work), and a question that runs out of either is answered "not valid" -- no valid
// unconfirmed tx has an ancestry near those bounds.
static int _BRWalletTxIsValid(BRWallet *wallet, const BRTransaction *tx, int depth, int *budget)
{
    BRTransaction *t;
    int r = 1;

    assert(wallet != NULL);
    assert(tx != NULL);
    if (depth <= 0 || --*budget < 0) return 0;
    if (!BRTransactionIsSigned(tx)) {
        return 0;
    }
    if (! _BRWalletTxMoneyRangeOK(tx)) return 0;

    // TODO: XXX attempted double spends should cause conflicted tx to remain unverified until they're confirmed
    // TODO: XXX conflicted tx with the same wallet outputs should be presented as the same tx to the user

    if (tx && tx->blockHeight == TX_UNCONFIRMED) { // only unconfirmed transactions can be invalid
        pthread_mutex_lock(&wallet->lock);

        if (! BRSetContains(wallet->allTx, tx)) {
            for (size_t i = 0; r && i < tx->inCount; i++) {
                if (BRSetContains(wallet->spentOutputs, &tx->inputs[i]))
                    r = 0;
            }
            // an unconfirmed tx that spends a wallet coin without validly signing it is no valid tx
            if (r && ! _BRWalletInputsSigned(wallet, tx)) r = 0;
        }
        else if (BRSetContains(wallet->invalidTx, tx))
            r = 0;

        pthread_mutex_unlock(&wallet->lock);

        for (size_t i = 0; r && i < tx->inCount; i++) {
            t = _BRWalletTxForRead(wallet, tx->inputs[i].txHash);
            if (t && ! _BRWalletTxIsValid(wallet, t, depth - 1, budget))
                r = 0;
            _BRWalletTxReadDone(t);
        }
    }
    
    return r;
}

// REPUBLISH-ANCESTRY. Bounds of one ancestry question: input visits, and unconfirmed generations it may
// descend (TX_VALID_DEPTH's reasoning: a peer can relay a chain without limit, and the stack must not
// follow it). A question that runs out of either is answered "not complete".
#define ANCESTRY_WALK_BUDGET 10000
#define ANCESTRY_WALK_DEPTH  100

// Puts tx behind its unconfirmed wallet ancestors in hashes. Returns 1 when tx is in hashes afterwards
// (written now, or already there from another path), 0 when it could not be: an ancestor could not be,
// the buffer is full, or a bound ran out. A transaction is written only after every one of its
// unconfirmed wallet parents, so whatever is in hashes at any moment is parents first and names no
// transaction without its ancestors. Caller holds wallet->lock.
static int _BRWalletAncestryAdd(BRWallet *wallet, const BRTransaction *tx, UInt256 hashes[], size_t hashesCount,
                                size_t *count, int depth, int *budget)
{
    for (size_t i = 0; i < *count; i++) {
        if (UInt256Eq(hashes[i], tx->txHash)) return 1;
    }

    if (depth <= 0 || BRSetContains(wallet->invalidTx, tx)) return 0;

#ifndef ANCESTRY_WALK_UNFIXED
    for (size_t i = 0; i < tx->inCount; i++) {
        BRTransaction *p;

        if (--*budget < 0) return 0;
        p = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        // Not held, confirmed, or a kept record that is not one of the wallet's transactions: nothing
        // of the wallet's to publish first.
        if (! p || p->blockHeight != TX_UNCONFIRMED || BRSetContains(wallet->foreignTx, p)) continue;
        if (! _BRWalletAncestryAdd(wallet, p, hashes, hashesCount, count, depth - 1, budget)) return 0;
    }
#else
    // RED ARM SEAM (unconfirmed_ancestry_kat): the re-publish before the rule, the send alone.
    (void)budget;
#endif

    if (*count >= hashesCount) return 0;
    hashes[(*count)++] = tx->txHash;
    return 1;
}

// REPUBLISH-ANCESTRY: what re-publishing the wallet's unconfirmed transaction txHash must publish, in
// order (BRWallet.h has the contract). Returns the number of hashes written.
size_t BRWalletUnconfirmedAncestry(BRWallet *wallet, UInt256 txHash, UInt256 hashes[], size_t hashesCount,
                                   int *complete)
{
    size_t count = 0;
    int budget = ANCESTRY_WALK_BUDGET, whole = 0;
    BRTransaction *tx;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    tx = BRSetGet(wallet->allTx, &txHash);

    if (tx && hashes && hashesCount > 0 && tx->blockHeight == TX_UNCONFIRMED &&
        ! BRSetContains(wallet->foreignTx, tx)) {
        whole = _BRWalletAncestryAdd(wallet, tx, hashes, hashesCount, &count, ANCESTRY_WALK_DEPTH, &budget);
    }

    pthread_mutex_unlock(&wallet->lock);
    if (complete) *complete = whole;
    return count;
}

// true if tx cannot be immediately spent (i.e. if it or an input tx can be replaced-by-fee)
int BRWalletTransactionIsPending(BRWallet *wallet, const BRTransaction *tx)
{
    BRTransaction *t;
    time_t now = time(NULL);
    uint32_t blockHeight;
    int r = 0;
    
    assert(wallet != NULL);
    assert(tx != NULL && BRTransactionIsSigned(tx));
    pthread_mutex_lock(&wallet->lock);
    blockHeight = wallet->blockHeight;
    pthread_mutex_unlock(&wallet->lock);

    if (tx && tx->blockHeight == TX_UNCONFIRMED) { // only unconfirmed transactions can be postdated
        if (BRTransactionSize(tx) > TX_MAX_SIZE) r = 1; // check transaction size is under TX_MAX_SIZE
        
        for (size_t i = 0; ! r && i < tx->inCount; i++) {
            if (tx->inputs[i].sequence < UINT32_MAX - 1) r = 1; // check for replace-by-fee
            if (tx->inputs[i].sequence < UINT32_MAX && tx->lockTime < TX_MAX_LOCK_HEIGHT &&
                tx->lockTime > blockHeight + 1) r = 1; // future lockTime
            if (tx->inputs[i].sequence < UINT32_MAX && tx->lockTime > now) r = 1; // future lockTime
        }
        
        for (size_t i = 0; ! r && i < tx->outCount; i++) { // check that no outputs are dust
            if (tx->outputs[i].amount < TX_MIN_OUTPUT_AMOUNT) r = 1;
        }
        
        for (size_t i = 0; ! r && i < tx->inCount; i++) { // check if any inputs are known to be pending
            t = _BRWalletTxForRead(wallet, tx->inputs[i].txHash);
            if (t && BRWalletTransactionIsPending(wallet, t)) r = 1;
            _BRWalletTxReadDone(t);
        }
    }
    
    return r;
}

// true if tx is considered 0-conf safe (valid and not pending, timestamp is greater than 0, and no unverified inputs)
int BRWalletTransactionIsVerified(BRWallet *wallet, const BRTransaction *tx)
{
    BRTransaction *t;
    int r = 1;

    assert(wallet != NULL);
    assert(tx != NULL && BRTransactionIsSigned(tx));

    if (tx && tx->blockHeight == TX_UNCONFIRMED) { // only unconfirmed transactions can be unverified
        if (tx->timestamp == 0 || ! BRWalletTransactionIsValid(wallet, tx) ||
            BRWalletTransactionIsPending(wallet, tx)) r = 0;
            
        for (size_t i = 0; r && i < tx->inCount; i++) { // check if any inputs are known to be unverified
            t = _BRWalletTxForRead(wallet, tx->inputs[i].txHash);
            if (t && ! BRWalletTransactionIsVerified(wallet, t)) r = 0;
            _BRWalletTxReadDone(t);
        }
    }
    
    return r;
}

// The send gate's mark takes heights only: TX_UNCONFIRMED is a stamp, and nothing above it is a height either.
static int _BRWalletIsMarkHeight(uint32_t blockHeight)
{
#ifdef SEND_GATE_RED_MARK_RANGE
    return blockHeight != TX_UNCONFIRMED;   // comparison arm only (send_gate_kat)
#else
    return blockHeight < TX_UNCONFIRMED;
#endif
}

// The send gate: txHash's present height was written on a server's word. Caller holds wallet->lock.
static void _BRWalletHeightUnproven(BRWallet *wallet, UInt256 txHash)
{
    for (size_t i = array_count(wallet->unprovenHeights); i > 0; i--) {
        if (UInt256Eq(wallet->unprovenHeights[i - 1], txHash)) return;
    }
    array_add(wallet->unprovenHeights, txHash);
}

// The send gate: txHash's height is the wallet's own again (proven, or taken away). Caller holds wallet->lock.
static void _BRWalletHeightProven(BRWallet *wallet, UInt256 txHash)
{
    for (size_t i = array_count(wallet->unprovenHeights); i > 0; i--) {
        if (UInt256Eq(wallet->unprovenHeights[i - 1], txHash)) array_rm(wallet->unprovenHeights, i - 1);
    }
}

// set the block heights and timestamps for the given transactions
// use height TX_UNCONFIRMED and timestamp 0 to indicate a tx should remain marked as unverified (not 0-conf safe)
// BRWalletUpdateTransactions, and its unproven form (`unproven` != 0, a height a server reported): each record is
// marked WALLET_SIG_ALWAYS and only a still-pending record is updated -- both decided inside this one critical section,
// so a height the wallet proved, or one a peer delivers concurrently, is never replaced by a server's.
static void _BRWalletUpdateTransactions(BRWallet *wallet, const UInt256 txHashes[], size_t txCount,
                                        uint32_t blockHeight, uint32_t timestamp, int unproven)
{
    BRTransaction *tx;
    UInt256 hashes[BR_VLA_LEN(txCount)];
    int needsUpdate = 0;
    uint32_t oldHeight;
    size_t i, j, k;

    assert(wallet != NULL);
    assert(txHashes != NULL || txCount == 0);
    pthread_mutex_lock(&wallet->lock);

    // TX_UNCONFIRMED (INT32_MAX) is a stamp, not a height: the peer manager uses it to set or clear
    // an unconfirmed tx's timestamp, and it must never become the wallet's notion of the tip.
    if (! unproven && blockHeight != TX_UNCONFIRMED && blockHeight > wallet->blockHeight) {
        wallet->blockHeight = blockHeight;
        // a held coin-generation output may have reached maturity at this height
        if (wallet->coinbaseOutputs > 0 && blockHeight >= wallet->nextMaturityHeight) needsUpdate = 1;
    }
#ifndef SEND_GATE_RED_MARK_PROVEN
    // A height the wallet proved is a block it verified: the send gate's mark is never below it.
    if (! unproven && _BRWalletIsMarkHeight(blockHeight) && blockHeight > wallet->verifiedMark) wallet->verifiedMark = blockHeight;
#endif

    for (i = 0, j = 0; txHashes && i < txCount; i++) {
        tx = BRSetGet(wallet->allTx, &txHashes[i]);
        // The send gate: a proven update is the wallet's own word on this hash, whatever it says, so a height a
        // server wrote earlier no longer stands in for it (also when the proven height equals the reported one).
        if (tx && ! unproven) _BRWalletHeightProven(wallet, txHashes[i]);
        if (! tx || (tx->blockHeight == blockHeight && tx->timestamp == timestamp)) continue;
        if (unproven) {
#ifndef SERVER_HEIGHT_OVERWRITE_UNFIXED
            if (tx->blockHeight != TX_UNCONFIRMED) continue;   // never replaces a height the wallet proved
#endif
            tx->walletSigCheck |= WALLET_SIG_ALWAYS;
        }
        oldHeight = tx->blockHeight;
        tx->timestamp = timestamp;
        tx->blockHeight = blockHeight;
        if (unproven && blockHeight != TX_UNCONFIRMED) _BRWalletHeightUnproven(wallet, txHashes[i]);
        if (oldHeight != TX_UNCONFIRMED && blockHeight == TX_UNCONFIRMED) _BRWalletSigCheckForget(tx);
        
        if (_BRWalletContainsTx(wallet, tx)) {
            for (k = array_count(wallet->transactions); k > 0; k--) { // remove and re-insert tx to keep wallet sorted
                if (! BRTransactionEq(wallet->transactions[k - 1], tx)) continue;
                array_rm(wallet->transactions, k - 1);
                _BRWalletInsertTx(wallet, tx);
                break;
            }
            
            hashes[j++] = txHashes[i];
            // re-evaluate the balance when the tx was withheld (pending/invalid), when it is a
            // coin-generation tx (its maturity is keyed on the height just stamped), or when an
            // already-confirmed tx moved to a different height (height-keyed credit rules).
            if (BRSetContains(wallet->pendingTx, tx) || BRSetContains(wallet->invalidTx, tx) ||
                _BRTxIsCoinbase(tx) || (oldHeight != TX_UNCONFIRMED && oldHeight != blockHeight)) needsUpdate = 1;
        }
        else if (blockHeight != TX_UNCONFIRMED && ! wallet->hasLegacyKey) {
            // Remove confirmed non-wallet tx — but NOT in dual-key wallets.
            // Dual-key wallets have saved transactions from the old key tree
            // whose parent/child relationships are needed for correct send
            // amount calculation. Removing a parent tx causes
            // BRWalletAmountSentByTx to return 0, making sends disappear.
            BRSetRemove(wallet->allTx, tx);
            _BRWalletForgetForeignTx(wallet, tx);
            BRTransactionFree(tx);
        }
    }
    
    if (needsUpdate) _BRWalletUpdateBalance(wallet);
    pthread_mutex_unlock(&wallet->lock);
    if (j > 0 && wallet->txUpdated) wallet->txUpdated(wallet->callbackInfo, hashes, j, blockHeight, timestamp);
}

void BRWalletUpdateTransactions(BRWallet *wallet, const UInt256 txHashes[], size_t txCount, uint32_t blockHeight,
                                uint32_t timestamp)
{
    _BRWalletUpdateTransactions(wallet, txHashes, txCount, blockHeight, timestamp, 0);
}

// marks all transactions confirmed after blockHeight as unconfirmed (useful for chain re-orgs)
void BRWalletSetTxUnconfirmedAfter(BRWallet *wallet, uint32_t blockHeight)
{
    size_t i, j, count;
    
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    wallet->blockHeight = blockHeight;
#ifndef SEND_GATE_RED_REORG
    // The send gate's mark follows the heights taken away below, in this same hold of the lock: nothing above
    // the join height is verified any more.
    if (_BRWalletIsMarkHeight(blockHeight)) wallet->verifiedMark = blockHeight;
#endif
    count = i = array_count(wallet->transactions);
    while (i > 0 && wallet->transactions[i - 1]->blockHeight > blockHeight) i--;
    count -= i;

    UInt256 hashes[BR_VLA_LEN(count)];

    for (j = 0; j < count; j++) {
        wallet->transactions[i + j]->blockHeight = TX_UNCONFIRMED;
        _BRWalletHeightProven(wallet, wallet->transactions[i + j]->txHash);   // no height left to be unproven
        _BRWalletSigCheckForget(wallet->transactions[i + j]);   // its block no longer accepts it
        hashes[j] = wallet->transactions[i + j]->txHash;
    }
    
    if (count > 0) _BRWalletUpdateBalance(wallet);
    pthread_mutex_unlock(&wallet->lock);
    if (count > 0 && wallet->txUpdated) wallet->txUpdated(wallet->callbackInfo, hashes, count, TX_UNCONFIRMED, 0);
}

// records the chain tip as the peer manager knows it: the height of its last verified block, never
// an estimate. Not monotonic -- a lower tip is accepted (reorg, rescan) and simply makes a young
// coin-generation output unspendable again, the safe side. The balance is rebuilt only when the new
// tip can change it: no coin-generation output held -> O(1) return (the common case, so a batch of
// thousands of headers costs nothing here); tip did not fall and no held output reached maturity ->
// return; otherwise rebuild. balanceChanged fires only if the spendable balance actually changed,
// after the wallet lock is released. May be called with the peer manager's lock held (the existing
// manager -> wallet order); never calls back into the caller while holding wallet->lock.
void BRWalletSetBlockHeight(BRWallet *wallet, uint32_t blockHeight)
{
    uint64_t oldBalance = 0, newBalance = 0;
    uint32_t oldHeight;
    int changed = 0;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    oldHeight = wallet->blockHeight;
    wallet->blockHeight = blockHeight;
    // The send gate's mark only rises here. Whoever moves the tip back says separately how far the mark falls
    // (BRWalletLowerVerifiedMark): this call alone cannot tell a tip that fell from one reported late.
    if (_BRWalletIsMarkHeight(blockHeight) && blockHeight > wallet->verifiedMark) wallet->verifiedMark = blockHeight;

    if (wallet->coinbaseOutputs > 0 && ! (blockHeight >= oldHeight && blockHeight < wallet->nextMaturityHeight)) {
        oldBalance = wallet->balance;
        _BRWalletUpdateBalance(wallet);
        newBalance = wallet->balance;
        changed = (newBalance != oldBalance);
    }

    pthread_mutex_unlock(&wallet->lock);
    if (changed && wallet->balanceChanged) wallet->balanceChanged(wallet->callbackInfo, newBalance);
}

// ---- the send gate (BRSendGate.h) ----------------------------------------------------------------------------
//
// One rule, read under wallet->lock by G1 (the signer), G2 (the registration) and G3 (the publish).
// Comparison arms for send_gate_kat only, never defined in a production build:
//   SEND_GATE_RED_CURRENT_TIP      confirmations are counted against the current tip, not the verified mark
//   SEND_GATE_RED_HISTORY          "history complete" is not asked
//   SEND_GATE_RED_INVALID          a transaction the wallet holds as invalid closes the gate
//   SEND_GATE_RED_ANY_TX           a transaction closes the gate whether or not it spends a wallet coin
//   SEND_GATE_RED_INERT_DEFAULT    the PR 1 shape: the gate is not enforced until the platform first states the
//                                  history, so a platform that never does sends as if there were no gate (BRWalletNew)
//   SEND_GATE_RED_ALL_MODES        every registration mode is held back, not only the own-send mode
//   SEND_GATE_RED_REGISTER         G2 is skipped at the insert        (_BRWalletRegisterTx)
//   SEND_GATE_RED_PROMOTE          G2 is skipped at the promote branch (_BRWalletRegisterTx)
//   SEND_GATE_RED_REORG            a reorg does not lower the mark     (BRWalletSetTxUnconfirmedAfter)
//   SEND_GATE_RED_MARK_PROVEN      a height the wallet proved does not raise the mark (_BRWalletUpdateTransactions)
//   SEND_GATE_RED_MARK_RANGE       a value above TX_UNCONFIRMED is taken as the mark    (_BRWalletIsMarkHeight)
//   SEND_GATE_RED_LOWER            BRWalletLowerVerifiedMark lowers nothing
//   SEND_GATE_RED_UNPROVEN         a height a server reported counts as a proven one    (_BRWalletSendGateConfirmations)
//   SEND_GATE_RED_MANAGER_MARK     the peer manager does not lower the mark when it moves its tip back (BRPeerManager.c)
//   SEND_GATE_RED_PUBLISH_DEREF    a refused publish reads tx again after the manager lock is released (BRPeerManager.c)
//   SEND_GATE_RED_SIGNER           G1 is skipped                       (BRSpendGate.h)
//   SEND_GATE_RED_PUBLISH          G3 is skipped at the two publish entries        (BRPeerManager.c)
//   SEND_GATE_RED_REQUESTED        _peerRequestedTx registers as before and serves (BRPeerManager.c)
//   SEND_GATE_RED_HASTX_LISTED     _peerHasTx registers a listed object as before  (BRPeerManager.c)
//   SEND_GATE_RED_HASTX_RECORD     _peerHasTx registers the wallet's own record as an own send (BRPeerManager.c)

// True when an input of tx spends an output, paid to one of this wallet's addresses, of a transaction the
// wallet holds (the question _BRWalletOwnedInputs asks). Caller holds wallet->lock.
static int _BRWalletTxSpendsWalletCoin(BRWallet *wallet, const BRTransaction *tx)
{
    for (size_t i = 0; i < tx->inCount; i++) {
        BRTransaction *p = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        uint32_t k = tx->inputs[i].index;

        if (p && k < p->outCount && BRSetContains(wallet->allAddrs, p->outputs[k].address)) return 1;
    }

    return 0;
}

// Confirmations of one of the wallet's transactions, for the gate: counted against the mark, and none at all
// for a height the wallet did not prove itself. Caller holds wallet->lock.
static uint32_t _BRWalletSendGateConfirmations(BRWallet *wallet, const BRTransaction *t, uint32_t mark)
{
#ifndef SEND_GATE_RED_UNPROVEN
    if (t->blockHeight != TX_UNCONFIRMED) {
        for (size_t i = array_count(wallet->unprovenHeights); i > 0; i--) {
            if (UInt256Eq(wallet->unprovenHeights[i - 1], t->txHash)) return 0;
        }
    }
#endif
    return BRSendGateConfirmations(t->blockHeight, mark);
}

// The gate for the wallet. Caller holds wallet->lock.
static BRSendGateAnswer _BRWalletSendGate(BRWallet *wallet)
{
    BRSendGateAnswer a = { BR_SEND_GATE_OPEN, UINT256_ZERO, 0, wallet->sendGateEnforced };
#ifdef SEND_GATE_RED_CURRENT_TIP
    uint32_t mark = wallet->blockHeight;
#else
    uint32_t mark = wallet->verifiedMark;
#endif

#ifndef SEND_GATE_RED_HISTORY
    if (! wallet->historyComplete) {
        a.state = BR_SEND_GATE_HISTORY_INCOMPLETE;
        return a;
    }
#endif

    // Newest first, so that of several sends with the same count the latest is named.
    for (size_t i = array_count(wallet->transactions); i > 0; i--) {
        const BRTransaction *t = wallet->transactions[i - 1];
        uint32_t n = _BRWalletSendGateConfirmations(wallet, t, mark);

        if (n >= BR_SEND_GATE_CONFIRMATIONS) continue;
#ifndef SEND_GATE_RED_INVALID
        if (BRSetContains(wallet->invalidTx, t)) continue;       // the chain or an earlier transaction beat it
#endif
#ifndef SEND_GATE_RED_ANY_TX
        if (! _BRWalletTxSpendsWalletCoin(wallet, t)) continue;  // a receive: not a send of this wallet
#endif
        if (a.state == BR_SEND_GATE_OPEN || n < a.confirmations) {
            a.state = BR_SEND_GATE_WAITING;
            a.txHash = t->txHash;
            a.confirmations = n;
        }
    }

    return a;
}

// The gate for one transaction. Caller holds wallet->lock.
static BRSendGateTxAnswer _BRWalletSendGateForTx(BRWallet *wallet, const BRTransaction *tx)
{
    BRSendGateTxAnswer a;
    BRTransaction *rec = BRSetGet(wallet->allTx, tx);

    a.gate = _BRWalletSendGate(wallet);
    a.held = (rec && ! BRSetContains(wallet->foreignTx, rec));   // one of the wallet's transactions, not a kept non-wallet record
    a.heldValid = (a.held && ! BRSetContains(wallet->invalidTx, rec));
    a.spendsWalletCoin = _BRWalletTxSpendsWalletCoin(wallet, tx);

    if (a.held) a.verdict = BR_SEND_GATE_TX_MAY_START;           // already counted: a republish, not a new send
    else if (a.gate.state == BR_SEND_GATE_HISTORY_INCOMPLETE) a.verdict = BR_SEND_GATE_TX_HISTORY_INCOMPLETE;
    else if (a.spendsWalletCoin && a.gate.state == BR_SEND_GATE_WAITING) a.verdict = BR_SEND_GATE_TX_WAIT;
    else a.verdict = BR_SEND_GATE_TX_MAY_START;

    return a;
}

// True when the gate is enforced on this wallet. Caller holds wallet->lock.
static int _BRWalletSendGateIsEnforced(BRWallet *wallet)
{
    return wallet->sendGateEnforced;
}

// G2's question: may tx NOT be put among the wallet's transactions now? Caller holds wallet->lock.
static int _BRWalletSendGateRefuses(BRWallet *wallet, const BRTransaction *tx)
{
    if (! _BRWalletSendGateIsEnforced(wallet)) return 0;
    return _BRWalletSendGateForTx(wallet, tx).verdict != BR_SEND_GATE_TX_MAY_START;
}

BRSendGateAnswer BRWalletSendGate(BRWallet *wallet)
{
    BRSendGateAnswer a;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    a = _BRWalletSendGate(wallet);
    pthread_mutex_unlock(&wallet->lock);
    return a;
}

BRSendGateTxAnswer BRWalletSendGateForTx(BRWallet *wallet, const BRTransaction *tx)
{
    BRSendGateTxAnswer a;

    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);
    a = _BRWalletSendGateForTx(wallet, tx);
    pthread_mutex_unlock(&wallet->lock);
    return a;
}

int BRWalletSendGateSignerAllows(BRWallet *wallet, const BRTransaction *tx)
{
    int r;

    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);
    r = ! _BRWalletSendGateRefuses(wallet, tx);
    pthread_mutex_unlock(&wallet->lock);
    return r;
}

int BRWalletSendGatePublishAllows(BRWallet *wallet, const BRTransaction *tx, int *isWalletsObject)
{
    int r = 1;

    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);
    // Who owns tx, decided here while the wallet's record cannot go away, by identity alone.
    if (isWalletsObject) *isWalletsObject = (BRSetGet(wallet->allTx, tx) == tx);

    if (_BRWalletSendGateIsEnforced(wallet)) {
        BRSendGateTxAnswer a = _BRWalletSendGateForTx(wallet, tx);

        // A transaction that spends a wallet coin goes out only when the wallet holds it as valid: a send that
        // skipped the registration (G2) never reaches the wire. While the history is not complete the wallet
        // cannot tell whose coins a transaction spends, so nothing it does not hold goes out.
        if (a.held) r = (a.heldValid || ! a.spendsWalletCoin);
        else r = (a.gate.state != BR_SEND_GATE_HISTORY_INCOMPLETE && ! a.spendsWalletCoin);
    }

    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// For the platform only: nothing in the core calls this or BRWalletClearHistoryComplete.
void BRWalletSetHistoryComplete(BRWallet *wallet)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    wallet->historyComplete = 1;
    wallet->sendGateEnforced = 1;
    pthread_mutex_unlock(&wallet->lock);
}

void BRWalletClearHistoryComplete(BRWallet *wallet)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    wallet->historyComplete = 0;
    wallet->sendGateEnforced = 1;
    pthread_mutex_unlock(&wallet->lock);
}

int BRWalletHistoryComplete(BRWallet *wallet)
{
    int r;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    r = wallet->historyComplete;
    pthread_mutex_unlock(&wallet->lock);
    return r;
}

int BRWalletSendGateEnforced(BRWallet *wallet)
{
    int r;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    r = wallet->sendGateEnforced;
    pthread_mutex_unlock(&wallet->lock);
    return r;
}

uint32_t BRWalletVerifiedMark(BRWallet *wallet)
{
    uint32_t mark;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    mark = wallet->verifiedMark;
    pthread_mutex_unlock(&wallet->lock);
    return mark;
}

// For the peer manager: nothing above height is verified on the chain it follows now. Never raises the mark.
void BRWalletLowerVerifiedMark(BRWallet *wallet, uint32_t height)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
#ifndef SEND_GATE_RED_LOWER
    if (height < wallet->verifiedMark) wallet->verifiedMark = height;
#else
    (void)height;
#endif
    pthread_mutex_unlock(&wallet->lock);
}

// For the platform only, at load: the mark it saved beside the transaction checkpoint. Never lowers the mark.
void BRWalletSeedVerifiedMark(BRWallet *wallet, uint32_t mark)
{
    assert(wallet != NULL);
    if (mark >= TX_UNCONFIRMED) return;   // not a height
    pthread_mutex_lock(&wallet->lock);
    if (mark > wallet->verifiedMark) wallet->verifiedMark = mark;
    pthread_mutex_unlock(&wallet->lock);
}

// ---- "Cancel this send" (BRCancelSend.h) ---------------------------------------------------------------------
//
// The plan, the build-and-sign half and the swap half. BRWalletCancelPlan is public and read-only. The two
// halves are declared in BRWalletCancelSwap.h for the peer manager only: BRPeerManagerCancelSend is the one
// caller of each, and it runs the swap inside its own lock (the publish list points at wallet transactions).
//
// Nothing here asks the spend guard or the send gate, and nothing here is reached by any other signer: the
// guard, the gate and coin selection are as they were.
//
// Comparison arms for cancel_send_kat only, never defined in a production build:
//   CANCEL_SEND_RED_ASSET_INPUT     an output the wallet's asset list names qualifies as a cancel input
//   CANCEL_SEND_RED_TX_LOCAL        the funding-transaction rule for an asset or DigiDollar send is not asked
//   CANCEL_SEND_RED_LAST_OUTPUT     the last output of a funding transaction that carries asset data qualifies
//   CANCEL_SEND_RED_LATER_APPROVAL  the sends built on the send are not compared with the ones the user approved
//   CANCEL_SEND_RED_FOREIGN_OUTPUT  the cancel's one output is not checked to pay this wallet's change chain
//   CANCEL_SEND_RED_SECOND_CHECK    the swap checks nothing again
//   CANCEL_SEND_RED_NO_PURGE        the swap runs under the wallet lock alone, with no purge (BRPeerManager.c)
// CANCEL_SEND_KAT_HOOK (host KAT only) adds two hooks: one that may replace the cancel's address before it is
// checked (here), and one between the claim and the swap, where another thread could act (BRPeerManager.c).

#ifdef CANCEL_SEND_KAT_HOOK
void cancel_send_kat_address_hook(BRAddress *addr);   // host KAT only; never defined in a production build
#endif

#define CANCEL_OUTPUT_SCRIPT_LEN 22   // the one output pays a BIP84 change address: P2WPKH

// What the first check works out. inputIdx: the positions in the send's inputs that qualify, in its order.
// later: the txids of the wallet transactions built on the send, parents before children as found.
typedef struct {
    size_t *inputIdx, inputCount, vsize;
    uint64_t inputTotal, fee, amount;
    UInt256 *later;
    size_t laterCount;
} _BRCancelWork;

static void _BRCancelWorkFree(_BRCancelWork *work)
{
    free(work->inputIdx);
    free(work->later);
    memset(work, 0, sizeof(*work));
}

// 1 when the wallet's asset list, the asset layer's registrations or an asset instruction of p itself names
// output n of p. assetUtxos is rebuilt from every valid transaction and is not pruned of spends, so it still
// answers for an outpoint the wallet holds as spent. Caller holds wallet->lock.
static int _BRWalletCancelOutputIsAsset(BRWallet *wallet, const BRTransaction *p, uint32_t n)
{
#ifdef CANCEL_SEND_RED_ASSET_INPUT
    (void)wallet; (void)p; (void)n;
    return 0;   // comparison arm only
#else
    BRUTXO o = { p->txHash, n };

    return BRWalletUtxoIsAsset(wallet, &o) || _BRWalletIsAssetOverride(wallet, p->txHash, n) ||
           BRTxOutputIsAsset(p, &p->outputs[n]);
#endif
}

// 1 when x is a DigiAsset or DigiDollar send: it carries asset data (decided or not) or the DigiDollar
// marker, or one of its inputs spends a token output. Caller holds wallet->lock.
static int _BRWalletCancelIsTokenSend(BRWallet *wallet, const BRTransaction *x)
{
    if (BRTxAssetCarrier(x, NULL) != DA_TX_NONE || BRDigiDollarTxMarked(x)) return 1;

    for (size_t i = 0; i < x->inCount; i++) {
        BRTransaction *p = BRSetGet(wallet->allTx, &x->inputs[i].txHash);
        uint32_t n = x->inputs[i].index;

        if (p && n < p->outCount && (_BRWalletCancelOutputIsAsset(wallet, p, n) || _BRTxOutputOneFamilyHeld(p, n))) return 1;
    }

    return 0;
}

// 1 when input i of x is a plain coin a cancel of x may spend (BRCancelSend.h has the rules). Not keyed by
// key tree: the questions are who holds the funding transaction, what its output is and what it carries.
// Caller holds wallet->lock.
static int _BRWalletCancelInputQualifies(BRWallet *wallet, const BRTransaction *x, size_t i, int xIsToken)
{
    BRTransaction *p = BRSetGet(wallet->allTx, &x->inputs[i].txHash);
    uint32_t n = x->inputs[i].index;
    const BRTxOutput *out;

    if (! p || n >= p->outCount || BRSetContains(wallet->foreignTx, p)) return 0;      // not one of the wallet's
    if (p->blockHeight >= TX_UNCONFIRMED || BRSetContains(wallet->invalidTx, p)) return 0;   // no height, or beaten

    for (size_t k = array_count(wallet->unprovenHeights); k > 0; k--) {                 // a height a server reported
        if (UInt256Eq(wallet->unprovenHeights[k - 1], p->txHash)) return 0;
    }

    if (_BRTxIsCoinbase(p) && wallet->blockHeight < p->blockHeight + _BRCoinbaseMaturity(p->blockHeight)) return 0;
    out = &p->outputs[n];
    if (out->address[0] == '\0' || ! _BRWalletIsDerivedLocked(wallet, out->address)) return 0;   // not ours to sign
    if (! _BRWalletOutputSignable(out) || out->amount == 0 || out->amount > MAX_MONEY) return 0;
    if (_BRWalletCancelOutputIsAsset(wallet, p, n) || _BRTxOutputOneFamilyHeld(p, n)) return 0;
#ifndef CANCEL_SEND_RED_LAST_OUTPUT
    // Implicit change, for EVERY send: DigiAssets credits the units no instruction assigns to the LAST output
    // of the transfer, and nothing in that transaction's instructions names it. The wallet's lists know such
    // an output only once asset detection has reached it, and a plain send built before that could have taken
    // it as a coin. A cancel is a new broadcast: re-spending it as plain DGB would burn the units. So the last
    // output of a funding transaction that carries asset data (decided or not) is never a cancel input,
    // whatever the lists say and whatever kind of send is being cancelled.
    if (n + 1 == p->outCount && BRTxAssetCarrier(p, NULL) != DA_TX_NONE) return 0;
#endif
#ifndef CANCEL_SEND_RED_TX_LOCAL
    // The same reading, wider, for a token send: the wallet knows which outputs hold units only from a list
    // the platform replays after a start, which skips rows the asset layer marked spent. So for a token send
    // no output at all of a transaction that carries asset data or the DigiDollar marker funds a cancel input.
    if (xIsToken && (BRTxAssetCarrier(p, NULL) != DA_TX_NONE || BRDigiDollarTxMarked(p))) return 0;
#else
    (void)xIsToken;
#endif
    return 1;
}

// The first check and the plan of a cancel of txHash (steps 1 and 2 of the entry, without the build), for
// one output whose script is outScriptLen bytes. Fills work in every case; the caller releases it with
// _BRCancelWorkFree. Changes nothing in the wallet. Caller holds wallet->lock.
static BRCancelSendResult _BRWalletCancelPlanLocked(BRWallet *wallet, UInt256 txHash, int assetDetectionComplete,
                                                    size_t outScriptLen, _BRCancelWork *work)
{
    BRTransaction *x = BRSetGet(wallet->allTx, &txHash), *t, *p;
    size_t i, j, k, laterCap = 0, inputsVSize = 0;
    int xIsToken, grew, found;

    memset(work, 0, sizeof(*work));
    if (! x || BRSetContains(wallet->foreignTx, x)) return BR_CANCEL_NOT_HELD;
    if (x->blockHeight != TX_UNCONFIRMED) return BR_CANCEL_CONFIRMED;
    if (BRSetContains(wallet->invalidTx, x)) return BR_CANCEL_INVALID;
    if (! wallet->historyComplete) return BR_CANCEL_HISTORY_INCOMPLETE;
    if (! assetDetectionComplete) return BR_CANCEL_ASSETS_NOT_DETECTED;
    if (! _BRWalletTxSpendsWalletCoin(wallet, x)) return BR_CANCEL_NOT_OWN_SEND;

    for (i = 0; i < x->inCount; i++) {   // the oldest of its chain: no input from a transaction without a height
        p = BRSetGet(wallet->allTx, &x->inputs[i].txHash);
        if (p && p->blockHeight == TX_UNCONFIRMED) return BR_CANCEL_NOT_OLDEST;
    }

    // Every input of x is spent by x and by x only: no other transaction the wallet holds spends one. Such a
    // transaction is held as invalid behind x, and taking x out would make it valid again in x's place.
    for (i = array_count(wallet->transactions); i > 0; i--) {
        t = wallet->transactions[i - 1];
        if (t == x) continue;

        for (j = 0; j < t->inCount; j++) {
            for (k = 0; k < x->inCount; k++) {
                if (t->inputs[j].index == x->inputs[k].index && UInt256Eq(t->inputs[j].txHash, x->inputs[k].txHash))
                    return BR_CANCEL_CONFLICT;
            }
        }
    }

    // The sends built on x, to any depth: they leave the wallet with it. Repeated until a pass finds none,
    // so the answer does not rest on the order of the wallet's list.
    do {
        grew = 0;

        for (i = 0; i < array_count(wallet->transactions); i++) {
            t = wallet->transactions[i];
            if (t == x) continue;

            for (found = 0, k = 0; ! found && k < work->laterCount; k++) found = UInt256Eq(work->later[k], t->txHash);
            if (found) continue;

            for (j = 0; ! found && j < t->inCount; j++) {
                found = UInt256Eq(t->inputs[j].txHash, txHash);
                for (k = 0; ! found && k < work->laterCount; k++) found = UInt256Eq(work->later[k], t->inputs[j].txHash);
            }

            if (! found) continue;
            if (t->blockHeight != TX_UNCONFIRMED) return BR_CANCEL_LATER_SEND_CONFIRMED;

            if (work->laterCount == laterCap) {
                UInt256 *grown = realloc(work->later, sizeof(UInt256)*(laterCap ? laterCap*2 : 8));

                if (! grown) return BR_CANCEL_NO_MEMORY;
                work->later = grown;
                laterCap = laterCap ? laterCap*2 : 8;
            }

            work->later[work->laterCount++] = t->txHash;
            grew = 1;
        }
    } while (grew);

    xIsToken = _BRWalletCancelIsTokenSend(wallet, x);
    work->inputIdx = malloc(sizeof(size_t)*(x->inCount ? x->inCount : 1));
    if (! work->inputIdx) return BR_CANCEL_NO_MEMORY;

    for (i = 0; i < x->inCount; i++) {
        if (! _BRWalletCancelInputQualifies(wallet, x, i, xIsToken)) continue;

        for (found = 0, k = 0; ! found && k < work->inputCount; k++) {   // an outpoint listed twice counts once
            found = (x->inputs[work->inputIdx[k]].index == x->inputs[i].index &&
                     UInt256Eq(x->inputs[work->inputIdx[k]].txHash, x->inputs[i].txHash));
        }

        if (found) continue;
        p = BRSetGet(wallet->allTx, &x->inputs[i].txHash);
        work->inputIdx[work->inputCount++] = i;
        work->inputTotal = _BRMoneyAdd(work->inputTotal, p->outputs[x->inputs[i].index].amount);
        inputsVSize += _BRWalletInputVSize(&p->outputs[x->inputs[i].index]);
    }

    if (work->inputCount == 0) return BR_CANCEL_NO_QUALIFYING_INPUT;

    // Version and lock time, the two counts, each input at its signed size, the one output, and the witness
    // marker, flag and one stack count per input (weight units, rounded up). Never below the signed size.
    work->vsize = 8 + BRVarIntSize(work->inputCount) + BRVarIntSize(1) + inputsVSize +
                  8 + BRVarIntSize(outScriptLen) + outScriptLen + (2 + work->inputCount + 3)/4;
    // The wallet's rate, not DEFAULT_FEE_PER_KB. They are the same unless connected peers' feefilters asked for
    // more: _peerSetFeePerKb (BRPeerManager.c) raises the wallet's rate to 3/2 of the second-highest filter when
    // that is above the default, and never lowers it. A cancel priced at the default would then be below what
    // those peers relay, and a cancel that is not relayed cancels nothing. (The DigiDollar builder can use the
    // default because its 0.1 DGB floor is far above any size-based fee.) _txFee never goes below the relay
    // minimum, and the caller must have approved exactly this fee.
    work->fee = _txFee(wallet->feePerKb, work->vsize);

    if (work->inputTotal <= work->fee || work->inputTotal - work->fee <= _BRMinOutputAmountAt(wallet->feePerKb)) {
        work->amount = (work->inputTotal > work->fee) ? work->inputTotal - work->fee : 0;
        return BR_CANCEL_DUST;
    }

    work->amount = work->inputTotal - work->fee;
    return BR_CANCEL_OK;
}

BRCancelPlan BRWalletCancelPlan(BRWallet *wallet, UInt256 txHash, int assetDetectionComplete, UInt256 later[],
                                size_t laterCap)
{
    BRCancelPlan plan;
    _BRCancelWork work;

    memset(&plan, 0, sizeof(plan));
    plan.result = BR_CANCEL_ARGUMENTS;
    if (! wallet || UInt256IsZero(txHash)) return plan;
    pthread_mutex_lock(&wallet->lock);
    plan.result = _BRWalletCancelPlanLocked(wallet, txHash, assetDetectionComplete, CANCEL_OUTPUT_SCRIPT_LEN, &work);
    plan.inputCount = work.inputCount;
    plan.inputTotal = work.inputTotal;
    plan.vsize = work.vsize;
    plan.fee = work.fee;
    plan.amount = work.amount;
    plan.laterCount = work.laterCount;
    for (size_t i = 0; later && i < work.laterCount && i < laterCap; i++) later[i] = work.later[i];
    pthread_mutex_unlock(&wallet->lock);
    _BRCancelWorkFree(&work);
    return plan;
}

// 1 when out pays an address on this wallet's BIP84 change chain, where every send's change goes. A cancel
// pays nothing else: not a receive address, not an account-tree address, not an address that is only watched.
// Caller holds wallet->lock.
static int _BRWalletCancelOutputIsOwn(BRWallet *wallet, const BRTxOutput *out)
{
#ifdef CANCEL_SEND_RED_FOREIGN_OUTPUT
    (void)wallet; (void)out;
    return 1;   // comparison arm only
#else
    if (out->address[0] == '\0' || out->scriptLen != CANCEL_OUTPUT_SCRIPT_LEN) return 0;

    for (size_t i = array_count(wallet->internalChainSegwit); i > 0; i--) {
        if (BRAddressEq(out->address, &wallet->internalChainSegwit[i - 1])) return 1;
    }

    return 0;
#endif
}

BRCancelSendResult BRWalletCancelBuildSigned(BRWallet *wallet, UInt256 txHash, uint64_t approvedFee,
                                             uint64_t approvedAmount, const UInt256 approvedLater[],
                                             size_t approvedLaterCount, int assetDetectionComplete,
                                             const void *seed, size_t seedLen, BRTransaction **txOut,
                                             UInt256 **laterOut, size_t *laterCountOut)
{
    BRAddress addr = BR_ADDRESS_NONE;
    BRTransaction *tx, *x, *p;
    BRCancelSendResult r;
    _BRCancelWork work;
    uint8_t script[64];
    size_t scriptLen;

    if (txOut) *txOut = NULL;
    if (laterOut) *laterOut = NULL;
    if (laterCountOut) *laterCountOut = 0;
    if (! wallet || ! txOut || ! laterOut || ! laterCountOut || UInt256IsZero(txHash) ||
        (approvedLaterCount > 0 && ! approvedLater)) return BR_CANCEL_ARGUMENTS;
    if (! seed || seedLen == 0) return BR_CANCEL_SIGN_FAILED;

    // The first unused address of the BIP84 change chain, as for any send's change. Taken before the lock:
    // the call takes the wallet lock itself.
    if (BRWalletUnusedAddrs(wallet, &addr, 1, 1, 1) < 1) return BR_CANCEL_NO_MEMORY;
#ifdef CANCEL_SEND_KAT_HOOK
    cancel_send_kat_address_hook(&addr);
#endif
    scriptLen = BRAddressScriptPubKey(script, sizeof(script), addr.s);
    if (scriptLen == 0 || scriptLen > sizeof(script)) return BR_CANCEL_OUTPUT_NOT_OWN;
    tx = BRTransactionNew();
    if (! tx) return BR_CANCEL_NO_MEMORY;

    BRTransactionAddOutput(tx, 0, script, scriptLen);   // the one output; its amount is set once the plan is known
    memset(&work, 0, sizeof(work));

    pthread_mutex_lock(&wallet->lock);
    // The address first: an entry that would pay anything but this wallet's change chain goes no further.
    if (tx->outCount != 1) r = BR_CANCEL_NO_MEMORY;
    else if (! _BRWalletCancelOutputIsOwn(wallet, &tx->outputs[0])) r = BR_CANCEL_OUTPUT_NOT_OWN;
    else r = _BRWalletCancelPlanLocked(wallet, txHash, assetDetectionComplete, scriptLen, &work);

    if (r == BR_CANCEL_OK && (work.fee != approvedFee || work.amount != approvedAmount)) r = BR_CANCEL_NOT_APPROVED;
#ifndef CANCEL_SEND_RED_LATER_APPROVAL
    // The sends built on this one are cancelled with it, and their payees are not paid: the set must be exactly
    // the one the user was shown. One that arrived since the dialog was never approved.
    if (r == BR_CANCEL_OK && work.laterCount != approvedLaterCount) r = BR_CANCEL_NOT_APPROVED;

    for (size_t i = 0; r == BR_CANCEL_OK && i < work.laterCount; i++) {
        int found = 0;

        for (size_t k = 0; ! found && k < approvedLaterCount; k++) found = UInt256Eq(approvedLater[k], work.later[i]);
        if (! found) r = BR_CANCEL_NOT_APPROVED;
    }
#endif

    if (r == BR_CANCEL_OK) {
        x = BRSetGet(wallet->allTx, &txHash);

        for (size_t k = 0; k < work.inputCount; k++) {
            const BRTxInput *in = &x->inputs[work.inputIdx[k]];

            p = BRSetGet(wallet->allTx, &in->txHash);
            BRTransactionAddInput(tx, in->txHash, in->index, p->outputs[in->index].amount, p->outputs[in->index].script,
                                  p->outputs[in->index].scriptLen, NULL, 0, NULL, 0, TXIN_SEQUENCE);
        }

        tx->outputs[0].amount = work.amount;
        if (tx->inCount != work.inputCount) r = BR_CANCEL_NO_MEMORY;
    }

    pthread_mutex_unlock(&wallet->lock);

    // Signed outside the lock, with keys derived from the seed. The spend guard is not asked: by the check
    // above every input is spent in this wallet by the send being cancelled, and by nothing else.
    if (r == BR_CANCEL_OK && (BRWalletSignTransaction(wallet, tx, 0, seed, seedLen) != 1 || ! BRTransactionIsSigned(tx)))
        r = BR_CANCEL_SIGN_FAILED;

    if (r == BR_CANCEL_OK) {
        tx->blockHeight = TX_UNCONFIRMED;
        tx->timestamp = (uint32_t)time(NULL);
        *txOut = tx;
        *laterOut = work.later;
        *laterCountOut = work.laterCount;
        work.later = NULL;
    }
    else BRTransactionFree(tx);

    _BRCancelWorkFree(&work);
    return r;
}

BRCancelSendResult BRWalletCancelSwap(BRWallet *wallet, UInt256 txHash, BRTransaction *cancel,
                                      const UInt256 later[], size_t laterCount, int assetDetectionComplete,
                                      UInt256 **removedOut, size_t *removedCountOut, uint64_t *balanceOut)
{
    BRCancelSendResult r = BR_CANCEL_OK;
    UInt256 *removed = NULL;
    size_t removedCount = 0;
    _BRCancelWork work;
    BRTransaction *t;

    if (removedOut) *removedOut = NULL;
    if (removedCountOut) *removedCountOut = 0;
    if (! wallet || ! cancel || ! removedOut || ! removedCountOut || ! balanceOut || UInt256IsZero(txHash) ||
        (laterCount > 0 && ! later)) return BR_CANCEL_ARGUMENTS;

    memset(&work, 0, sizeof(work));
    pthread_mutex_lock(&wallet->lock);

#ifndef CANCEL_SEND_RED_SECOND_CHECK
    // Everything of the first check again, now on the signed transaction: the send still held, valid, without
    // a height and the oldest of its chain; the same sends built on it; the cancel spending exactly the
    // inputs that qualify now, paying the amount the plan gives now to this wallet's change chain; signed.
    if (cancel->inCount == 0 || cancel->outCount != 1 || ! _BRWalletTxMoneyRangeOK(cancel)) r = BR_CANCEL_CHANGED;
    if (r == BR_CANCEL_OK) {
        r = _BRWalletCancelPlanLocked(wallet, txHash, assetDetectionComplete, cancel->outputs[0].scriptLen, &work);
    }

    if (r == BR_CANCEL_OK && work.laterCount != laterCount) r = BR_CANCEL_CHANGED;

    for (size_t i = 0; r == BR_CANCEL_OK && i < laterCount; i++) {
        int found = 0;

        for (size_t k = 0; ! found && k < work.laterCount; k++) found = UInt256Eq(work.later[k], later[i]);
        if (! found) r = BR_CANCEL_CHANGED;
    }

    if (r == BR_CANCEL_OK && (cancel->inCount != work.inputCount || cancel->outputs[0].amount != work.amount ||
                              cancel->lockTime != 0)) r = BR_CANCEL_CHANGED;

    if (r == BR_CANCEL_OK) {
        const BRTransaction *x = BRSetGet(wallet->allTx, &txHash);

        for (size_t k = 0; r == BR_CANCEL_OK && k < work.inputCount; k++) {
            const BRTxInput *in = &x->inputs[work.inputIdx[k]];

            if (cancel->inputs[k].index != in->index || ! UInt256Eq(cancel->inputs[k].txHash, in->txHash) ||
                cancel->inputs[k].sequence != TXIN_SEQUENCE) r = BR_CANCEL_CHANGED;
        }
    }

    if (r == BR_CANCEL_OK && ! _BRWalletCancelOutputIsOwn(wallet, &cancel->outputs[0])) r = BR_CANCEL_OUTPUT_NOT_OWN;
    if (r == BR_CANCEL_OK && (! BRTransactionIsSigned(cancel) || ! _BRWalletInputsSigned(wallet, cancel))) r = BR_CANCEL_SIGN_FAILED;
    if (r == BR_CANCEL_OK && BRSetContains(wallet->allTx, cancel)) r = BR_CANCEL_CHANGED;   // a record of its hash is held
#else
    // Comparison arm only (cancel_send_kat): the chain is whatever the first check saw, and nothing is asked.
    (void)assetDetectionComplete;
    if (laterCount > 0) {
        work.later = malloc(sizeof(UInt256)*laterCount);
        if (work.later) { memcpy(work.later, later, sizeof(UInt256)*laterCount); work.laterCount = laterCount; }
    }
    if (BRSetContains(wallet->allTx, cancel)) {   // a second cancel of the same send: "swapped" again
        pthread_mutex_unlock(&wallet->lock);
        _BRCancelWorkFree(&work);
        BRTransactionFree(cancel);
        *balanceOut = BRWalletBalance(wallet);
        return BR_CANCEL_OK;
    }
#endif

    // Everything the swap needs is allocated before the first change.
    if (r == BR_CANCEL_OK) {
        removed = malloc(sizeof(UInt256)*(work.laterCount + 1));
        if (! removed) r = BR_CANCEL_NO_MEMORY;
    }

    if (r == BR_CANCEL_OK) {
        // From here nothing can fail. The sends built on txHash leave first, children before parents, then
        // txHash itself. One or more records leave before the cancel goes in, so neither the set nor the list
        // grows. Each is freed here: the peer manager, which holds the lock that keeps its handlers out, purges
        // its publish list by txid right after this returns and never reads the objects.
        for (size_t k = work.laterCount + 1; k > 0; k--) {
            UInt256 h = (k > 1) ? work.later[k - 2] : txHash;

            t = BRSetGet(wallet->allTx, &h);
            if (! t) continue;
            BRSetRemove(wallet->allTx, t);
            _BRWalletForgetForeignTx(wallet, t);

            for (size_t i = array_count(wallet->transactions); i > 0; i--) {
                if (wallet->transactions[i - 1] != t) continue;
                array_rm(wallet->transactions, i - 1);
                break;
            }

            _BRWalletHeightProven(wallet, h);   // no record left for a server's height to stand on
            removed[removedCount++] = h;
            BRTransactionFree(t);
        }

        _BRWalletSigCheckTrust(wallet, cancel);   // this wallet signed it, and the signatures were verified above
        BRSetAdd(wallet->allTx, cancel);
        _BRWalletInsertTx(wallet, cancel);
        _BRWalletUpdateBalance(wallet);
        *balanceOut = wallet->balance;
        *removedOut = removed;
        *removedCountOut = removedCount;
    }

    pthread_mutex_unlock(&wallet->lock);
    _BRCancelWorkFree(&work);

    // The cancel used a change address: the window moves on, as it does for a registered send.
    if (r == BR_CANCEL_OK) BRWalletUnusedAddrs(wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL, 1, 1);
    return r;
}

void BRWalletCancelDeliver(BRWallet *wallet, const UInt256 removed[], size_t removedCount, UInt256 cancelHash,
                           uint64_t balance, void *info, void (*cancelAdded)(void *info, UInt256 cancelHash))
{
    if (! wallet) return;

    for (size_t i = 0; removed && i < removedCount; i++) {
        // the user asked for this: no "your send was removed" notice and no rescan advice
        if (wallet->txDeleted) wallet->txDeleted(wallet->callbackInfo, removed[i], 0, 0);
    }

    if (cancelAdded) cancelAdded(info, cancelHash);
    if (wallet->balanceChanged) wallet->balanceChanged(wallet->callbackInfo, balance);
}

// returns the amount received by the wallet from the transaction (total outputs to change and/or receive addresses)
uint64_t BRWalletAmountReceivedFromTx(BRWallet *wallet, const BRTransaction *tx)
{
    uint64_t amount = 0;
    
    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);
    
    // TODO: don't include outputs below TX_MIN_OUTPUT_AMOUNT
    for (size_t i = 0; tx && i < tx->outCount; i++) {
        if (BRSetContains(wallet->allAddrs, tx->outputs[i].address)) amount = _BRMoneyAdd(amount, tx->outputs[i].amount);
    }
    
    pthread_mutex_unlock(&wallet->lock);
    return amount;
}

// returns the amount sent from the wallet by the trasaction (total wallet outputs consumed, change and fee included)
uint64_t BRWalletAmountSentByTx(BRWallet *wallet, const BRTransaction *tx)
{
    uint64_t amount = 0;
    
    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);
    
    for (size_t i = 0; tx && i < tx->inCount; i++) {
        BRTransaction *t = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        uint32_t n = tx->inputs[i].index;
        
        if (t && n < t->outCount && BRSetContains(wallet->allAddrs, t->outputs[n].address)) {
            amount = _BRMoneyAdd(amount, t->outputs[n].amount);
        }
    }
    
    pthread_mutex_unlock(&wallet->lock);
    return amount;
}

// Whether tx pays this wallet a token output: the tests _BRWalletUpdateBalance uses to hold an owned output
// in ddUtxos or assetUtxos rather than among the plain coins, without the DigiDollar activation floor (a
// height test; the record asked about here may not have a height yet). An unclassifiable DigiAsset carrier
// answers yes for every output, as it does there.
int BRWalletTxHasOwnedTokenOutput(BRWallet *wallet, const BRTransaction *tx)
{
    int r = 0;

    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);

    for (size_t i = 0; tx && ! r && i < tx->outCount; i++) {
        if (tx->outputs[i].address[0] == '\0' || ! BRSetContains(wallet->allAddrs, tx->outputs[i].address)) continue;
        r = (_BRTxIsDualFamily(tx) ||   // ONE-FAMILY: every owned output of a dual-family tx is held
             BRDigiDollarOutputAmount(tx, i) >= 0 ||
             BRTxOutputIsAsset(tx, &tx->outputs[i]) ||
             _BRWalletIsAssetOverride(wallet, tx->txHash, (uint32_t)i)) ? 1 : 0;
    }

    pthread_mutex_unlock(&wallet->lock);
    return r;
}

// returns the fee for the given transaction if all its inputs are from wallet transactions, UINT64_MAX otherwise
uint64_t BRWalletFeeForTx(BRWallet *wallet, const BRTransaction *tx)
{
    uint64_t amount = 0;
    
    assert(wallet != NULL);
    assert(tx != NULL);
    pthread_mutex_lock(&wallet->lock);
    
    for (size_t i = 0; tx && i < tx->inCount && amount != UINT64_MAX; i++) {
        BRTransaction *t = BRSetGet(wallet->allTx, &tx->inputs[i].txHash);
        uint32_t n = tx->inputs[i].index;
        
        if (t && n < t->outCount) {
            amount = _BRMoneyAdd(amount, t->outputs[n].amount);
            if (amount == UINT64_MAX) amount = UINT64_MAX - 1;   // a saturated sum is not "unknown"
        }
        else amount = UINT64_MAX;
    }
    
    pthread_mutex_unlock(&wallet->lock);
    
    // outputs above the inputs: no fee a valid tx can pay, so the fee is reported as unknown
    for (size_t i = 0; tx && i < tx->outCount && amount != UINT64_MAX; i++) {
        amount = (tx->outputs[i].amount > amount) ? UINT64_MAX : amount - tx->outputs[i].amount;
    }
    
    return amount;
}

// historical wallet balance after the given transaction, or current balance if transaction is not registered in wallet
uint64_t BRWalletBalanceAfterTx(BRWallet *wallet, const BRTransaction *tx)
{
    uint64_t balance;
    
    assert(wallet != NULL);
    assert(tx != NULL/* && BRTransactionIsSigned(tx)*/);
    pthread_mutex_lock(&wallet->lock);
    balance = wallet->balance;
    
    for (size_t i = array_count(wallet->transactions); tx && i > 0; i--) {
        if (! BRTransactionEq(tx, wallet->transactions[i - 1])) continue;
        balance = wallet->balanceHist[i - 1];
        break;
    }

    pthread_mutex_unlock(&wallet->lock);
    return balance;
}

// fee that will be added for a transaction of the given size in bytes
uint64_t BRWalletFeeForTxSize(BRWallet *wallet, size_t size)
{
    uint64_t fee;
    
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    fee = _txFee(wallet->feePerKb, size);
    pthread_mutex_unlock(&wallet->lock);
    return fee;
}

// fee that will be added for a transaction of the given amount
uint64_t BRWalletFeeForTxAmount(BRWallet *wallet, uint64_t amount)
{
    static const uint8_t dummyScript[] = { OP_DUP, OP_HASH160, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                           0, 0, 0, 0, 0, 0, 0, 0, 0, OP_EQUALVERIFY, OP_CHECKSIG };
    BRTxOutput o = BR_TX_OUTPUT_NONE;
    BRTransaction *tx;
    uint64_t fee = 0, maxAmount = 0;
    
    assert(wallet != NULL);
    assert(amount > 0);
    maxAmount = BRWalletMaxOutputAmount(wallet);
    o.amount = (amount < maxAmount) ? amount : maxAmount;
    BRTxOutputSetScript(&o, dummyScript, sizeof(dummyScript)); // unspendable dummy scriptPubKey
    tx = BRWalletCreateTxForOutputs(wallet, &o, 1);

    if (tx) {
        fee = BRWalletFeeForTx(wallet, tx);
        BRTransactionFree(tx);
    }
    
    return fee;
}

// fee that will be added for a transaction of the given amount (forcing transaction creation)
uint64_t BRWalletForceFeeForTxAmount(BRWallet *wallet, uint64_t amount)
{
    static const uint8_t dummyScript[] = { OP_DUP, OP_HASH160, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, OP_EQUALVERIFY, OP_CHECKSIG };
    BRTxOutput o = BR_TX_OUTPUT_NONE;
    BRTransaction *tx;
    uint64_t fee = 0, maxAmount = 0;
    
    assert(wallet != NULL);
    assert(amount > 0);
    maxAmount = BRWalletMaxOutputAmount(wallet);
    o.amount = (amount < maxAmount) ? amount : maxAmount;
    BRTxOutputSetScript(&o, dummyScript, sizeof(dummyScript)); // unspendable dummy scriptPubKey
    tx = BRWalletForceCreateTxForOutputs(wallet, &o, 1);
    
    if (tx) {
        fee = BRWalletFeeForTx(wallet, tx);
        BRTransactionFree(tx);
    }
    
    return fee;
}

// outputs below this amount are uneconomical due to fees (TX_MIN_OUTPUT_AMOUNT is the absolute minimum output amount)
uint64_t BRWalletMinOutputAmount(BRWallet *wallet)
{
    uint64_t amount;
    
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    amount = (TX_MIN_OUTPUT_AMOUNT*wallet->feePerKb + MIN_FEE_PER_KB - 1)/MIN_FEE_PER_KB;
    pthread_mutex_unlock(&wallet->lock);
    return (amount > TX_MIN_OUTPUT_AMOUNT) ? amount : TX_MIN_OUTPUT_AMOUNT;
}

// maximum amount that can be sent from the wallet to a single address after fees
uint64_t BRWalletMaxOutputAmount(BRWallet *wallet)
{
    BRTransaction *tx;
    BRUTXO *o;
    uint64_t fee, amount = 0;
    size_t i, txSize, cpfpSize = 0, inCount = 0;
    int budget = SELECT_WALK_BUDGET;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);

    for (i = array_count(wallet->utxos); i > 0; i--) {
        o = &wallet->utxos[i - 1];
        tx = BRSetGet(wallet->allTx, &o->hash);
        if (! tx || o->n >= tx->outCount) continue;
        if (_BRTxOutputOneFamilyHeld(tx, o->n)) continue;   // what selection would skip (ONE-FAMILY)
        if (! _BRWalletOutputSignable(&tx->outputs[o->n])) continue;   // what selection would skip
        if (! _BRWalletUtxoSelectableAny(wallet, tx, &budget)) continue;
        // a coin worth less than its own input's fee lowers what a send of everything delivers (4.1.3 G3)
        if (! _BRWalletOutputEconomic(&tx->outputs[o->n], wallet->feePerKb)) continue;
        inCount++;
        amount = _BRMoneyAdd(amount, tx->outputs[o->n].amount);
        
//        // size of unconfirmed, non-change inputs for child-pays-for-parent fee
//        // don't include parent tx with more than 10 inputs or 10 outputs
//        if (tx->blockHeight == TX_UNCONFIRMED && tx->inCount <= 10 && tx->outCount <= 10 &&
//            ! _BRWalletTxIsSend(wallet, tx)) cpfpSize += BRTransactionSize(tx);
    }

    txSize = 8 + BRVarIntSize(inCount) + TX_INPUT_SIZE*inCount + BRVarIntSize(2) + TX_OUTPUT_SIZE*2;
    fee = _txFee(wallet->feePerKb, txSize + cpfpSize);
    pthread_mutex_unlock(&wallet->lock);
    
    return (amount > fee) ? amount - fee : 0;
}

static void _BRWalletFreeForeignTx(void *info, void *tx)
{
    (void)info;
    BRTransactionFree(tx);
}

// frees memory allocated for wallet, and calls BRTransactionFree() for all registered transactions
void BRWalletFree(BRWallet *wallet)
{
    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);
    array_free(wallet->unprovenHeights);
    BRSetFree(wallet->allAddrs);
    BRSetFree(wallet->usedAddrs);
#ifndef WALLET_FOREIGN_TX_BOUND_UNFIXED
    // The kept non-wallet records are the wallet's: release them with it.
    BRSetApply(wallet->foreignTx, NULL, _BRWalletFreeForeignTx);
#endif
    BRSetFree(wallet->foreignTx);
    BRSetFree(wallet->allTx);
    BRSetFree(wallet->invalidTx);
    BRSetFree(wallet->pendingTx);
    BRSetFree(wallet->spentOutputs);
    array_free(wallet->internalChain);
    array_free(wallet->externalChain);
    array_free(wallet->externalChainSegwit);
    array_free(wallet->internalChainSegwit);
    array_free(wallet->legacyExternalChain);
    array_free(wallet->legacyInternalChain);
    array_free(wallet->legacyExternalChainSegwit);
    array_free(wallet->legacyInternalChainSegwit);
    array_free(wallet->taprootExternalChain);
    array_free(wallet->taprootInternalChain);
    array_free(wallet->account44ExternalChain);
    array_free(wallet->account44InternalChain);
    array_free(wallet->account49ExternalChain);
    array_free(wallet->account49InternalChain);
    array_free(wallet->watchedAddrs);
    array_free(wallet->balanceHist);

    for (size_t i = array_count(wallet->transactions); i > 0; i--) {
        BRTransactionFree(wallet->transactions[i - 1]);
    }

    array_free(wallet->transactions);
    array_free(wallet->utxos);
    array_free(wallet->assetUtxos);
    array_free(wallet->assetOverrides);
    array_free(wallet->ddUtxos);
    pthread_mutex_unlock(&wallet->lock);
    pthread_mutex_destroy(&wallet->lock);
    free(wallet);
}

// returns the given amount (in satoshis) in local currency units (i.e. pennies, pence)
// price is local currency units per bitcoin
int64_t BRLocalAmount(int64_t amount, double price)
{
    int64_t localAmount = llabs(amount)*price/SATOSHIS;
    
    // if amount is not 0, but is too small to be represented in local currency, return minimum non-zero localAmount
    if (localAmount == 0 && amount != 0) localAmount = 1;
    return (amount < 0) ? -localAmount : localAmount;
}

// returns the given local currency amount in satoshis
// price is local currency units (i.e. pennies, pence) per bitcoin
int64_t BRBitcoinAmount(int64_t localAmount, double price)
{
    int overflowbits = 0;
    int64_t p = 10, min, max, amount = 0, lamt = llabs(localAmount);

    if (lamt != 0 && price > 0) {
        while (lamt + 1 > INT64_MAX/SATOSHIS) lamt /= 2, overflowbits++; // make sure we won't overflow an int64_t
        min = lamt*SATOSHIS/price; // minimum amount that safely matches localAmount
        max = (lamt + 1)*SATOSHIS/price - 1; // maximum amount that safely matches localAmount
        amount = (min + max)/2; // average min and max
        while (overflowbits > 0) lamt *= 2, min *= 2, max *= 2, amount *= 2, overflowbits--;
        
        if (amount >= MAX_MONEY) return (localAmount < 0) ? -MAX_MONEY : MAX_MONEY;
        while ((amount/p)*p >= min && p <= INT64_MAX/10) p *= 10; // lowest decimal precision matching localAmount
        p /= 10;
        amount = (amount/p)*p;
    }
    
    return (localAmount < 0) ? -amount : amount;
}

void BRFixAssetInputs(BRWallet *wallet, BRTransaction *assetTransaction)
{
    for (size_t j = 0; j < array_count(wallet->transactions); j++) {
        BRTransaction *t = wallet->transactions[j];
        for (size_t i = 0; i < array_count(assetTransaction->inputs); i++) {
            BRTxInput input = assetTransaction->inputs[i];
            if(UInt256Eq(input.txHash, t->txHash)){
                BRTxOutput output = t->outputs[input.index];
                BRTxInputSetScript(&input, output.script, output.scriptLen);
                assetTransaction->inputs[i] = input;
            }
        }
    }
}

// Record that (txHash, n) carries DigiAsset units, so it is held in assetUtxos instead of
// the spendable utxos set and no plain-DGB coin selection can reach it.
//
// The tx-local classifier BRTxOutputIsAsset only recognises outputs an explicit transfer
// instruction targets. DigiAssets also credits every unassigned input unit to the
// transaction's LAST output (DigiAsset_Core DigiByteTransaction.cpp, decodeAssetTransfer),
// and deciding whether such a remainder exists requires the INPUT quantities -- a
// chain-walk plus a per-outpoint store that lives in the Kotlin layer, not here. So the
// asset layer resolves it and registers the outcome through this call, fail-closed:
// registered whenever the remainder is positive OR unknown.
//
// Durable across _BRWalletUpdateBalance (the override list is not rebuilt from the tx set)
// but NOT across process restart -- the caller replays its registrations after wallet load.
// Idempotent. Returns 1 if this call newly excluded the outpoint, 0 if it was already
// registered.
// The composed spent/held answer for one outpoint, as the asset layer consumes it:
//    0 SPENT       the outpoint is in the wallet's spentOutputs set
//    1 HELD        the funding tx is known, valid, and the outpoint is unspent
//   -1 UNDETECTED  the wallet has no record of the funding tx (e.g. below the scan floor)
//   -2 CONFLICTED  the funding tx is known but INVALID -- another transaction spent its
//                  inputs, which is what a stuck send looks like after the user re-sends
//
// CONFLICTED exists because spent-ness cannot see it. Nothing ever spends the abandoned
// attempt's OWN change output, so BRWalletOutpointSpent answers "unspent" forever while
// BRWalletTransactionForHash answers "known" -- the pair reads HELD, and the asset layer
// counts one send's change twice (measured: a supply-10 asset displaying 18).
// BRWalletTransactionIsValid is the only predicate that separates them.
int BRWalletOutpointAssetState(BRWallet *wallet, UInt256 txHash, uint32_t n)
{
    BRTransaction *tx;

    assert(wallet != NULL);
    if (BRWalletOutpointSpent(wallet, txHash, n)) return 0;

    tx = _BRWalletTxForRead(wallet, txHash);
    if (! tx) return -1;
    if (_BRTxOutputOneFamilyHeld(tx, n)) {   // ONE-FAMILY: a DigiDollar output, or a dual-family tx
        _BRWalletTxReadDone(tx);
        return -3;
    }
    int valid = BRWalletTransactionIsValid(wallet, tx);
    _BRWalletTxReadDone(tx);
    return valid ? 1 : -2;
}

int BRWalletOutpointIsOneFamilyHeld(BRWallet *wallet, UInt256 txHash, uint32_t n)
{
    BRTransaction *tx;
    int held;

    assert(wallet != NULL);
    tx = _BRWalletTxForRead(wallet, txHash);
    if (! tx) return -1;   // not held: nothing here to judge it by
    held = (n >= tx->outCount) ? -1 : (_BRTxOutputOneFamilyHeld(tx, n) ? 1 : 0);
    _BRWalletTxReadDone(tx);
    return held;
}

int BRWalletRegisterAssetOutpoint(BRWallet *wallet, UInt256 txHash, uint32_t n)
{
    int added = 0;

    assert(wallet != NULL);
    pthread_mutex_lock(&wallet->lock);

    if (! _BRWalletIsAssetOverride(wallet, txHash, n)) {
        array_add(wallet->assetOverrides, ((BRUTXO) { txHash, n }));
        added = 1;
        _BRWalletUpdateBalance(wallet);
    }

    pthread_mutex_unlock(&wallet->lock);
    return added;
}

// BRAssetHold.h's owned callback for the wallet's own pass: an output paid to an address of the wallet's,
// the outputs _BRWalletUpdateBalance may put among the plain coins. Called with wallet->lock held.
static int _BRWalletAssetHoldOwned(void *info, const BRTransaction *tx, size_t vout)
{
    BRWallet *wallet = info;

    return (tx->outputs[vout].address[0] != '\0' && BRSetContains(wallet->allAddrs, tx->outputs[vout].address)) ? 1 : 0;
}

// See BRAssetHold.h. The pass reads one snapshot of the transaction set, and its outpoints are held in the same
// lock hold, so no transaction can arrive between the reading and the holding. A caller refuses a plain spend
// unless this answered COMPLETE after the last transaction was added or removed.
BRAssetHoldResult BRWalletHoldAssetOutputs(BRWallet *wallet, const BRAssetHoldRow *rows, size_t rowCount,
                                           const UInt256 *proven, size_t provenCount,
                                           BRAssetHoldWork *work, size_t workCap, BRUTXO *held, size_t heldCap)
{
    BRAssetHoldResult r;
    BRAssetHoldView view;
    size_t i, added = 0;

    memset(&r, 0, sizeof(r));
    if (! wallet) {
        r.status = BR_ASSET_HOLD_REFUSED_ARGUMENTS;
        return r;
    }

    pthread_mutex_lock(&wallet->lock);
    view.txs = (const BRTransaction *const *)wallet->transactions;
    view.txCount = array_count(wallet->transactions);
    view.owned = _BRWalletAssetHoldOwned;
    view.info = wallet;
    view.rows = rows;
    view.rowCount = rowCount;
    view.proven = proven;
    view.provenCount = provenCount;
    view.classifier = NULL;   // the core's own, the one behind assetUtxos
    r = BRAssetHoldOutputs(&view, work, workCap, held, heldCap);

    if (r.status == BR_ASSET_HOLD_COMPLETE) {
        for (i = 0; i < r.heldCount; i++) {
            if (_BRWalletIsAssetOverride(wallet, held[i].hash, held[i].n)) continue;
            array_add(wallet->assetOverrides, held[i]);
            added++;
        }

        if (added > 0) _BRWalletUpdateBalance(wallet);   // once, for all of them
        r.newlyHeld = added;
    }

    pthread_mutex_unlock(&wallet->lock);
    return r;
}

int BRWalletUtxoIsAsset(BRWallet* wallet, BRUTXO* utxo) {
    for (int j = 0; j < array_count(wallet->assetUtxos); ++j) {
        BRUTXO* assetUtxo = &wallet->assetUtxos[j];
        if (UInt256Eq(utxo->hash, assetUtxo->hash) && utxo->n == assetUtxo->n)
            return 1;
    }
    
    return 0;
}

BRTransaction* BRGetTransactions(BRWallet *wallet)
{
    return *wallet->transactions;
}

BRUTXO* BRGetUTXO(BRWallet *wallet)
{
    return wallet->utxos;
}

int BRWalletHasAssetUtxo(BRWallet* wallet, const char* txid, int index) {    
    UInt256 hash = UInt256Reverse(uint256(txid));
    
    for (size_t j = 0; j < array_count(wallet->assetUtxos); j++) {
        BRUTXO* utxo = &wallet->assetUtxos[j];
        if (UInt256Eq(utxo->hash, hash) && utxo->n == index) return 1;
    }
    
    return 0;
}

// Same as BROutputSpendable, but callable from Swift
int BRWalletUtxoSpendable(BRWallet* wallet, const char* txid, int index) {
    UInt256 hash = UInt256Reverse(uint256(txid));
    
    BRTxInput input;
    input.txHash = UInt256Reverse(uint256(txid));
    input.index = index;

    if (BRSetContains(wallet->spentOutputs, &input)) return 0;
    return 1;
}

void _printUtxo(void* info, void* utxo) {
    BRUTXO* u = utxo;
    printf("  UTXO %s %d\n", u256hex(UInt256Reverse(u->hash)), u->n);
}

void BRWalletPrintUtxos(BRWallet* wallet) {
#if DEBUG
    size_t count;
    
    printf("UTXOS:\n");
    for (size_t j = array_count(wallet->utxos); j > 0; j--) {
        _printUtxo(NULL, &wallet->utxos[j - 1]);
    }
    
    printf("ASSET UTXOS:\n");
    for (size_t j = array_count(wallet->assetUtxos); j > 0; j--) {
        _printUtxo(NULL, &wallet->assetUtxos[j - 1]);
    }
    
    printf("SPENT UTXOS:\n");
    BRSetApply(wallet->spentOutputs, NULL, _printUtxo);
#endif
}

BRTransaction* BRGetTxForUTXO(BRWallet *wallet, BRUTXO utxo)
{
    BRTransaction *t = BRSetGet(wallet->allTx, &utxo.hash);
    return t;
}

uint8_t BROutputSpendable(BRWallet *wallet, const BRTxOutput output)
{
    if (BROutpointIsAsset(&output) > 0) return 0;
    if (BRSetContains(wallet->spentOutputs, &output)) return 0;
    return 1;
}

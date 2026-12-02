//
//  BRWallet.h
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

#ifndef BRWallet_h
#define BRWallet_h

#include "BRTransaction.h"
#include "BRSendGate.h"
#include "BRCancelSend.h"
#include "BRAddress.h"
#include "BRBIP32Sequence.h"
#include "BRInt.h"
#include <string.h>

#define wallet_log(...) _wallet_log("%s:%"PRIu16" " _va_first(__VA_ARGS__, NULL) "\n", _va_rest(__VA_ARGS__, NULL))
#define _va_first(first, ...) first
#define _va_rest(first, ...) __VA_ARGS__

#if defined(TARGET_OS_MAC) && defined(__OBJC__)
#include <Foundation/Foundation.h>
#define _wallet_log(...) NSLog(__VA_ARGS__)
#elif defined(__ANDROID__)
#include <android/log.h>
#define _wallet_log(...) __android_log_print(ANDROID_LOG_DEBUG, "digiwallet", __VA_ARGS__)
#else
#include <stdio.h>
    #ifdef DEBUG
        #define _wallet_log(...) printf(__VA_ARGS__)
    #else
        #define _wallet_log(...)
    #endif
#endif

#if defined(TARGET_OS_MAC) && defined(__OBJC__)
    #include <Foundation/Foundation.h>
    #define debug_log(...) NSLog(__VA_ARGS__)
#elif defined(__ANDROID__)
    #include <android/log.h>
    #define debug_log(...) __android_log_print(ANDROID_LOG_DEBUG, "digiwallet", __VA_ARGS__)
#else
    #include <stdio.h>
    #ifdef DEBUG
        #define debug_log(...) printf(__VA_ARGS__)
    #else
        #define debug_log(...)
    #endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define DEFAULT_FEE_PER_KB 100000ULL                        // DigiByte 8.26+ default: 100 sat/byte = 100,000 sat/KB
#define MIN_FEE_PER_KB     100000ULL                        // DigiByte 8.26+ min relay fee: 100,000 sat/KB
#define MAX_FEE_PER_KB     ((1000100ULL*1000 + 190)/191)   // slightly higher than a 10000bit fee on a 191byte tx

typedef struct {
    UInt256 hash;
    uint32_t n;
} BRUTXO;
    


inline static size_t BRUTXOHash(const void *utxo)
{
    // (hash xor n)*FNV_PRIME
    return (size_t)((((const BRUTXO *)utxo)->hash.u32[0] ^ ((const BRUTXO *)utxo)->n)*0x01000193);
}

inline static int BRUTXOEq(const void *utxo, const void *otherUtxo)
{
    return (utxo == otherUtxo || (UInt256Eq(((const BRUTXO *)utxo)->hash, ((const BRUTXO *)otherUtxo)->hash) &&
                                  ((const BRUTXO *)utxo)->n == ((const BRUTXO *)otherUtxo)->n));
}

typedef struct BRWalletStruct BRWallet;
    
// allocates and populates a BRWallet struct that must be freed by calling BRWalletFree()
// OWNERSHIP of transactions[] (REGISTER-RESULT): the wallet takes each record it keeps; it skips a
// repeated hash, an unsigned record and one outside the money range WITHOUT freeing it or saying so, and
// a skipped record stays the caller's. The caller tells them apart with
// BRWalletTransactionForHash(wallet, tx->txHash) != tx, which is valid ONLY before the wallet is shared
// with another thread (a peer manager, a JNI call): once it is, that lookup races with registration and
// release, and records must be added with BRWalletRegisterTransactionOutcome instead. The same holds for
// BRWalletNewDual and BRWalletOpenWithKeys (BRWalletOpen.h). The array itself stays the caller's.
BRWallet *BRWalletNew(BRTransaction *transactions[], size_t txCount, BRMasterPubKey mpk);

// allocates a wallet with dual master key support: mpkBIP84 is the primary BIP84 key (m/84'/20'/0'),
// mpkLegacy is the legacy key (m/0H, "DigiByte seed") used only for recovery scanning of old addresses.
// Both address sets are included in the bloom filter and UTXO tracking.
// must be freed by calling BRWalletFree()
BRWallet *BRWalletNewDual(BRTransaction *transactions[], size_t txCount,
                          BRMasterPubKey mpkBIP84, BRMasterPubKey mpkLegacy);

// returns non-zero if any UTXO in the wallet belongs to the legacy key chains (old m/0H addresses)
int BRWalletHasLegacyFunds(BRWallet *wallet);

// installs the BIP86 (Taproot / P2TR) master pub key (m/86'/20'/0') and pre-generates the
// gap+100 external (receive) and internal (change) P2TR address windows, so
// BRWalletReceiveAddress()/BRWalletUnusedAddrs() with scriptType 2 return dgb1p… addresses.
// Call once, right after wallet creation, before syncing.
// FUND-SAFETY: taprootMpk MUST be the m/86' twin derived from the SAME seed as the wallet's
// BIP84 masterPubKey — deriving P2TR over the m/84' key would produce unrecoverable addresses.
void BRWalletSetTaprootKey(BRWallet *wallet, BRMasterPubKey taprootMpk);

// ACCOUNT TREES. Two optional key trees beside the three every wallet has, for a seed first used in
// another wallet app: the paths those apps keep coins on. Both are standard BIP32 under
// "Bitcoin seed", each with an external (receive, chain 0) and an internal (change, chain 1) chain:
//
//   BR_WALLET_ACCOUNT_COINOMI_44   m/44'/20'/0'   P2PKH         ("D…" addresses)
//   BR_WALLET_ACCOUNT_COINOMI_49   m/49'/20'/0'   P2SH-P2WPKH   ("S…" addresses)
//
// The names say Coinomi because that is where the work began; Ledger, Trezor and Securus use the
// same two paths. A wallet has none unless a caller installs them (BRWalletOpen.h,
// BRWalletOpenWithAccounts); a wallet without them derives, watches and signs exactly as before
// these existed.
#define BR_WALLET_ACCOUNT_COINOMI_44  0x1u
#define BR_WALLET_ACCOUNT_COINOMI_49  0x2u
#define BR_WALLET_ACCOUNTS_ALL        (BR_WALLET_ACCOUNT_COINOMI_44 | BR_WALLET_ACCOUNT_COINOMI_49)

// Installs the account trees named in `accounts`, each from its master public key (bip44 =
// N(m/44'/20'/0'), bip49 = N(m/49'/20'/0'); BRWalletAccountKeysFromSeed in BRWalletOpen.h derives
// them). For each tree installed it generates the window (SEQUENCE_GAP_LIMIT_EXTERNAL_ACCOUNT
// receive and SEQUENCE_GAP_LIMIT_INTERNAL_ACCOUNT change addresses past the last used one) plus the
// look-ahead cushion of SEQUENCE_ACCOUNT_LOOKAHEAD more (150 and 130 in all), and then
// re-runs the balance, so saved transactions that pay account addresses are credited. From then on
// the tree's coins are counted, selected, signed (BRWalletSignTransaction) and watched like any other.
//
// Add-only: a tree already installed stays, with the key it was installed with, whatever is passed;
// calling again with the same bits changes nothing. There is no way to remove a tree. A bit outside
// BR_WALLET_ACCOUNTS_ALL installs nothing at all; a named tree whose key is NULL or
// BR_MASTER_PUBKEY_NONE is not installed. Read BRWalletAccounts() for what the wallet has.
//
// Call it as BRWalletSetTaprootKey is called: right after the wallet is created, before it is
// shared with another thread or a peer manager. A tree installed later is not matched against
// blocks already scanned. FUND-SAFETY: the keys MUST come from the wallet's own seed; coins credited
// on a tree of another seed cannot be signed.
//
// This wallet never pays to an account address: change stays on the BIP84 internal chain and
// BRWalletReceiveAddress hands out script types 0, 1 and 2 only.
void BRWalletSetAccountKeys(BRWallet *wallet, uint32_t accounts, const BRMasterPubKey *bip44,
                            const BRMasterPubKey *bip49);

// The account trees installed, as BR_WALLET_ACCOUNT_* bits (0: none).
uint32_t BRWalletAccounts(BRWallet *wallet);

// Satoshis on account addresses: the part of BRWalletBalance() that sits on the installed account
// chains. For display only ("still on older addresses"). 0 for a wallet with no account tree.
uint64_t BRWalletAccountsBalance(BRWallet *wallet);

// not thread-safe, set callbacks once after BRWalletNew(), before calling other BRWallet functions
// info is a void pointer that will be passed along with each callback call
// void balanceChanged(void *, uint64_t) - called when the wallet balance changes
// void txAdded(void *, BRTransaction *) - called when transaction is added to the wallet
// void txUpdated(void *, const UInt256[], size_t, uint32_t, uint32_t)
//   - called when the blockHeight or timestamp of previously added transactions are updated
// void txDeleted(void *, UInt256, int, int) - called when a previously added transaction is removed from the wallet
void BRWalletSetCallbacks(BRWallet *wallet, void *info,
                          void (*balanceChanged)(void *info, uint64_t balance),
                          void (*txAdded)(void *info, BRTransaction *tx),
                          void (*txUpdated)(void *info, const UInt256 txHashes[], size_t txCount, uint32_t blockHeight,
                                            uint32_t timestamp),
                          void (*txDeleted)(void *info, UInt256 txHash, int notifyUser, int recommendRescan));

// wallets are composed of chains of addresses
// each chain is traversed until a gap of a number of addresses is found that haven't been used in any transactions
// this function writes to addrs an array of <gapLimit> unused addresses following the last used address in the chain
// the internal chain is used for change addresses and the external chain for receive addresses
// addrs may be NULL to only generate addresses for BRWalletContainsAddress()
// scriptType selects the address encoding: 0 = P2PKH, 1 = P2WPKH (native segwit), 2 = P2TR (taproot)
// (all three over the wallet's own trees), 3 = the BIP44 account tree as P2PKH, 4 = the BIP49 account
// tree as P2SH-P2WPKH. Types 2, 3 and 4 return 0 and derive nothing while their tree is not installed.
// returns the number addresses written to addrs
size_t BRWalletUnusedAddrs(BRWallet *wallet, BRAddress addrs[], uint32_t gapLimit, int internal, int scriptType);

// returns the first unused external address of the wallet's own trees. useSegwit is the script type:
// 0 = P2PKH, 1 = P2WPKH, 2 = P2TR. Any other value returns BR_ADDRESS_NONE (the empty address): in
// particular 3 and 4, the account trees' types, which BRWalletUnusedAddrs accepts and this never does.
BRAddress BRWalletReceiveAddress(BRWallet *wallet, int useSegwit);

// returns the first unused internal address
BRAddress BRWalletInternalChangeAddress(BRWallet *wallet);
    
// writes all addresses previously genereated with BRWalletUnusedAddrs() to addrs
//
// RETURN CONTRACT — two explicit branches, relied on by every caller:
//   addrs == NULL : returns the TOTAL available, UNCLAMPED. addrsCount is ignored entirely.
//                   This is the sizing protocol; it must never be reduced by any bound, or a
//                   caller sizing a malloc from it silently gets an empty set.
//   addrs != NULL : returns the number of addresses actually WRITTEN, always <= addrsCount.
//
// The fill path is bounds-checked against addrsCount unconditionally, so a wallet that grows
// between a caller's sizing call and its fill call truncates rather than overrunning the buffer.
// PREFER BRWalletCopyAllAddrs() for new code: this two-call form releases wallet->lock between
// the calls, so the set it sizes is not necessarily the set it fills.
size_t BRWalletAllAddrs(BRWallet *wallet, BRAddress addrs[], size_t addrsCount);

// Where each address in a BRWalletCopyAllAddrs() snapshot came from. The snapshot is ordered
// derived-chains-first, then the explicitly-watched tail, so entries [0, derived) are derived
// and [derived, derived + watched) are watched pins. Every address appears once: a pin that is
// also derived is emitted by its chain and not repeated in the tail.
typedef struct {
    size_t derived;   // BIP84 primary + legacy m/0H + BIP86 taproot chains
    size_t watched;   // explicitly-watched pins (BRWalletAddWatchedAddress) that are not derived
} BRWalletAddrOrigins;

// Snapshot every address the wallet knows, allocating the buffer internally under a SINGLE
// wallet->lock hold so the address set cannot change between sizing and filling — the TOCTOU
// window that makes the two-call BRWalletAllAddrs() form unsafe.
//
// Allocating inside the lock (rather than exporting a lock/unlock pair so a caller could hold it
// across two calls) is deliberate: wallet->lock is NON-RECURSIVE and BRWalletUnusedAddrs() takes
// it internally, so any caller-held-lock scheme deadlocks. malloc never re-enters BRWallet, so
// wallet->lock remains a leaf lock with respect to the allocator.
//
// countOut receives the number of addresses; originsOut may be NULL if the split is not needed.
// Returns a malloc'd buffer the CALLER FREES WITH free(), or NULL (with *countOut = 0) on
// allocation failure or an empty wallet.
BRAddress *BRWalletCopyAllAddrs(BRWallet *wallet, size_t *countOut, BRWalletAddrOrigins *originsOut);

// How many addresses a BRWalletCopyAllAddrs() snapshot would contain, without building one.
//
// Cheap: the sum of array_count over the derived chains plus one set lookup per watched pin (the
// pins that are also derived are not counted twice) — no allocation, no address encoding, no
// crypto. It exists as a CHANGE DETECTOR for callers that cache anything
// derived from the address set (see the compact-filter element cache in BRPeerManager), and it is
// cheap enough to call on a per-message path.
//
// Sound as such a detector because every chain here is append-only: addresses are added by
// BRWalletUnusedAddrs / the pregen helpers / BRWalletAddWatchedAddress and never removed or
// rewritten in place, so any change to the SET also changes this COUNT. A caller may therefore
// treat an unchanged count as "the address set is unchanged".
//
// Takes wallet->lock, which is a leaf lock, so this is safe to call with another subsystem's lock
// held (BRWalletGetFilterElements already does exactly that from under the peer manager's lock).
size_t BRWalletAllAddrsCount(BRWallet *wallet);

// Consistent snapshot of the change-detection key for the enumerated address set:
// a monotonic generation stamp and the address count, read under ONE lock hold.
//
// addrGen is sourced from a process-global counter, bumped at every append to an
// enumerated chain and at wallet construction. It therefore detects, in one comparison:
//   - any append (the common case);
//   - a change of WALLET, which the count alone CANNOT see — two different seeds produce
//     identical address counts with fully disjoint sets (measured: 1045 == 1045, 0 shared),
//     and being process-global it is immune to malloc handing back the same chunk.
// The count is kept alongside it as defence-in-depth: if a future author adds a chain
// mutation and forgets to bump addrGen, the count still catches it, so a missed bump
// degrades to a weaker check rather than to silent fund loss.
//
// NOT sufficient on its own. The emitted element BYTES are a function of (address strings,
// network), because BRAddressScriptPubKey encodes per BRNetworkIsTestnet(). A network
// switch leaves both fields unchanged while changing the elements — measured: count
// 645 -> 645, elements 645 -> 0. Any cache keyed on this MUST also compare
// BRNetworkIsTestnet().
void BRWalletAddrSetKey(BRWallet *wallet, uint64_t *outGen, size_t *outCount);

// true if the address was previously generated by BRWalletUnusedAddrs() (even if it's now used)
int BRWalletContainsAddress(BRWallet *wallet, const char *addr);

// Pin an address to watch permanently, independent of gap-limit derivation. Idempotent.
// Every address ever shown on the Receive screen is registered here so a receive to it is
// always in the BIP158 match set / balance detection, even if it later falls outside the
// derived window. Stored as a plain array (never as BRSet pointers) to avoid UAF.
void BRWalletAddWatchedAddress(BRWallet *wallet, const char *addr);

// true if the address was previously used as an input or output in any wallet transaction
int BRWalletAddressIsUsed(BRWallet *wallet, const char *addr);

// writes transactions registered in the wallet, sorted by date, oldest first, to the given transactions array
// returns the number of transactions written, or total number available if transactions is NULL
size_t BRWalletTransactions(BRWallet *wallet, BRTransaction *transactions[], size_t txCount);

// BRWalletTransactions and BRWalletTransactionForHash hand out the wallet's own objects after the wallet
// lock is released, and BRWalletRemoveTransaction may free them at any time from another thread. A reader
// outside the wallet uses these instead, which copy while the lock is held:

// deep copies of the registered transactions, oldest first, taken in one lock hold; same count rules as
// BRWalletTransactions. The caller frees each copy written with BRTransactionFree().
size_t BRWalletCopyTransactions(BRWallet *wallet, BRTransaction *transactions[], size_t txCount);

// the registered transactions' hashes, in BRWalletTransactions order, taken in one lock hold
size_t BRWalletTransactionHashes(BRWallet *wallet, UInt256 hashes[], size_t count);

// a deep copy of the registered transaction with the given hash, taken under the lock, or NULL;
// the caller frees it with BRTransactionFree()
BRTransaction *BRWalletCopyTransactionForHash(BRWallet *wallet, UInt256 txHash);

// serializes ALL registered transactions (oldest first) into `buf` as one persistence blob,
// holding wallet->lock across the ENTIRE size+write pass so no BRTransaction can be freed
// mid-serialize (the lock-safe replacement for the BRWalletTransactions-copy-then-serialize
// shape — same lock-release-then-use class as the saveBlocks race). Wire layout:
//   [4] tx count, then per tx: [4] serialized len, [4] blockHeight, [4] timestamp, [N] tx bytes.
// If buf == NULL or bufLen is too small, nothing is written and the REQUIRED size is returned;
// otherwise the blob is written and the number of bytes WRITTEN (== required size) is returned.
// A wallet holding more than BR_SAVED_TRANSACTIONS_MAX_COUNT transactions (BRSavedTransactions.h,
// the readers' limit) gets 0 and nothing is written: the wallet never writes a blob its reader
// refuses (TX-CKPT-CAP).
size_t BRWalletSerializeTransactions(BRWallet *wallet, uint8_t *buf, size_t bufLen);

// writes transactions registered in the wallet, and that were unconfirmed before blockHeight, to the transactions array
// returns the number of transactions written, or total number available if transactions is NULL
size_t BRWalletTxUnconfirmedBefore(BRWallet *wallet, BRTransaction *transactions[], size_t txCount,
                                   uint32_t blockHeight);

// current wallet balance, not including transactions known to be invalid
uint64_t BRWalletBalance(BRWallet *wallet);

// wallet DigiDollar balance in cents (USD) — separate from the satoshi balance
uint64_t BRWalletDigiDollarBalance(BRWallet *wallet);

// value of the wallet's coin-generation outputs that are not yet spendable: the chain tip is below
// coin height + maturity (8 below height 145,000 on mainnet, else 100). Not part of BRWalletBalance
// or BRWalletUTXOs; it moves into them as the tip pushed by BRWalletSetBlockHeight advances.
uint64_t BRWalletImmatureBalance(BRWallet *wallet);

// total amount spent from the wallet (exluding change)
uint64_t BRWalletTotalSent(BRWallet *wallet);

// total amount received by the wallet (exluding change)
uint64_t BRWalletTotalReceived(BRWallet *wallet);

// writes unspent outputs to utxos and returns the number of outputs written, or number available if utxos is NULL
size_t BRWalletUTXOs(BRWallet *wallet, BRUTXO utxos[], size_t utxosCount);

// The UTXOs coin selection draws from, in its order: confirmed coins first, then the wallet's own
// unconfirmed change; never an asset-held or unsignable output or an unconfirmed coin from someone
// else. Returns the number written, or the total when utxos is NULL.
size_t BRWalletSelectableUTXOs(BRWallet *wallet, BRUTXO utxos[], size_t utxosCount);

// SEND-GATE-SET: 1 when the outpoint is among the coins BRWalletSelectableUTXOs lists (the same predicate,
// asked of one outpoint with its own walk budget); 0 otherwise.
int BRWalletOutpointSelectable(BRWallet *wallet, UInt256 txHash, uint32_t n);

// SELECT-DEPTH: the most unconfirmed generations a send this wallet builds may stand on. Selection takes
// one of the wallet's own unconfirmed coins only while the coin's transaction has fewer than this many
// unconfirmed generations above it (at most 23), so the send has at most 24 and is at most the 25th
// transaction of its chain: a node refuses a transaction whose unconfirmed ancestors plus itself are
// more than 25.
//
// IT IS A DEPTH, NOT A COUNT. The walk follows each input path up and stops at this many generations;
// it does not add up the ancestors, nor their size. For a train (each send spending the change of the
// one before) the two are the same number. A send that MERGES several unconfirmed coins can be within
// this depth on every path and still have more than a node's 24 ancestors in all, or more than its
// size limit; a node refuses that send and this wallet does not see it coming. Counting ancestors is
// out of scope by the TX-QUEUE design (its section 1.1): under the send gate a new send has no
// unconfirmed parent at all.
//
// The one number every selection reads (BRWallet.c: SELECT_WALK_DEPTH); BRStrandedSend.h holds
// BR_STRANDED_GROUP_MAX to it plus one. A plain literal, so Swift's C importer sees it.
#define BR_WALLET_MAX_UNCONFIRMED_ANCESTORS 24

// REPUBLISH-ANCESTRY: what re-publishing the wallet's unconfirmed transaction txHash must publish, in
// order: every unconfirmed wallet transaction it spends from, directly or through others, each after its
// own parents, then txHash itself, last. A node that lacks a parent holds the child as an orphan and does
// not relay it, so a child re-published without its parent goes nowhere; the stranded-send sweep's use of
// this is BRStrandedSend.h (BRStrandedPlanAddGroup).
//
// Writes up to hashesCount hashes and returns the number written. *complete (may be NULL) is 1 when
// txHash itself was written, so the list is the whole ancestry. It is 0 when the buffer was too small or
// the walk ran out of its bounds (100 generations, 10,000 input visits); the hashes written are then
// still parents first, and none is named without its own ancestors, so they may be published as they
// are: they are the older part of the chain, the part a node can take.
//
// NOTHING WRITTEN, NOT COMPLETE, FOR A VALID SEND. The bounds can run out before anything is written,
// and the answer is then 0 with *complete 0 although the wallet holds txHash, unconfirmed and valid:
//   - more than 100 unconfirmed generations: a transaction is written only after its parents, and the
//     walk never reaches the top of such a chain, so it writes none of it;
//   - the 10,000 input visits used up first. EVERY input read is a visit, a confirmed one too, so it is
//     the inputs of the chain that count, not its length: one transaction with more than 10,000 inputs,
//     or eight generations of 1,301 inputs each, list nothing.
// That answer does not say "do not publish". A platform that gets it for a transaction it knows the
// wallet holds, unconfirmed and valid (BRWalletTransactionIsValid), publishes that transaction ALONE,
// as it did before this function existed. The three cases just below answer the same 0 and are told
// apart by those two questions, which the stranded-send sweep already asks.
//
// Writes nothing and answers 0 (and *complete 0) when the wallet does not hold txHash as one of its
// transactions, when it holds it at a height (a confirmed transaction is never re-published), or when it
// holds it as invalid (another transaction spent one of its inputs: it cannot confirm). Every hash
// written is an unconfirmed transaction the wallet holds as valid at the time of the call.
// An ancestor the wallet does not hold, holds at a height, or keeps only as a record that is not one of
// its transactions is not listed. Changes nothing in the wallet.
size_t BRWalletUnconfirmedAncestry(BRWallet *wallet, UInt256 txHash, UInt256 hashes[], size_t hashesCount,
                                   int *complete);

// wallet's unspent DigiDollar token UTXOs (SEND coin-selection input)
size_t BRWalletDigiDollarUTXOs(BRWallet *wallet, BRUTXO utxos[], size_t utxosCount);

// ASSET-SIGN-GATE: the outputs the wallet holds as DigiAsset holdings (assetUtxos), copied under the
// wallet's lock. Not pruned of spends: pair each with BRWalletOutpointAssetState. Returns the number
// written, or the total when utxos is NULL.
size_t BRWalletAssetUTXOs(BRWallet *wallet, BRUTXO utxos[], size_t utxosCount);

// true if the outpoint (txHash, n) has been spent by a registered tx. Reads the
// authoritative spentOutputs set (rebuilt every balance update from every
// registered tx's inputs — DGB, DigiAsset and DigiDollar alike), so it is the
// correct sovereign source of asset-marker spent-ness (assetUtxos is not pruned
// of spends and must not be used for this).
int BRWalletOutpointSpent(BRWallet *wallet, UInt256 txHash, uint32_t n);

// fee-per-kb of transaction size to use when creating a transaction
uint64_t BRWalletFeePerKb(BRWallet *wallet);
void BRWalletSetFeePerKb(BRWallet *wallet, uint64_t feePerKb);

// returns an unsigned transaction that sends the specified amount from the wallet to the given address
// result must be freed using BRTransactionFree()
BRTransaction *BRWalletCreateTransaction(BRWallet *wallet, uint64_t amount, const char *addr);

// The same, at feePerKb for this one build (0: the wallet's rate). Neither reads nor changes the
// wallet's rate (BRWalletSetFeePerKb), so concurrent builds and feefilter updates cannot mix in.
BRTransaction *BRWalletCreateTransactionAtFeePerKb(BRWallet *wallet, uint64_t amount, const char *addr,
                                                   uint64_t feePerKb);

// returns an unsigned transaction that satisifes the given transaction outputs
// result must be freed using BRTransactionFree()
BRTransaction *BRWalletCreateTxForOutputs(BRWallet *wallet, const BRTxOutput outputs[], size_t outCount);

// Build an unsigned DigiDollar transfer of `cents` to `recipientKey32` (decoded TD-address key);
// NULL on shortfall. Sign with BRWalletSignTransaction. Result freed by BRTransactionFree().
BRTransaction *BRWalletCreateDigiDollarTransfer(BRWallet *wallet, const uint8_t recipientKey32[32],
                                                uint64_t cents);

int BRWalletGetAddressPrivateKey(BRWallet* wallet, BRKey* key, const char* address, size_t addressLen, const void *seed, size_t seedLen);

// signs any inputs in tx that can be signed using private keys from the wallet
// forkId is 0 for bitcoin, 0x40 for b-cash
// seed is the master private key (wallet seed) corresponding to the master public key given when the wallet was created
// returns true if all inputs were signed, or false if there was an error or not all inputs were able to be signed
int BRWalletSignTransaction(BRWallet *wallet, BRTransaction *tx, int forkId, const void *seed, size_t seedLen);

// true if the given transaction is associated with the wallet (even if it hasn't been registered)
int BRWalletContainsTransaction(BRWallet *wallet, const BRTransaction *tx);

// Who holds tx once a registration returns (REGISTER-RESULT). Every register entry point below
// reports one of these, decided under the wallet's lock in the same critical section that took or
// refused tx, so a caller never has to infer ownership from a later lookup.
typedef enum {
    BR_WALLET_REGISTER_REFUSED = 0,   // the wallet does not hold tx: it was refused (money range, an unsigned
                                      // spend of a wallet coin), or it is a non-wallet tx the wallet does not
                                      // keep (confirmed, or past the kept set's bounds). The CALLER still owns
                                      // tx and releases it.
    BR_WALLET_REGISTER_KEPT,          // the wallet holds tx itself as one of its transactions (newly, or tx is
                                      // the wallet's own record passed back). The WALLET owns tx: the caller
                                      // must not release it.
    BR_WALLET_REGISTER_KEPT_FOREIGN,  // the wallet holds tx itself as an unconfirmed non-wallet tx (for the
                                      // validity and pending checks of its own). The WALLET owns tx: the caller
                                      // must not release it.
    BR_WALLET_REGISTER_DUPLICATE,     // the wallet already held a different record of tx's hash and did not
                                      // take tx (it may have moved its own record into its transactions). The
                                      // CALLER still owns tx and releases it.
    BR_WALLET_REGISTER_GATE_CLOSED,   // BR_WALLET_REGISTER_OWN_SEND only: the send gate refused tx (BRSendGate.h).
                                      // The wallet did not take tx, and did not move a non-wallet record of
                                      // its hash into its transactions. The CALLER still owns tx and releases
                                      // it. (One case keeps its ownership answer instead: when tx is the
                                      // wallet's own non-wallet record passed back, the outcome stays
                                      // KEPT_FOREIGN, the record stays where it was, and the return value is 0.)
} BRWalletRegisterOutcome;

// True when the outcome leaves tx with the wallet (KEPT or KEPT_FOREIGN): the caller must not release tx.
static inline int BRWalletRegisterOutcomeHeld(BRWalletRegisterOutcome outcome)
{
    return outcome == BR_WALLET_REGISTER_KEPT || outcome == BR_WALLET_REGISTER_KEPT_FOREIGN;
}

// How a registration checks an unconfirmed tx's signatures on wallet coins (see the three forms below).
typedef enum {
    BR_WALLET_REGISTER_TRUSTED = 0,   // as BRWalletRegisterTransactionTrusted
    BR_WALLET_REGISTER_CHECKED = 1,   // as BRWalletRegisterTransaction
    BR_WALLET_REGISTER_UNPROVEN = 2,  // as BRWalletRegisterTransactionUnproven
    BR_WALLET_REGISTER_OWN_SEND = 3,  // a send this wallet is starting now: checked as TRUSTED, and it passes the
                                      // send gate first (G2, BRSendGate.h), in the same hold of the wallet lock
                                      // as the insert. Refused by the gate, tx is neither inserted nor (when the
                                      // wallet keeps a non-wallet record of its hash) moved into the wallet's
                                      // transactions, and *outcome is BR_WALLET_REGISTER_GATE_CLOSED. A tx the
                                      // wallet already holds as its own passes: a republish. On a wallet whose
                                      // gate is not enforced yet this is exactly TRUSTED.
} BRWalletRegisterCheck;

// Registers tx with the given check. Returns what the three forms below return, and writes to *outcome
// who holds tx now. outcome must not be NULL (asserted): a caller that does not read the outcome cannot
// know whether it may release tx. Ownership follows *outcome and nothing else:
// BRWalletRegisterOutcomeHeld(*outcome) -> the wallet owns tx; otherwise the caller still does.
// Production callers use this form, pass &<their outcome> and read it with BRWalletRegisterOutcomeHeld
// (register_result_kat checks both, and that none uses the three below).
int BRWalletRegisterTransactionOutcome(BRWallet *wallet, BRTransaction *tx, BRWalletRegisterCheck check,
                                       BRWalletRegisterOutcome *outcome);

// adds a transaction to the wallet. The return value is the legacy answer, and it says NOTHING about who
// owns tx, nor whether tx is a wallet tx:
//   1 -- tx was newly added as a wallet tx (KEPT), or the wallet already held a record of tx's hash and
//        this call did not refuse it at the money-range or signature check: tx itself (KEPT, or
//        KEPT_FOREIGN for the wallet's own non-wallet record passed back) or a different object
//        (DUPLICATE, wallet and non-wallet records alike: the caller still owns tx).
//   0 -- tx was refused at the money-range or signature check (a hash the wallet did not hold: REFUSED;
//        a held non-wallet record the call would have moved into the wallet's transactions: KEPT_FOREIGN
//        when tx is that record, DUPLICATE when tx is another object of its hash), or tx is a hash the
//        wallet did not hold and a non-wallet tx, whether newly kept as foreign (KEPT_FOREIGN, the wallet
//        owns it) or not kept (confirmed, or past the kept set's bounds: REFUSED, the caller owns it).
// OWNERSHIP: read it from BRWalletRegisterTransactionOutcome's *outcome, never from this value.
int BRWalletRegisterTransaction(BRWallet *wallet, BRTransaction *tx);

// The same, accepting an unconfirmed tx's signatures on the wallet's outputs as they stand now, without
// checking them. Only for a tx that needs no check: one this wallet signed itself, or one delivered inside
// a block whose transaction list hashes to its header. The acceptance is not permanent: it is checked
// again when the tx's wallet-owned inputs change, or when a reorg takes it back to unconfirmed. Every
// other caller uses BRWalletRegisterTransaction. OWNERSHIP: as BRWalletRegisterTransaction.
int BRWalletRegisterTransactionTrusted(BRWallet *wallet, BRTransaction *tx);

// The same as BRWalletRegisterTransaction for a tx whose height the wallet has not proven itself (a
// server reported it): its signatures on wallet coins are checked at any height, at registration and at
// every balance rebuild, as an unconfirmed tx's are. OWNERSHIP: as BRWalletRegisterTransaction.
int BRWalletRegisterTransactionUnproven(BRWallet *wallet, BRTransaction *tx);

// BRWalletUpdateTransactions for heights a server reported: the records stay checked as above.
void BRWalletUpdateTransactionsUnproven(BRWallet *wallet, const UInt256 txHashes[], size_t txCount,
                                        uint32_t blockHeight, uint32_t timestamp);

// removes a tx from the wallet and calls BRTransactionFree() on it, along with any tx that depend on its outputs
void BRWalletRemoveTransaction(BRWallet *wallet, UInt256 txHash);

// returns the transaction with the given hash if it's been registered in the wallet. The object is the
// wallet's own and may be freed by BRWalletRemoveTransaction once the call returns: outside the wallet, use
// the answer only as "held or not" (or as an identity comparison), and BRWalletCopyTransactionForHash to read it.
BRTransaction *BRWalletTransactionForHash(BRWallet *wallet, UInt256 txHash);

// true if no previous wallet transaction spends any of the given transaction's inputs, and no inputs are invalid
int BRWalletTransactionIsValid(BRWallet *wallet, const BRTransaction *tx);

// true if transaction cannot be immediately spent (i.e. if it or an input tx can be replaced-by-fee)
int BRWalletTransactionIsPending(BRWallet *wallet, const BRTransaction *tx);

// true if tx is considered 0-conf safe (valid and not pending, timestamp is greater than 0, and no unverified inputs)
int BRWalletTransactionIsVerified(BRWallet *wallet, const BRTransaction *tx);

void BRFixAssetInputs(BRWallet *wallet, BRTransaction *assetTransaction);

// set the block heights and timestamps for the given transactions
// use height TX_UNCONFIRMED and timestamp 0 to indicate a tx should remain marked as unverified (not 0-conf safe)
void BRWalletUpdateTransactions(BRWallet *wallet, const UInt256 txHashes[], size_t txCount, uint32_t blockHeight,
                                uint32_t timestamp);
    
// marks all transactions confirmed after blockHeight as unconfirmed (useful for chain re-orgs)
void BRWalletSetTxUnconfirmedAfter(BRWallet *wallet, uint32_t blockHeight);

// records the chain tip as the peer manager knows it. Pass the height of the last VERIFIED block
// (BRPeerManagerLastBlockHeight), never an estimate. Not monotonic: a lower tip is accepted (reorg,
// rescan). O(1) unless a held coin-generation output crosses its maturity boundary or the tip falls,
// in which case the balance is rebuilt; balanceChanged fires only if the spendable balance changed,
// after the wallet lock is released. Safe to call with the peer manager's lock held (manager -> wallet
// order); it never calls back into the peer manager.
void BRWalletSetBlockHeight(BRWallet *wallet, uint32_t blockHeight);

// ---- the send gate (BRSendGate.h) ----------------------------------------------------------------------------

// The gate for the wallet: open, waiting (with the txid and the count of the send it waits for), or history not
// complete. Read under the wallet lock. The answer is the rule's whether or not the gate is enforced yet.
BRSendGateAnswer BRWalletSendGate(BRWallet *wallet);

// The gate for one transaction: does it spend a wallet coin, does the wallet already hold it, may it start. tx may
// be unsigned (a send about to be signed) or signed. Read under the wallet lock, in one hold with the wallet's gate.
BRSendGateTxAnswer BRWalletSendGateForTx(BRWallet *wallet, const BRTransaction *tx);

// G1, for a signer: 1 when tx may be signed, or its signature may leave the signer. Always 1 while the gate is
// not enforced; otherwise BRWalletSendGateForTx(wallet, tx).verdict == BR_SEND_GATE_TX_MAY_START. While the
// history is not complete this refuses every transaction the wallet does not hold, whatever it spends: the wallet
// cannot yet tell whose coins a sweep or a recovery move spends.
int BRWalletSendGateSignerAllows(BRWallet *wallet, const BRTransaction *tx);

// G3, for the publish: 1 when tx may be handed to the network. Always 1 while the gate is not enforced.
// Otherwise 0 for a transaction that spends a wallet coin and that the wallet does not hold as valid, and 0 for
// any transaction the wallet does not hold while the history is not complete.
// *isWalletsObject (may be NULL) is set, in the same hold of the wallet lock, to 1 when tx is the very object the
// wallet holds for its hash and 0 otherwise. A caller that refuses tx decides from it whether tx is its own to
// release, and must not read tx again once it has dropped the lock that kept the wallet's record alive: the
// wallet may free its own record at any moment after.
int BRWalletSendGatePublishAllows(BRWallet *wallet, const BRTransaction *tx, int *isWalletsObject);

// "History complete": the wallet's scan of the chain has reached the tip once since its transactions were last
// cleared (a restore, a rebuild from chain, the crash-loop breaker). Off in a new wallet object.
// FOR THE PLATFORM ONLY. Nothing in the core calls either of these two: the peer manager reports "sync
// succeeded" when the headers arrive, and the scan can be far behind (send_gate_kat holds this by reading the
// sources). The first call of either on a wallet also turns enforcement of the gate on for that wallet object,
// for good (BRSendGate.h).
void BRWalletSetHistoryComplete(BRWallet *wallet);
void BRWalletClearHistoryComplete(BRWallet *wallet);
int BRWalletHistoryComplete(BRWallet *wallet);

// 1 once the platform has stated the history on this wallet object (the gate is enforced from then on).
int BRWalletSendGateEnforced(BRWallet *wallet);

// The verified mark confirmations are counted against: the highest tip this wallet has verified on the chain it
// follows now. BRWalletSetBlockHeight and a proven height (BRWalletUpdateTransactions) raise it and never lower
// it; a value that is not a height (at or above TX_UNCONFIRMED) is ignored. BRWalletSetTxUnconfirmedAfter (a
// reorg) sets it to the join height, and BRWalletLowerVerifiedMark lowers it. At creation it is the highest
// height among the loaded transactions.
uint32_t BRWalletVerifiedMark(BRWallet *wallet);

// Lowers the mark to height when it is above it; never raises it. FOR THE PEER MANAGER: called wherever it gives
// up blocks above a height without going through BRWalletSetTxUnconfirmedAfter -- a rescan, a manager started on
// a wallet object that already has a mark, a fork adopted without its join point -- so that a tip on a branch
// the wallet has left does not count towards a confirmation. Lowering can only close the send gate. Safe to call
// with the peer manager's lock held (manager -> wallet order).
void BRWalletLowerVerifiedMark(BRWallet *wallet, uint32_t height);

// Raises the mark to one the platform saved beside its transaction checkpoint (never lowers it; a value that is
// not a height is ignored). FOR THE PLATFORM ONLY, at load, BEFORE a peer manager is created on the wallet:
// nothing in the core calls it. A peer manager created on the wallet lowers the mark to the block it starts
// from, so a seeded mark above that block does not survive: the count then follows the headers as they arrive.
// The value must come from this wallet's own earlier sync and from nowhere else.
void BRWalletSeedVerifiedMark(BRWallet *wallet, uint32_t mark);

// CANCEL-SEND (BRCancelSend.h): what a cancel of the wallet's unconfirmed send txHash would be, for the dialog.
// Read-only: it builds, signs and changes nothing. assetDetectionComplete is the platform saying asset
// detection ran to completion in this process. When `later` is given, the txids of the sends built on txHash
// (cancelled with it) are written there, at most laterCap of them; plan.laterCount is always the full count.
// The cancel itself is made by BRPeerManagerCancelSend (BRPeerManager.h), which works the plan out again.
BRCancelPlan BRWalletCancelPlan(BRWallet *wallet, UInt256 txHash, int assetDetectionComplete, UInt256 later[],
                                size_t laterCap);

// returns the amount received by the wallet from the transaction (total outputs to change and/or receive addresses)
uint64_t BRWalletAmountReceivedFromTx(BRWallet *wallet, const BRTransaction *tx);

// returns the amount sent from the wallet by the trasaction (total wallet outputs consumed, change and fee included)
uint64_t BRWalletAmountSentByTx(BRWallet *wallet, const BRTransaction *tx);

// returns 1 if the transaction pays an output this wallet owns that carries a token -- a DigiDollar output
// bound to an amount slot, or an output holding DigiAsset units (an asset instruction names it, its carrier
// cannot be classified, or the asset layer registered it) -- else 0. A DigiDollar output is zero-value by
// protocol, so the two DGB sums above do not see it. Height-agnostic: an unconfirmed transaction is classified
// as it will be once confirmed.
int BRWalletTxHasOwnedTokenOutput(BRWallet *wallet, const BRTransaction *tx);

// returns the fee for the given transaction if all its inputs are from wallet transactions, UINT64_MAX otherwise
uint64_t BRWalletFeeForTx(BRWallet *wallet, const BRTransaction *tx);

// historical wallet balance after the given transaction, or current balance if transaction is not registered in wallet
uint64_t BRWalletBalanceAfterTx(BRWallet *wallet, const BRTransaction *tx);

// fee that will be added for a transaction of the given size in bytes
uint64_t BRWalletFeeForTxSize(BRWallet *wallet, size_t size);

// fee that will be added for a transaction of the given amount
uint64_t BRWalletFeeForTxAmount(BRWallet *wallet, uint64_t amount);
    
// fee that will be added for a transaction of the given amount, without failing due to missing balances
uint64_t BRWalletForceFeeForTxAmount(BRWallet *wallet, uint64_t amount);

// outputs below this amount are uneconomical due to fees (TX_MIN_OUTPUT_AMOUNT is the absolute minimum output amount)
uint64_t BRWalletMinOutputAmount(BRWallet *wallet);

// maximum amount that can be sent from the wallet to a single address after fees
uint64_t BRWalletMaxOutputAmount(BRWallet *wallet);

// frees memory allocated for wallet, and calls BRTransactionFree() for all registered transactions
void BRWalletFree(BRWallet *wallet);

// returns the given amount (in satoshis) in local currency units (i.e. pennies, pence)
// price is local currency units per bitcoin
int64_t BRLocalAmount(int64_t amount, double price);

// returns the given local currency amount in satoshis
// price is local currency units (i.e. pennies, pence) per bitcoin
int64_t BRBitcoinAmount(int64_t localAmount, double price);

BRUTXO * BRGetUTXO(BRWallet *wallet);

// Record that (txHash, n) carries DigiAsset units the tx-local classifier cannot see --
// chiefly implicit change (the units a transfer's instructions leave unassigned, which the
// protocol credits to the transaction's LAST output). The outpoint is then held in
// assetUtxos instead of the spendable set, so plain-DGB coin selection cannot destroy it.
// Durable across balance rebuilds, not across process restart; idempotent. Returns 1 if
// this call newly excluded the outpoint, 0 if it was already registered.
// Composed spent/held answer for one outpoint, as the asset layer consumes it:
//   0 SPENT, 1 HELD, -1 UNDETECTED (funding tx unknown), -2 CONFLICTED (funding tx known
// but invalid -- another transaction spent its inputs, i.e. a stuck send that was re-sent).
// CONFLICTED cannot be derived from spent-ness: nothing ever spends the abandoned attempt's
// own change output. -3 OTHER_FAMILY (ONE-FAMILY): the output is a DigiDollar output, or its
// transaction carries both a DigiDollar marking and a DigiAsset tag; it is never an asset holding.
int BRWalletOutpointAssetState(BRWallet *wallet, UInt256 txHash, uint32_t n);

// ONE-FAMILY: 1 when the wallet holds txHash and output n of it may be spent by no asset send, no plain
// send and no sweep -- a DigiDollar output (spent only by BRWalletCreateDigiDollarTransfer), or an output
// of a transaction marked both DigiDollar and DigiAsset (spent by nothing). 0 when it may be spent.
// -1 when the wallet does not hold txHash or it has no output n: it cannot be judged, and a caller
// that gates a spend must refuse it.
int BRWalletOutpointIsOneFamilyHeld(BRWallet *wallet, UInt256 txHash, uint32_t n);

int BRWalletRegisterAssetOutpoint(BRWallet *wallet, UInt256 txHash, uint32_t n);

int BRWalletUtxoIsAsset(BRWallet* wallet, BRUTXO* utxo);

int BRWalletHasAssetUtxo(BRWallet* wallet, const char* txid, int index);

int BRWalletUtxoSpendable(BRWallet* wallet, const char* txid, int index);

void BRWalletPrintUtxos(BRWallet* wallet);

BRTransaction* BRGetTransactions(BRWallet *wallet);

BRTransaction * BRGetTxForUTXO(BRWallet *wallet, BRUTXO utxo);

uint8_t BROutputSpendable(BRWallet *wallet, const BRTxOutput output);

#ifdef __cplusplus
}
#endif

#endif // BRWallet_h

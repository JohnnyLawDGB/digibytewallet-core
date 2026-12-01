//
//  BRWalletOpen.h
//
//  The ONE recipe for opening a wallet from its seed: which key trees it
//  watches, in what order they are installed, and how saved transactions are
//  loaded. Shared by every platform so that the same seed gives the same
//  address set -- and therefore the same balance -- on Android and iOS.
//
//  Until 2026-10 the recipe lived in the Android JNI bridge (jni_wallet.c,
//  create/recoverWalletFromBytes), an Android-only compilation unit, and iOS
//  wrote its own: BRWalletNew over the BIP84 key alone. That iOS wallet watched
//  neither the legacy breadwallet tree nor the BIP86 Taproot tree, so funds on
//  either were invisible on iOS while Android counted them -- a severity-1
//  divergence (digibytewallet-ios docs/port-plan-4.0.89.md, D2). Android also
//  disagreed with itself: the session that CREATED a wallet used BRWalletNew
//  (no legacy tree) and every later unlock used BRWalletNewDual. This header is
//  the single recipe both paths and both platforms now call.
//
//  The trees, all from the same BIP39 seed:
//    BIP84  m/84'/20'/0'  "Bitcoin seed"   P2WPKH  -- receive and change
//    legacy m/0H          "DigiByte seed"  P2PKH + P2WPKH -- breadwallet-era
//                                           coins, watched so a restored old
//                                           seed shows its funds
//    BIP86  m/86'/20'/0'  "Bitcoin seed"   P2TR    -- Taproot / DigiDollar
//
//  Order is load-bearing and lives in BRWalletNewDual / BRWalletSetTaprootKey:
//  the legacy chains are registered BEFORE saved transactions are added (or
//  old m/0H transactions are rejected), and installing the Taproot key re-runs
//  the balance so saved P2TR outputs are credited. Do not reorder here.
//
//  Host KAT: digibytewallet-android native/src/test/host/wallet_open_kat/.
//  Header-only, static inline; no locking or I/O of its own.
//

#ifndef BRWalletOpen_h
#define BRWalletOpen_h

#include "BRWallet.h"
#include "BRBIP32Sequence.h"
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

// The key trees a wallet opened by this recipe watches, as data, so a platform
// parity test can assert the set rather than infer it.
#define BR_WALLET_TREE_BIP84    0x1u
#define BR_WALLET_TREE_LEGACY   0x2u
#define BR_WALLET_TREE_BIP86    0x4u
#define BR_WALLET_OPEN_TREES    (BR_WALLET_TREE_BIP84 | BR_WALLET_TREE_LEGACY | BR_WALLET_TREE_BIP86)

// The three master PUBLIC keys a wallet is opened from. Public data: a platform
// may store these to open the wallet -- and sync -- without reading the seed,
// which then is needed only to sign.
typedef struct {
    BRMasterPubKey bip84;
    BRMasterPubKey legacy;
    BRMasterPubKey bip86;
} BRWalletMasterKeys;

// Derives the three master public keys from a BIP39 seed (BRBIP39DeriveKey
// output, normally 64 bytes). The caller still owns, and zeroes, the seed.
static inline BRWalletMasterKeys BRWalletMasterKeysFromSeed(const void *seed, size_t seedLen)
{
    BRWalletMasterKeys keys;

    keys.bip84 = BRBIP32MasterPubKeyBIP84(seed, seedLen);
    keys.legacy = BRBIP32MasterPubKeyLegacy(seed, seedLen);
    keys.bip86 = BRBIP32MasterPubKeyBIP86(seed, seedLen);
    return keys;
}

// Opens a wallet watching every tree in BR_WALLET_OPEN_TREES. Use this for a new
// wallet, a restored wallet and every later unlock alike.
//
// transactions/txCount: saved transactions, exactly as for BRWalletNew. The wallet
// takes ownership of each record it KEEPS; it skips a repeated hash, an unsigned
// record and one outside the money range WITHOUT freeing it, so after the call the
// caller frees every record the wallet does not hold as itself
// (BRWalletTransactionForHash(wallet, tx->txHash) != tx), and all of them when NULL
// is returned. That lookup is valid only before the wallet is shared with another
// thread (REGISTER-RESULT; see BRWalletNew). The array stays the caller's. Pass NULL, 0 for a wallet with no history.
//
// Records are not checked against these keys: pass only this wallet's own. NULL
// comes back only if allocation fails. Free with BRWalletFree().
static inline BRWallet *BRWalletOpenWithKeys(BRTransaction *transactions[], size_t txCount,
                                             BRWalletMasterKeys keys)
{
#ifdef WALLET_OPEN_SINGLE_TREE_UNFIXED
    // RED-gate shape only: the iOS recipe before 2026-10-10, BIP84 alone. Never
    // defined in a production build.
    return BRWalletNew(transactions, txCount, keys.bip84);
#else
    BRWallet *wallet = BRWalletNewDual(transactions, txCount, keys.bip84, keys.legacy);

    if (wallet) BRWalletSetTaprootKey(wallet, keys.bip86);
    return wallet;
#endif
}

// BRWalletOpenWithKeys over keys derived from seed. The caller zeroes the seed.
static inline BRWallet *BRWalletOpenFromSeed(const void *seed, size_t seedLen,
                                             BRTransaction *transactions[], size_t txCount)
{
    return BRWalletOpenWithKeys(transactions, txCount, BRWalletMasterKeysFromSeed(seed, seedLen));
}

// ---- account trees (BRWallet.h, BR_WALLET_ACCOUNT_*) ------------------------------------------

// Derives the master PUBLIC key of each account tree named in `accounts` from a BIP39 seed:
// *bip44 = N(m/44'/20'/0'), *bip49 = N(m/49'/20'/0'), both under "Bitcoin seed". A key whose bit is
// not set is written as BR_MASTER_PUBKEY_NONE. Public data, like BRWalletMasterKeys. The private
// intermediates are zeroed inside the derivation; the caller still owns, and zeroes, the seed.
//
// Returns 1 when every named key was derived. Returns 0, with both keys BR_MASTER_PUBKEY_NONE, for
// a bit outside BR_WALLET_ACCOUNTS_ALL (a caller built against a newer set must not get a wallet
// that silently lacks a tree), for a missing seed, or for a named account with no pointer to write.
// `accounts` == 0 returns 1 and derives nothing.
static inline int BRWalletAccountKeysFromSeed(const void *seed, size_t seedLen, uint32_t accounts,
                                              BRMasterPubKey *bip44, BRMasterPubKey *bip49)
{
    BRMasterPubKey none = BR_MASTER_PUBKEY_NONE, k44 = BR_MASTER_PUBKEY_NONE, k49 = BR_MASTER_PUBKEY_NONE;
    int ok = 1;

    if (bip44) *bip44 = none;
    if (bip49) *bip49 = none;
    if (accounts & ~BR_WALLET_ACCOUNTS_ALL) return 0;
    if (accounts == 0) return 1;
    if (! seed || seedLen == 0) return 0;
    if ((accounts & BR_WALLET_ACCOUNT_COINOMI_44) && ! bip44) return 0;
    if ((accounts & BR_WALLET_ACCOUNT_COINOMI_49) && ! bip49) return 0;

    if (accounts & BR_WALLET_ACCOUNT_COINOMI_44) {
        k44 = BRBIP32MasterPubKeyAccount(seed, seedLen, BIP44_PURPOSE);
        if (memcmp(&k44, &none, sizeof(none)) == 0) ok = 0;
    }
    if (accounts & BR_WALLET_ACCOUNT_COINOMI_49) {
        k49 = BRBIP32MasterPubKeyAccount(seed, seedLen, BIP49_PURPOSE);
        if (memcmp(&k49, &none, sizeof(none)) == 0) ok = 0;
    }
    if (! ok) return 0;
    if (accounts & BR_WALLET_ACCOUNT_COINOMI_44) *bip44 = k44;
    if (accounts & BR_WALLET_ACCOUNT_COINOMI_49) *bip49 = k49;
    return 1;
}

// Opens a wallet over the three trees of BR_WALLET_OPEN_TREES plus the account trees named in
// `accounts`. bip44 and bip49 are the account master public keys (BRWalletAccountKeysFromSeed); the
// key of a tree that is not named may be NULL.
//
// A CALLER WITH NO ACCOUNT TREE CALLS BRWalletOpenWithKeys, NOT THIS WITH 0. Passing 0 here gives
// the same wallet (it is BRWalletOpenWithKeys and nothing else), but the plain call cannot be got
// wrong and is the path every wallet took before account trees existed.
//
// Order is load-bearing and follows the Taproot precedent: the three-tree wallet is opened and its
// saved transactions loaded first, then BRWalletSetAccountKeys installs the account chains and
// re-runs the balance, so saved transactions that pay account addresses are credited.
//
// transactions/txCount and ownership: exactly as for BRWalletOpenWithKeys.
//
// Returns NULL, having kept no record, for a bit outside BR_WALLET_ACCOUNTS_ALL or a named tree
// whose key is NULL or BR_MASTER_PUBKEY_NONE: a wallet that silently lacked a tree the caller asked
// for would show a balance with coins missing. Otherwise NULL only if allocation fails.
static inline BRWallet *BRWalletOpenWithAccounts(BRTransaction *transactions[], size_t txCount,
                                                 BRWalletMasterKeys trees, uint32_t accounts,
                                                 const BRMasterPubKey *bip44, const BRMasterPubKey *bip49)
{
    BRMasterPubKey none = BR_MASTER_PUBKEY_NONE;
    BRWallet *wallet;

    if (accounts & ~BR_WALLET_ACCOUNTS_ALL) return NULL;
    if ((accounts & BR_WALLET_ACCOUNT_COINOMI_44) && (! bip44 || memcmp(bip44, &none, sizeof(none)) == 0)) return NULL;
    if ((accounts & BR_WALLET_ACCOUNT_COINOMI_49) && (! bip49 || memcmp(bip49, &none, sizeof(none)) == 0)) return NULL;
#ifdef ACCOUNT_OFF_INSTALLS_CHAINS_UNFIXED
    // Comparison arm only (account_trees_kat); never defined in a production build: a caller that
    // asked for no account tree gets every tree it happened to pass a key for.
    if (bip44 && memcmp(bip44, &none, sizeof(none)) != 0) accounts |= BR_WALLET_ACCOUNT_COINOMI_44;
    if (bip49 && memcmp(bip49, &none, sizeof(none)) != 0) accounts |= BR_WALLET_ACCOUNT_COINOMI_49;
#endif

    wallet = BRWalletOpenWithKeys(transactions, txCount, trees);
    if (wallet && accounts != 0) BRWalletSetAccountKeys(wallet, accounts, bip44, bip49);
    return wallet;
}

#ifdef __cplusplus
}
#endif

#endif // BRWalletOpen_h

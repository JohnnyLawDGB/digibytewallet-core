//
//  BRPhraseKey.h
//
//  KOMODO-PHRASE. Komodo Wallet (AtomicDEX) in its standard ("iguana") mode keeps every coin under ONE key made
//  from the phrase itself, with no BIP39 seed and no BIP32 path (mm2src/crypto/src/privkey.rs, private_from_seed_hash
//  and secp_privkey_from_hash):
//      k = SHA-256(phrase bytes);  k[0] &= 248;  k[31] &= 127;  k[31] |= 64
//  with a compressed public key. DigiByte is that key as P2PKH (D...) and, as "DGB-segwit", as P2WPKH (dgb1q...).
//
//  BRPhraseKeyFromPhrase(key32, phrase, phraseLen)
//    Hashes exactly the bytes given: one different space or capital is another key, so the caller normalises the
//    phrase first. Refused (0, key32 zeroed): a NULL or empty phrase, one longer than BR_PHRASE_KEY_PHRASE_MAX
//    (BRRecoveryDerive.h's bound), and one holding a NUL byte. The clamp always leaves a valid secp256k1 key (the
//    first byte is at most 0xF8, below the group order's 0xFF, and the last one has bit 6 set).
//
//  THE RECOVERY SECRET. "Recover funds" hands every step one secret: the 64-byte BIP39 seed or, where the phrase key
//  is known too, BR_RECOVERY_SECRET_LEN (96) bytes: the seed, then the phrase key. BRRecoverySecretFromPhrase
//  (BRRecoveryDerive.h) makes it. BRRecoverySecretSeedLen(len) is the length of the seed part, which is all a BIP32
//  derivation may read.
//
//  BRRecoveryInputKey(key, secret, secretLen, hmacKey, path, pathLen)
//    The one place a recovery signer turns a coin's derivation into its key. path is the FULL path: the profile's
//    prefix, then chain and index.
//      hmacKey BR_DERIVATION_HMAC_PHRASE: the phrase key. secretLen must be 96 and path exactly { 0, 0 }; anything
//      else is refused, never answered with another key.
//      any other hmacKey: BRBIP32PrivKeyArrayPath over the seed part, as before.
//    1 when key was set; 0 otherwise (key is then wiped, when it is not NULL).
//    BR_DERIVATION_HMAC_PHRASE is a marker, never used as an HMAC key.
//
//  BRPhraseKeyProfile() is the profile "Recover funds" adds to BRDerivationProfiles' table: no path, two encodings of
//  one key, one address each (windows 1 and 0). It is deliberately not a row of that table: a platform that iterates
//  the table without handling the marker would derive nonsense for it. THE WINDOW IS FIXED: BRRecoveryGapNext and
//  BRRecoveryScanRoundStep must not be asked about this profile, nor its windows counted in
//  BRRecoveryScanRoundBound; one answered lookup is its finished answer.
//
//  A BIP39 passphrase takes no part in the key.
//
//  Comparison arms for the host KAT (phrase_key_kat in the Android repo), a set of bits tested by VALUE; 0 is what
//  ships:
//    1 RED_HEAD      the first byte is not clamped
//    2 RED_TAIL      the last byte is not clamped
//    4 RED_ORDER     the hash is read in the other byte order
//    8 RED_UNCOMPRESSED  the public key is taken uncompressed
//   16 RED_FORMATS   the profile's second encoding is P2SH-P2WPKH instead of P2WPKH
//
//  Header-only, static inline; no I/O, no allocation, no logging.
//

#ifndef BRPhraseKey_h
#define BRPhraseKey_h

#include "BRDerivationProfiles.h"
#include "BRBIP32Sequence.h"
#include "BRCrypto.h"
#include "BRInt.h"
#include "BRKey.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef PHRASE_KEY_UNFIXED
#define PHRASE_KEY_UNFIXED 0
#endif
#define PHRASE_KEY_RED_HEAD         1
#define PHRASE_KEY_RED_TAIL         2
#define PHRASE_KEY_RED_ORDER        4
#define PHRASE_KEY_RED_UNCOMPRESSED 8
#define PHRASE_KEY_RED_FORMATS      16

#define BR_DERIVATION_HMAC_PHRASE "SHA-256(phrase)"   // a marker, not an HMAC key

#define BR_PHRASE_KEY_LEN         32
#define BR_PHRASE_KEY_PHRASE_MAX  511
#define BR_RECOVERY_SECRET_SEED   64
#define BR_RECOVERY_SECRET_LEN    (BR_RECOVERY_SECRET_SEED + BR_PHRASE_KEY_LEN)

static inline const BRDerivationProfile *BRPhraseKeyProfile(void)
{
    static const BRDerivationProfile profile = {
        "Komodo Wallet (AtomicDEX)",
        "One key made from the phrase itself \xE2\x80\x94 D\xE2\x80\xA6 and dgb1q\xE2\x80\xA6 addresses",
        BR_DERIVATION_HMAC_PHRASE,
        { 0, 0, 0 }, 0,
#if PHRASE_KEY_UNFIXED & PHRASE_KEY_RED_FORMATS
        { BR_DERIVATION_FORMAT_P2PKH, BR_DERIVATION_FORMAT_P2SH_P2WPKH }, 2,
#else
        { BR_DERIVATION_FORMAT_P2PKH, BR_DERIVATION_FORMAT_P2WPKH }, 2,
#endif
        0, 1, 0
    };

    return &profile;
}

// Whether hmacKey names the phrase key rather than a BIP32 root.
static inline int BRDerivationIsPhraseKey(const char *hmacKey)
{
    return hmacKey != NULL && strcmp(hmacKey, BR_DERIVATION_HMAC_PHRASE) == 0;
}

static inline int BRPhraseKeyFromPhrase(uint8_t key32[BR_PHRASE_KEY_LEN], const void *phrase, size_t phraseLen)
{
    uint8_t md[32];

    if (! key32) return 0;
    mem_clean(key32, BR_PHRASE_KEY_LEN);
    if (! phrase || phraseLen == 0 || phraseLen > BR_PHRASE_KEY_PHRASE_MAX) return 0;
    if (memchr(phrase, 0, phraseLen) != NULL) return 0;

    BRSHA256(md, phrase, phraseLen);
#if PHRASE_KEY_UNFIXED & PHRASE_KEY_RED_ORDER
    for (size_t i = 0; i < 16; i++) { uint8_t t = md[i]; md[i] = md[31 - i]; md[31 - i] = t; }
#endif
#if ! (PHRASE_KEY_UNFIXED & PHRASE_KEY_RED_HEAD)
    md[0] &= 248;
#endif
#if ! (PHRASE_KEY_UNFIXED & PHRASE_KEY_RED_TAIL)
    md[31] &= 127;
    md[31] |= 64;
#endif
    memcpy(key32, md, BR_PHRASE_KEY_LEN);
    mem_clean(md, sizeof(md));
    return 1;
}

// Whether a recovery secret may have this length: a seed of 1 to 64 bytes, or a seed and a phrase key.
static inline int BRRecoverySecretLenOk(size_t secretLen)
{
    return (secretLen > 0 && secretLen <= BR_RECOVERY_SECRET_SEED) || secretLen == BR_RECOVERY_SECRET_LEN;
}

static inline size_t BRRecoverySecretSeedLen(size_t secretLen)
{
    return (secretLen == BR_RECOVERY_SECRET_LEN) ? BR_RECOVERY_SECRET_SEED : secretLen;
}

static inline int BRRecoveryInputKey(BRKey *key, const void *secret, size_t secretLen, const char *hmacKey,
                                     const uint32_t *path, size_t pathLen)
{
    if (! key) return 0;
    BRKeyClean(key);
    if (! secret || ! hmacKey || ! path || pathLen == 0 || ! BRRecoverySecretLenOk(secretLen)) return 0;

    if (BRDerivationIsPhraseKey(hmacKey)) {
        UInt256 s;
        int ok;

        if (secretLen != BR_RECOVERY_SECRET_LEN || pathLen != 2 || path[0] != 0 || path[1] != 0) return 0;
        memcpy(s.u8, (const uint8_t *)secret + BR_RECOVERY_SECRET_SEED, sizeof(s.u8));
#if PHRASE_KEY_UNFIXED & PHRASE_KEY_RED_UNCOMPRESSED
        ok = BRKeySetSecret(key, &s, 0);
#else
        ok = BRKeySetSecret(key, &s, 1);
#endif
        mem_clean(&s, sizeof(s));
        if (! ok) BRKeyClean(key);
        return ok;
    }

    BRBIP32PrivKeyArrayPath(key, secret, BRRecoverySecretSeedLen(secretLen), hmacKey, path, pathLen);
    return 1;
}

#ifdef __cplusplus
}
#endif

#endif // BRPhraseKey_h

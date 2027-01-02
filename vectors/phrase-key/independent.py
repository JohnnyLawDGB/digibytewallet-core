#!/usr/bin/env python3
"""Komodo Wallet (AtomicDEX) phrase-key vectors, INDEPENDENT of the core (Python standard library only).

Source: GLEECBTC/komodo-defi-framework at 9b3fd7026e9e5ad4c8bd2cba5a5499cecba8d957.
The rule is mm2src/crypto/src/privkey.rs, private_from_seed_hash and secp_privkey_from_hash. KOMODO below holds
what Komodo's own tests state for public test phrases; this script derives the same key and STOPS when any of
them differs, so the DigiByte addresses it prints rest on Komodo's numbers and not on ours.

Usage:   python3 -I independent.py > independent.txt          (mainnet)
"""

import hashlib
import importlib.util
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ind", os.path.join(HERE, "..", "recovery-derivation", "independent.py"))
ind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ind)

KMD_P2PKH = 60   # "R..."

# phrase, and what Komodo's tests state: private key hex, x of the public key, KMD address (None: not stated)
KOMODO = [
    # mm2_tests_inner.rs test_startup_passphrase: the phrase, and this 0x key, both start as this address
    ("bob passphrase", "b8c774f071de08c7fd8f62b97f1a5726f6ce9f1bcf141b70b86689254ed6714e", None,
     "RRnMcSeKiLrNdbp91qNVQwwXx5azD4S4CD"),
    # ordermatch_tests.rs lp_connect_start_bob_...: dest_pub_key of this phrase's node
    ("also shoot benefit prefer juice shell elder veteran woman mimic image kidney", None,
     "c6a78589e18b482aea046975e6d0acbdea7bf7dbf04d9d5bd67fda917815e3ed", None),
    # mm2_tests_inner.rs, the RICK message signature test: this phrase signs as this address
    ("spice describe gravity federal blast come thank unfair canal monkey style afraid", None, None,
     "R9o9xTocqr6CeEDGDH6mEYpwLoMz6jNjMW"),
]
# Valid BIP39 test phrases, which is what the apps' phrase entry accepts.
OURS = [
    "abandon " * 11 + "about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "abandon " * 23 + "art",
]


def phrase_key(phrase):
    k = bytearray(hashlib.sha256(phrase.encode("utf-8")).digest())
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def main():
    print("# Komodo Wallet phrase key: vectors/phrase-key/independent.py (independent of the core). Do not edit.")
    print("# key <private key> <compressed public key> <D address> <dgb1q address> <phrase>")
    for phrase, key, pub, kmd in KOMODO + [(p, None, None, None) for p in OURS]:
        k = phrase_key(phrase)
        point = ind.mul(int.from_bytes(k, "big"))
        ser = ind.ser(point)
        assert key is None or k.hex() == key, phrase
        assert pub is None or ser[1:].hex() == pub, phrase
        assert kmd is None or ind.b58check(bytes([KMD_P2PKH]) + ind.h160(ser)) == kmd, phrase
        print("key %s %s %s %s %s" % (k.hex(), ser.hex(), ind.address(point, 0), ind.address(point, 1), phrase))


if __name__ == "__main__":
    main()

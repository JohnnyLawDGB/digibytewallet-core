//
//  BRLegacySweepPlan.h
//
//  Which of a profile's coins go into which sweep transaction (KOMODO-PHRASE). One address can hold thousands of
//  coins, and one sweep holds at most as many as BRLegacySweepFeeCheck accepts: 624 at the default rate, by the
//  100,000-byte limit and the 0.1 DGB ceiling alike.
//
//  BRLegacySweepPlan(amounts, count, feePerKb, txOf, fees, feesMax, work) fills txOf[i] with the number (from 0) of
//  the transaction coin i goes in, or BR_LEGACY_SWEEP_PLAN_LEFT, and fees[t] with the fee transaction t pays, and
//  returns the number of transactions. They are sent in that order.
//    1. ONE TRANSACTION, AS EVER. When all the coins fit one transaction that BRLegacySweepFeeCheck accepts, they
//       all go in transaction 0, the smallest included. A sweep that signed before is the same sweep.
//    2. Otherwise a coin worth no more than the fee of its own input (160 bytes at feePerKb) is left: moving it costs
//       what it is worth or more. The others are taken LARGEST FIRST (equal amounts in list order), filling one
//       transaction after the other, so that a stop after any of them has moved the most value that many
//       transactions can.
//    3. A later transaction whose fee would be refused (5% of its coins or more) gives its smallest coin to
//       transaction 0 for one that makes it acceptable: the smallest such coin there, never the largest of all, and
//       only when transaction 0 stays acceptable. So a tail of small coins is moved at the price of one coin going
//       later than its size says. Nothing is exchanged for a transaction that this does not make acceptable.
//    4. A transaction that is still refused gives up its smallest coins, one by one, until it is accepted, and is then
//       the last one. What it gave up, and everything after it, is left: those coins are smaller still.
//  So no coin that is left is larger than a coin that is moved.
//  Coins of one transaction keep their list order; only the choice of transaction depends on the amount.
//  NOT DECIDED HERE. A rate outside BRLegacySweepFee.h's range, an amount of 0 or above MAX_MONEY, or a total above
//  it: everything is put in transaction 0 with fee 0, for the signer to refuse by name.
//  Returns 0 when count is 0, nothing is worth moving, an argument is NULL, or feesMax is too small
//  (BRLegacySweepPlanMaxTxs(count, feePerKb) is always enough); txOf is then all LEFT (when it is not NULL).
//  work: count entries, overwritten. Sorting is an in-place heapsort: no allocation, no recursion, O(n log n).
//
//  Comparison arms for the host KAT (sweep_plan_kat in the Android repo), bits tested by VALUE; 0 is what ships:
//    1 SMALLEST_FIRST   2 UNECONOMIC_KEPT   4 ONE_INPUT_MORE   8 NO_TRIM   16 NEVER_AS_EVER (rule 1 skipped)
//   32 NO_EXCHANGE (rule 3 skipped)
//
//  Header-only, static inline; no I/O, no allocation, no clock.
//

#ifndef BRLegacySweepPlan_h
#define BRLegacySweepPlan_h

#include "BRLegacySweepFee.h"
#include "BRTransaction.h"   // TX_MAX_SIZE, MAX_MONEY
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef LEGACY_SWEEP_PLAN_UNFIXED
#define LEGACY_SWEEP_PLAN_UNFIXED 0
#endif

#define BR_LEGACY_SWEEP_PLAN_LEFT (-1)

// The most coins one transaction takes at feePerKb: an estimate within the size limit and a fee within the ceiling.
// 0 when the rate is out of range.
static inline size_t BRLegacySweepPlanMaxInputs(uint64_t feePerKb)
{
    const uint64_t fixed = BR_LEGACY_SWEEP_BASE_BYTES + BR_LEGACY_SWEEP_OUTPUT_BYTES;
    uint64_t bytes = TX_MAX_SIZE, byFee;
    size_t n;

    if (feePerKb < BR_LEGACY_SWEEP_MIN_FEE_PER_KB || feePerKb > BR_LEGACY_SWEEP_MAX_FEE_PER_KB) return 0;
    // fee = bytes * rate / 1000, truncated, is at most the ceiling
    byFee = ((uint64_t)(BR_LEGACY_SWEEP_FEE_CEILING + 1) * 1000 - 1) / feePerKb;
    if (byFee < bytes) bytes = byFee;
    n = (size_t)((bytes - fixed) / BR_LEGACY_SWEEP_INPUT_BYTES);
#if LEGACY_SWEEP_PLAN_UNFIXED & 4
    n++;
#endif
    return n;
}

static inline size_t BRLegacySweepPlanMaxTxs(size_t count, uint64_t feePerKb)
{
    size_t max = BRLegacySweepPlanMaxInputs(feePerKb);

    return (count == 0) ? 0 : (max == 0) ? 1 : (count - 1) / max + 1;
}

// Whether coin a is taken before coin b.
static inline int _BRLegacySweepPlanBefore(const uint64_t *amounts, size_t a, size_t b)
{
#if LEGACY_SWEEP_PLAN_UNFIXED & 1
    if (amounts[a] != amounts[b]) return amounts[a] < amounts[b];
#else
    if (amounts[a] != amounts[b]) return amounts[a] > amounts[b];
#endif
    return a < b;
}

// A heap with the coin taken LAST at its root, so the sorted order is the order the coins are taken in.
static inline void _BRLegacySweepPlanSift(const uint64_t *amounts, size_t *v, size_t root, size_t n)
{
    for (;;) {
        size_t child = 2 * root + 1, t;

        if (child >= n) return;
        if (child + 1 < n && _BRLegacySweepPlanBefore(amounts, v[child], v[child + 1])) child++;
        if (! _BRLegacySweepPlanBefore(amounts, v[root], v[child])) return;
        t = v[root]; v[root] = v[child]; v[child] = t;
        root = child;
    }
}

static inline int _BRLegacySweepPlanSigns(uint64_t total, size_t n, uint64_t feePerKb)
{
    return BRLegacySweepFeeCheck(total, n, feePerKb, NULL, NULL) == BR_LEGACY_SWEEP_FEE_CHECK_OK;
}

static inline uint64_t _BRLegacySweepPlanTotal(const uint64_t *amounts, const size_t *v, size_t n)
{
    uint64_t total = 0;

    for (size_t i = 0; i < n; i++) total += amounts[v[i]];
    return total;
}

// Rule 3 for the transaction of the sorted coins v[at, at + take), at >= max: exchanges its smallest coin for one of
// transaction 0, v[0, max), and returns 1; or changes nothing and returns 0.
static inline int _BRLegacySweepPlanExchange(const uint64_t *amounts, size_t *v, size_t at, size_t take, size_t max,
                                             uint64_t feePerKb)
{
    const size_t small = at + take - 1;
    const uint64_t first = _BRLegacySweepPlanTotal(amounts, v, max), least = amounts[v[small]];
    const uint64_t total = _BRLegacySweepPlanTotal(amounts, &v[at], take);

    for (size_t d = max; d-- > 1; ) {
        const uint64_t given = amounts[v[d]];
        size_t coin;

        if (given <= least || ! _BRLegacySweepPlanSigns(total - least + given, take, feePerKb)) continue;
        // a larger one would leave transaction 0 with less still
        if (! _BRLegacySweepPlanSigns(first - given + least, max, feePerKb)) return 0;
        coin = v[d];
        v[d] = v[small];
        v[small] = coin;
        return 1;
    }
    return 0;
}

static inline size_t BRLegacySweepPlan(const uint64_t amounts[], size_t count, uint64_t feePerKb, int32_t txOf[],
                                       uint64_t fees[], size_t feesMax, size_t work[])
{
    const size_t max = BRLegacySweepPlanMaxInputs(feePerKb);
    uint64_t total = 0, fee = 0;
    size_t i, n = 0, at, txs = 0;
    int decidable = (max > 0), exchanged = 0, asEver;

    if (txOf) for (i = 0; i < count; i++) txOf[i] = BR_LEGACY_SWEEP_PLAN_LEFT;
    if (! amounts || ! txOf || ! fees || ! work || count == 0) return 0;
    if (feesMax < BRLegacySweepPlanMaxTxs(count, feePerKb)) return 0;

    for (i = 0; i < count; i++) {
        if (amounts[i] == 0 || amounts[i] > (uint64_t)MAX_MONEY - total) { decidable = 0; break; }
        total += amounts[i];
    }
    asEver = decidable && count <= max &&
             BRLegacySweepFeeCheck(total, count, feePerKb, NULL, &fee) == BR_LEGACY_SWEEP_FEE_CHECK_OK;
#if LEGACY_SWEEP_PLAN_UNFIXED & 16
    asEver = 0;
#endif
    if (! decidable || asEver) {
        for (i = 0; i < count; i++) txOf[i] = 0;
        fees[0] = asEver ? fee : 0;
        return 1;
    }

    for (i = 0; i < count; i++) {
#if ! (LEGACY_SWEEP_PLAN_UNFIXED & 2)
        if (amounts[i] <= ((uint64_t)BR_LEGACY_SWEEP_INPUT_BYTES * feePerKb + 999) / 1000) continue;
#endif
        work[n++] = i;
    }
    for (i = n / 2; i-- > 0; ) _BRLegacySweepPlanSift(amounts, work, i, n);
    for (i = n; i > 1; ) {
        size_t t = work[0];

        i--;
        work[0] = work[i];
        work[i] = t;
        _BRLegacySweepPlanSift(amounts, work, 0, i);
    }

    for (at = 0; at < n; at += max) {
        size_t take = (n - at < max) ? n - at : max, full = take;

        total = _BRLegacySweepPlanTotal(amounts, &work[at], take);
#if ! (LEGACY_SWEEP_PLAN_UNFIXED & 32)
        if (at > 0 && ! _BRLegacySweepPlanSigns(total, take, feePerKb) &&
            _BRLegacySweepPlanExchange(amounts, work, at, take, max, feePerKb)) {
            total = _BRLegacySweepPlanTotal(amounts, &work[at], take);
            exchanged = 1;
        }
#endif
#if LEGACY_SWEEP_PLAN_UNFIXED & 8
        (void)BRLegacySweepFeeCheck(total, take, feePerKb, NULL, &fee);
#else
        while (take > 0 && BRLegacySweepFeeCheck(total, take, feePerKb, NULL, &fee) != BR_LEGACY_SWEEP_FEE_CHECK_OK)
            total -= amounts[work[at + --take]];
#endif
        if (take == 0) break;
        for (i = 0; i < take; i++) txOf[work[at + i]] = (int32_t)txs;
        fees[txs++] = fee;
        if (take < full) break;   // rule 4: this is the last one
    }
    // An exchange changed which coins transaction 0 holds, not how many, so its fee stands.
    if (exchanged) for (i = 0; i < max; i++) txOf[work[i]] = 0;
    return txs;
}

#ifdef __cplusplus
}
#endif

#endif // BRLegacySweepPlan_h

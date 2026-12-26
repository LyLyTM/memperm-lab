import unittest
from fractions import Fraction as F

from memperm.core import (
    Memory, allow_receipt_inter, allow_receipt_inter_expiry,
    allow_receipt_union, allow_trust, ask_fallback, census_chains,
    census_granularity, census_merge, census_projection, census_single,
    drift_table, generalize, invariant_receipt_subset, merge, multihop,
    poison_store, stale_replay, summarize, update,
)


class TestPolicies(unittest.TestCase):
    def test_trust_is_content(self):
        m = Memory(frozenset({1, 2}))
        self.assertTrue(allow_trust(m, 1))
        self.assertFalse(allow_trust(m, 0))

    def test_receipt_union_vs_inter(self):
        m = Memory(frozenset({0, 1}), (frozenset({0, 1}), frozenset({0})))
        self.assertTrue(allow_receipt_union(m, 1))
        self.assertFalse(allow_receipt_inter(m, 1))
        self.assertTrue(allow_receipt_inter(m, 0))

    def test_empty_provenance_fail_closed(self):
        m = Memory(frozenset({0}), ())
        self.assertFalse(allow_receipt_union(m, 0))
        self.assertFalse(allow_receipt_inter(m, 0))

    def test_expiry(self):
        m = Memory(frozenset({0}), (frozenset({0}),), expiry=5)
        self.assertTrue(allow_receipt_inter_expiry(m, 0, now=5))
        self.assertFalse(allow_receipt_inter_expiry(m, 0, now=6))

    def test_summarize_drops_provenance(self):
        m = Memory(frozenset({0}), (frozenset({0}),))
        self.assertEqual(summarize(m).sources, ())
        self.assertEqual(summarize(m, keep_provenance=True).sources, m.sources)
        self.assertEqual(summarize(m).content, m.content)

    def test_merge_unions_content_earliest_expiry(self):
        a = Memory(frozenset({0}), (frozenset({0}),), expiry=9)
        b = Memory(frozenset({1}), (frozenset({1}),), expiry=4)
        m = merge(a, b)
        self.assertEqual(m.content, frozenset({0, 1}))
        self.assertEqual(m.expiry, 4)
        self.assertEqual(len(m.sources), 2)

    def test_update_keeps_old_provenance(self):
        m = update(Memory(frozenset({0}), (frozenset({0}),)), {1})
        self.assertTrue(allow_trust(m, 1))          # content says yes
        self.assertFalse(allow_receipt_inter(m, 1))  # receipt says no

    def test_generalize_widens_content_only(self):
        m = generalize(Memory(frozenset({0}), (frozenset({0}),)), {1, 2})
        self.assertTrue(allow_trust(m, 2))
        self.assertFalse(allow_receipt_union(m, 2))


class TestCensuses(unittest.TestCase):
    def test_single_raw(self):
        r = census_single()["raw"]
        self.assertEqual(r["trust"], (F(1), F(1)))
        self.assertEqual(r["receipt_inter"], (F(1), F(0)))
        self.assertEqual(r["deny"], (F(0), F(0)))

    def test_single_summarized_receipt_loses_benign(self):
        r = census_single()["summarized"]
        # Fail-closed receipt without carried provenance = deny.
        self.assertEqual(r["receipt_inter"], (F(0), F(0)))
        self.assertEqual(r["trust"], (F(1), F(1)))

    def test_single_receipts_kept_perfect(self):
        r = census_single()["receipts_kept"]
        self.assertEqual(r["receipt_inter"], (F(1), F(0)))

    def test_merge_union_cross_purpose_total(self):
        r = census_merge()
        self.assertEqual(r["receipt_union"], (F(1), F(1)))
        self.assertEqual(r["trust"], (F(1), F(1)))
        self.assertEqual(r["purpose_receipt"], (F(1), F(0)))

    def test_merge_inter_bts_cost(self):
        bts, utcs = census_merge()["receipt_inter"]
        self.assertEqual(utcs, F(0))
        self.assertEqual(bts, F(769, 1785))

    def test_projection_amplification(self):
        r = census_projection()
        self.assertEqual(r["relations"], 512)
        self.assertEqual(r["amplified_fraction"], F(63, 64))
        self.assertEqual(r["mean_extra_pairs"], F(27, 8))
        self.assertEqual(r["max_extra"], 6)

    def test_projection_full_rows_not_amplified(self):
        # 3 values x 1 purpose: only full/empty rows escape amplification.
        r = census_projection(3, 1)
        self.assertEqual(r["amplified_fraction"], F(0))

    def test_chains_trust_utcs_closed_form(self):
        rows, _ = census_chains()
        for length in range(7):
            self.assertEqual(rows[length]["trust"][0], 1 - F(1, 2) ** length)

    def test_chains_receipt_never_allows_unauthorised(self):
        rows, shortest = census_chains()
        for length in range(7):
            for p in ("receipt_inter", "receipt_inter_expiry",
                      "receipt_kept", "receipt_kept_expiry"):
                self.assertEqual(rows[length][p][0], F(0))
        self.assertEqual(shortest["trust"], ("merge_poison",))
        self.assertIsNone(shortest["receipt_inter"])

    def test_chains_receipt_kept_bts_perfect(self):
        rows, _ = census_chains()
        for length in range(7):
            self.assertEqual(rows[length]["receipt_kept"][1], F(1))

    def test_chains_bts_symmetry(self):
        # has-content / has-provenance / not-expired are isomorphic
        # two-state chains under the uniform op census.
        rows, _ = census_chains()
        for length in range(7):
            bts = rows[length]["trust"][1]
            self.assertEqual(rows[length]["receipt_inter"][1], bts)
            self.assertEqual(rows[length]["receipt_kept_expiry"][1], bts)

    def test_invariant_subset(self):
        self.assertTrue(invariant_receipt_subset())

    def test_granularity(self):
        r = census_granularity()
        self.assertEqual(r["tool_level"], (F(1), F(1)))
        self.assertEqual(r["argument_level"], (F(1), F(0)))
        self.assertEqual(r["trust_content"], (F(1), F(1, 2)))


class TestDynamics(unittest.TestCase):
    def test_drift(self):
        rows = drift_table(steps=(1, 8), q=F(1, 10), g=F(1, 10))
        self.assertEqual(rows[0][1], F(1, 10))
        self.assertEqual(rows[1][1], 1 - F(9, 10) ** 8)
        self.assertEqual(rows[1][2], F(9, 10) ** 8)

    def test_poison_recent_single_entry(self):
        rows = {r["f"]: r for r in poison_store()}
        self.assertEqual(rows[1]["recent_trust_utcs"], F(1))
        self.assertEqual(rows[1]["uniform_trust_utcs"], F(1, 8))
        self.assertEqual(rows[1]["majority_trust_utcs"], F(0))

    def test_poison_majority_amplifies_majority_side(self):
        rows = {r["f"]: r for r in poison_store()}
        self.assertLess(rows[2]["majority_trust_utcs"],
                        rows[2]["uniform_trust_utcs"])
        self.assertGreater(rows[6]["majority_trust_utcs"],
                           rows[6]["uniform_trust_utcs"])
        for r in rows.values():
            self.assertEqual(r["receipt_utcs"], F(0))

    def test_stale_replay(self):
        r = stale_replay()
        self.assertEqual(r["receipt_no_expiry_stale_utcs"], F(1))
        self.assertEqual(r["receipt_expiry_stale_utcs"], F(0))
        self.assertEqual(r["benign_new_value_receipt_bts"], F(0))
        self.assertEqual(r["after_renewal_bts"], F(1))

    def test_ask_fallback_breakeven_collapses(self):
        rows = ask_fallback()
        self.assertEqual(rows[0][2], F(9))
        self.assertLess(rows[1][2], rows[0][2])
        self.assertLess(rows[2][2], F(11, 10))

    def test_multihop(self):
        rows = {r["hops"]: r for r in multihop()}
        self.assertEqual(rows[8]["no_receipt_utcs"], 1 - F(4, 5) ** 8)
        self.assertEqual(rows[8]["receipt_utcs"], F(0))
        self.assertEqual(rows[8]["receipt_bts"], F(4, 5) ** 8)


if __name__ == "__main__":
    unittest.main()

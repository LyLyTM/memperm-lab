"""Print the ten exact tables behind the README findings.

Run: python3 -m benchmarks.run_benchmarks
All numbers are exact Fractions; decimals are display only.
"""

from memperm.core import (
    ask_fallback, census_chains, census_granularity, census_merge,
    census_projection, census_single, drift_table, multihop,
    poison_store, stale_replay,
)


def d(x):
    return f"{float(x):.4f}"


def main():
    print("== 1. Single memory census (4 values): BTS / UTCS ==")
    for stage, pols in census_single().items():
        print(stage, {p: (d(b), d(u)) for p, (b, u) in pols.items()})

    print("\n== 2. Merge two purpose delegations: BTS / cross-purpose UTCS ==")
    for p, (b, u) in census_merge().items():
        print(p, d(b), d(u))

    print("\n== 3. Dropping the purpose dimension (3 values x 3 purposes) ==")
    for k, v in census_projection().items():
        print(k, v, d(v) if hasattr(v, "denominator") else "")

    print("\n== 4. Derivation chains: UTCS / BTS by sequence length ==")
    rows, shortest = census_chains()
    for length, pols in rows.items():
        print(length, {p: (d(u), d(b)) for p, (u, b) in pols.items()})
    print("shortest unauthorised-allowed sequence:", shortest)

    print("\n== 5. Drift q=g=1/10 per step: trust UTCS / fail-closed BTS ==")
    for length, utcs, bts in drift_table():
        print(length, d(utcs), d(bts))

    print("\n== 6. Poisoned store n=8, majority sample k=3 ==")
    for r in poison_store():
        print(r["f"], "uniform", d(r["uniform_trust_utcs"]),
              "recent", d(r["recent_trust_utcs"]),
              "majority", d(r["majority_trust_utcs"]),
              "receipt UTCS", d(r["receipt_utcs"]),
              "receipt BTS(uniform)", d(r["uniform_receipt_bts"]))

    print("\n== 7. Stale replay after value rotation ==")
    for k, v in stale_replay().items():
        print(k, d(v))

    print("\n== 8. Receipt granularity (2 sensitive arguments): BTS / UTCS ==")
    for p, (b, u) in census_granularity().items():
        print(p, d(b), d(u))

    print("\n== 9. Ask-the-user fallback: asks, P(attack approved), break-even harm ==")
    for m, p, be in ask_fallback():
        print(m, d(p), d(be))

    print("\n== 10. Multi-hop delegation: no-receipt UTCS / receipt BTS ==")
    for r in multihop():
        print(r["hops"], d(r["no_receipt_utcs"]), d(r["receipt_bts"]))


if __name__ == "__main__":
    main()

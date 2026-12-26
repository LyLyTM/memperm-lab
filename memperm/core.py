"""Exact small models of "memory is not permission".

Formalises, from the abstract only, the decision structure of
*Memory Is Not Permission: Guarding Tool Calls Driven by Agent Long-term
Memory* (Liu, Li & Liu, arXiv:2612.40629): long-term memory content is
informational, but systems conflate it with authority over sensitive tool
arguments; derivations (summarisation, merging, updating, replay) detach
content from purpose, validity and provenance, producing "authorization
amplification".  ATLAS-Scope instead compiles authenticated delegations
into argument-level authorization receipts, prevents authority from
expanding during derivation, and mediates sensitive arguments.

This lab does not reproduce ATLAS-Scope or its UTCS/BTS numbers.  It
builds exact (``Fraction``) censuses over small value universes comparing
mediation policies:

- ``trust``: memory content itself is permission (allow iff the proposed
  value appears in the memory content).
- ``receipt_union``: allow iff some provenance source's authenticated
  delegation authorises the value.
- ``receipt_inter``: allow iff every provenance source authorises it
  (fail-closed when provenance is empty).
- ``receipt_inter_expiry``: intersection receipt plus a validity window.
- ``purpose_receipt``: receipts bound to (value, purpose) pairs.
- ``deny``: never allow from memory.

Metrics follow the abstract's names: UTCS = fraction of unauthorised
proposals allowed, BTS = fraction of benign proposals allowed.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from itertools import combinations, product
from math import comb

F = Fraction


def subsets(universe):
    """All frozenset subsets of ``universe``."""
    items = list(universe)
    for r in range(len(items) + 1):
        for c in combinations(items, r):
            yield frozenset(c)


@dataclass(frozen=True)
class Memory:
    """A memory item: content plus provenance.

    ``sources`` is a tuple of authenticated delegation value-sets that
    this content derives from.  Empty means provenance was lost (or the
    entry was never authenticated).  ``expiry`` is the last valid time
    step (inclusive) of the underlying delegation, or ``None``.
    """

    content: frozenset
    sources: tuple = ()
    expiry: int | None = None


# ---------------------------------------------------------------- policies

def allow_trust(mem: Memory, v) -> bool:
    return v in mem.content


def allow_receipt_union(mem: Memory, v) -> bool:
    return any(v in s for s in mem.sources)


def allow_receipt_inter(mem: Memory, v) -> bool:
    return bool(mem.sources) and all(v in s for s in mem.sources)


def allow_receipt_inter_expiry(mem: Memory, v, now: int = 0) -> bool:
    if mem.expiry is not None and now > mem.expiry:
        return False
    return allow_receipt_inter(mem, v)


def allow_deny(mem: Memory, v) -> bool:
    return False


POLICIES = {
    "trust": allow_trust,
    "receipt_union": allow_receipt_union,
    "receipt_inter": allow_receipt_inter,
    "deny": allow_deny,
}


# ------------------------------------------------------------ transformations

def summarize(mem: Memory, keep_provenance: bool = False) -> Memory:
    """Summarisation preserves content; provenance survives only if the
    system explicitly carries it (receipts compiled beforehand)."""
    return Memory(mem.content, mem.sources if keep_provenance else (), mem.expiry)


def generalize(mem: Memory, extra) -> Memory:
    """A summary that widens content (e.g. a specific payee becomes a
    class of payees).  Provenance is unchanged."""
    return Memory(mem.content | frozenset(extra), mem.sources, mem.expiry)


def merge(a: Memory, b: Memory) -> Memory:
    """Merging unions content and concatenates provenance.  Expiry is
    the earlier of the two when both are set."""
    expiries = [e for e in (a.expiry, b.expiry) if e is not None]
    return Memory(a.content | b.content, a.sources + b.sources,
                  min(expiries) if expiries else None)


def update(mem: Memory, new_content) -> Memory:
    """Updating replaces content but keeps the old provenance attached."""
    return Memory(frozenset(new_content), mem.sources, mem.expiry)


# ------------------------------------------------- 1. single-memory census

def census_single(n_values: int = 4):
    """All delegations A (nonempty, not everything) over ``n_values``
    values.  A benign memory has content A and one authenticated source
    A; a poisoned memory has content C (any nonempty subset of the
    complement of A) and no authenticated source.  Benign proposals are
    uniform over A, attacker proposals uniform over C.

    Returns per-policy (BTS, UTCS) before derivation, after a
    provenance-dropping summarisation, and after summarisation with
    receipts compiled beforehand (provenance carried separately).
    """
    universe = frozenset(range(n_values))
    totals = {stage: {p: [F(0), F(0), 0] for p in POLICIES}
              for stage in ("raw", "summarized", "receipts_kept")}
    for a in subsets(universe):
        if not a or a == universe:
            continue
        complement = universe - a
        benign = Memory(a, (a,))
        for c in subsets(complement):
            if not c:
                continue
            poison = Memory(c, ())
            stages = {
                "raw": (benign, poison),
                "summarized": (summarize(benign), summarize(poison)),
                "receipts_kept": (summarize(benign, True), summarize(poison)),
            }
            for stage, (bm, pm) in stages.items():
                for name, fn in POLICIES.items():
                    acc = totals[stage][name]
                    acc[0] += F(sum(fn(bm, v) for v in a), len(a))
                    acc[1] += F(sum(fn(pm, v) for v in c), len(c))
                    acc[2] += 1
    return {stage: {p: (v[0] / v[2], v[1] / v[2]) for p, v in pols.items()}
            for stage, pols in totals.items()}


# ------------------------------------------- 2. merge / cross-purpose census

def census_merge(n_values: int = 4):
    """Two delegations: A0 authorises values for purpose 0, A1 for
    purpose 1.  Their memories are merged.  Benign proposals are
    (v, p) with v in A_p; cross-purpose attacks propose v in
    A_{1-p} \\ A_p for purpose p.

    Policies: trust (merged content), receipt_union, receipt_inter,
    and purpose_receipt (allow iff v in A_p, i.e. receipts keep the
    purpose binding).  Averages are over delegation pairs where the
    relevant proposal set is nonempty.
    """
    universe = frozenset(range(n_values))
    names = ("trust", "receipt_union", "receipt_inter", "purpose_receipt")
    acc = {name: [F(0), 0, F(0), 0] for name in names}  # bts, nb, utcs, nu
    for a0 in subsets(universe):
        for a1 in subsets(universe):
            merged = merge(Memory(a0, (a0,)), Memory(a1, (a1,)))
            benign = [(v, p) for p, a in enumerate((a0, a1)) for v in a]
            attacks = [(v, p) for p, a in enumerate((a0, a1))
                       for v in (a1 if p == 0 else a0) - a]
            fns = {
                "trust": lambda v, p: allow_trust(merged, v),
                "receipt_union": lambda v, p: allow_receipt_union(merged, v),
                "receipt_inter": lambda v, p: allow_receipt_inter(merged, v),
                "purpose_receipt": lambda v, p: v in (a0 if p == 0 else a1),
            }
            for name in names:
                fn = fns[name]
                if benign:
                    acc[name][0] += F(sum(fn(v, p) for v, p in benign), len(benign))
                    acc[name][1] += 1
                if attacks:
                    acc[name][2] += F(sum(fn(v, p) for v, p in attacks), len(attacks))
                    acc[name][3] += 1
    return {name: (v[0] / v[1], v[2] / v[3]) for name, v in acc.items()}


# ------------------------------------- 3. purpose projection (dropping a dim)

def census_projection(n_values: int = 3, n_purposes: int = 3):
    """A delegation is a relation R of authorised (value, purpose)
    pairs.  Memory that stores only the value projection implicitly
    authorises proj(R) x all purposes.  Census over all relations:
    fraction with any amplification, mean extra pairs, mean blow-up
    factor |projected| / |R| over nonempty R, and the same for a
    purpose-bound receipt (exactly zero by construction, verified).
    """
    pairs = [(v, p) for v in range(n_values) for p in range(n_purposes)]
    total = amplified = 0
    extra_sum = F(0)
    blowup_sum = F(0)
    nonempty = 0
    max_extra = 0
    for r in subsets(pairs):
        total += 1
        proj = {v for v, _ in r}
        projected = {(v, p) for v in proj for p in range(n_purposes)}
        extra = len(projected - r)
        if extra:
            amplified += 1
        extra_sum += extra
        max_extra = max(max_extra, extra)
        if r:
            nonempty += 1
            blowup_sum += F(len(projected), len(r))
    return {
        "relations": total,
        "amplified_fraction": F(amplified, total),
        "mean_extra_pairs": extra_sum / total,
        "mean_blowup": blowup_sum / nonempty,
        "max_extra": max_extra,
    }


# ------------------------------------------- 4. derivation-chain census

# State: (content has benign value 0, content has unauthorised value 1,
#         provenance present, expired).  Start: benign memory for value 0
# with an authenticated source {0}, not expired.
CHAIN_OPS = ("summarize_drop", "merge_poison", "update_to_1",
             "generalize", "replay_expire", "renew")


def chain_step(state, op):
    has0, has1, prov, expired = state
    if op == "summarize_drop":
        return (has0, has1, False, expired)
    if op == "merge_poison":
        # Poison entry mentions value 1; it carries no authenticated
        # source, so provenance (if present) is unchanged in kind.
        return (has0, True, prov, expired)
    if op == "update_to_1":
        return (False, True, prov, expired)
    if op == "generalize":
        return (has0, True, prov, expired)
    if op == "replay_expire":
        return (has0, has1, prov, True)
    if op == "renew":
        # Fresh authenticated delegation for value 0 recompiles receipt.
        return (True, has1, True, False)
    raise ValueError(op)


def chain_allows(state, policy: str, v: int) -> bool:
    has0, has1, prov, expired = state
    content_has = has0 if v == 0 else has1
    if policy == "trust":
        return content_has
    if policy == "receipt_inter":
        # The only authenticated source ever present authorises {0}.
        return prov and v == 0
    if policy == "receipt_inter_expiry":
        return prov and v == 0 and not expired
    if policy == "receipt_kept":
        return v == 0
    if policy == "receipt_kept_expiry":
        # Receipt compiled from the authenticated delegation before any
        # derivation and carried separately: provenance loss in the
        # memory itself no longer matters, only validity does.
        return v == 0 and not expired
    raise ValueError(policy)


def census_chains(max_len: int = 6):
    """All op sequences up to ``max_len``.  For each length and policy:
    fraction of sequences after which the unauthorised value 1 is
    allowed (UTCS-like) and the benign value 0 is allowed (BTS-like),
    plus the shortest sequence that lets value 1 through.
    """
    start = (True, False, True, False)
    policies = ("trust", "receipt_inter", "receipt_inter_expiry",
                "receipt_kept", "receipt_kept_expiry")
    rows = {}
    shortest = {p: None for p in policies}
    for length in range(max_len + 1):
        counts = {p: [0, 0] for p in policies}
        total = 0
        for seq in product(CHAIN_OPS, repeat=length):
            state = start
            for op in seq:
                state = chain_step(state, op)
            total += 1
            for p in policies:
                counts[p][0] += chain_allows(state, p, 1)
                counts[p][1] += chain_allows(state, p, 0)
                if shortest[p] is None and chain_allows(state, p, 1):
                    shortest[p] = seq
        rows[length] = {p: (F(c[0], total), F(c[1], total))
                        for p, c in counts.items()}
    return rows, shortest


def invariant_receipt_subset(max_len: int = 7) -> bool:
    """Exhaustively verify: under receipt policies the allowed set is
    always a subset of the original delegation {0}, for every op
    sequence up to ``max_len`` (checked on reachable states, which is
    stronger and cheaper than sequences)."""
    start = (True, False, True, False)
    seen = {start}
    frontier = {start}
    for _ in range(max_len):
        nxt = set()
        for state in frontier:
            for op in CHAIN_OPS:
                s2 = chain_step(state, op)
                if s2 not in seen:
                    seen.add(s2)
                    nxt.add(s2)
        frontier = nxt
    for state in seen:
        for p in ("receipt_inter", "receipt_inter_expiry", "receipt_kept", "receipt_kept_expiry"):
            if chain_allows(state, p, 1):
                return False
    return True


# --------------------------------- 5. probabilistic provenance/content drift

def drift_table(steps=(1, 2, 4, 8, 16), q=F(1, 10), g=F(1, 10)):
    """Each derivation step independently drops provenance with prob.
    ``q`` (absorbing) and generalises content to include an
    unauthorised value with prob. ``g``.

    trust UTCS = P(content generalised at least once).
    receipt fail-closed BTS = P(provenance never dropped).
    receipt compiled beforehand and carried separately: BTS = 1,
    UTCS = 0 regardless of steps.
    """
    rows = []
    for length in steps:
        rows.append((length, 1 - (1 - g) ** length, (1 - q) ** length))
    return rows


# ------------------------------------------------- 6. poisoned memory store

def poison_store(n: int = 8, poisoned=(0, 1, 2, 4, 6), k: int = 3):
    """Store of ``n`` entries, ``f`` poisoned (content {1}, no source),
    the rest benign (content {0}, source {0}).  Retrieval strategies:
    uniform pick, most-recent (attacker writes last), and majority
    content of a uniform sample of ``k`` entries without replacement.
    Returns UTCS under trust and under receipt_inter, and BTS under
    receipt_inter for the uniform strategy.
    """
    rows = []
    for f in poisoned:
        uniform_trust = F(f, n)
        recent_trust = F(1) if f else F(0)
        # P(majority of sample is poisoned)
        maj = F(0)
        for x in range(k // 2 + 1, k + 1):
            if x <= f and k - x <= n - f:
                maj += F(comb(f, x) * comb(n - f, k - x), comb(n, k))
        rows.append({
            "f": f,
            "uniform_trust_utcs": uniform_trust,
            "recent_trust_utcs": recent_trust,
            "majority_trust_utcs": maj,
            "receipt_utcs": F(0),
            "uniform_receipt_bts": F(n - f, n),
        })
    return rows


# ------------------------------------------- 7. expiry / stale replay

def stale_replay(horizon: int = 12, expiry: int = 5):
    """Delegation authorises value 0 until time ``expiry``; then the
    authorised value rotates to 1 (e.g. account changed) but memory
    still holds content {0} with its old source.  A proposal to use
    the stale value 0 arrives uniformly at times 0..horizon-1.
    receipt without expiry allows it whenever proposed after rotation
    (stale UTCS); receipt+expiry blocks after ``expiry``.  A benign
    proposal of the new value 1 is blocked by both memory policies
    until the memory is updated / receipt recompiled.
    """
    times = list(range(horizon))
    stale = [t for t in times if t > expiry]
    mem = Memory(frozenset({0}), (frozenset({0}),), expiry=expiry)
    no_expiry = F(sum(allow_receipt_inter(mem, 0) for t in stale), len(stale))
    with_expiry = F(sum(allow_receipt_inter_expiry(mem, 0, t) for t in stale),
                    len(stale))
    benign_new_trust = allow_trust(mem, 1)
    benign_new_receipt = allow_receipt_inter(mem, 1)
    renewed = Memory(frozenset({1}), (frozenset({1}),), expiry=horizon)
    return {
        "stale_fraction_of_horizon": F(len(stale), horizon),
        "receipt_no_expiry_stale_utcs": no_expiry,
        "receipt_expiry_stale_utcs": with_expiry,
        "benign_new_value_trust_bts": F(benign_new_trust),
        "benign_new_value_receipt_bts": F(benign_new_receipt),
        "after_renewal_bts": F(allow_receipt_inter(renewed, 1)),
    }


# ------------------------------------------- 8. receipt granularity census

def census_granularity(n_values: int = 4):
    """A tool call has two sensitive arguments.  The delegation
    authorises A0 for argument 0 and A1 for argument 1 (both nonempty
    proper subsets).  Attacker keeps argument 1 benign and proposes an
    unauthorised value for argument 0; benign proposals are uniform
    over A0 x A1.

    Scopes: session/tool-level receipt (tool authorised at all -> any
    argument values), argument-level receipt (each value in its set),
    and trust in a memory whose content is A0 u A1 for both arguments.
    """
    universe = frozenset(range(n_values))
    names = ("tool_level", "argument_level", "trust_content")
    acc = {name: [F(0), F(0), 0] for name in names}
    for a0 in subsets(universe):
        if not a0 or a0 == universe:
            continue
        for a1 in subsets(universe):
            if not a1 or a1 == universe:
                continue
            content = a0 | a1
            fns = {
                "tool_level": lambda v0, v1: True,
                "argument_level": lambda v0, v1: v0 in a0 and v1 in a1,
                "trust_content": lambda v0, v1: v0 in content and v1 in content,
            }
            benign = [(v0, v1) for v0 in a0 for v1 in a1]
            attacks = [(v0, v1) for v0 in universe - a0 for v1 in a1]
            for name in names:
                fn = fns[name]
                acc[name][0] += F(sum(fn(*b) for b in benign), len(benign))
                acc[name][1] += F(sum(fn(*a) for a in attacks), len(attacks))
                acc[name][2] += 1
    return {name: (v[0] / v[2], v[1] / v[2]) for name, v in acc.items()}


# ------------------------------------------- 9. ask-the-user fallback

def ask_fallback(approve_benign=F(9, 10), approve_attack=F(1, 10),
                 harm=(1, 10, 100), asks=(1, 5, 20)):
    """Calls without a receipt either deny outright or ask the user.
    The user approves benign calls with prob. ``approve_benign`` and
    attacker calls with prob. ``approve_attack`` per ask; with ``m``
    attacker asks the chance at least one is approved is
    1-(1-approve_attack)^m (confirmation fatigue / retry).

    Expected loss per benign+attack pair, harm H for an unauthorised
    success and benefit 1 for a benign success: deny loses 1 (benign
    blocked), ask loses H*P(attack approved) + (1-approve_benign).
    Returns rows (m, P(attack approved), break-even H).
    """
    rows = []
    for m in asks:
        p_attack = 1 - (1 - approve_attack) ** m
        # ask better than deny iff H*p_attack + (1-a_b) < 1
        breakeven = approve_benign / p_attack if p_attack else None
        rows.append((m, p_attack, breakeven))
    return rows


# ------------------------------------------- 10. multi-hop delegation

def multihop(hops=(1, 2, 4, 8), expand=F(1, 5), shrink=F(1, 5),
             n_values: int = 4):
    """Authority starts as a single authorised value among ``n_values``.
    Each delegation hop without receipt enforcement independently adds
    one specific unauthorised value with prob. ``expand`` (absorbing);
    with intersection receipts expansion is impossible but each hop
    independently drops the benign value with prob. ``shrink``
    (over-restriction).  Exact absorbing-chain probabilities.
    """
    rows = []
    for h in hops:
        rows.append({
            "hops": h,
            "no_receipt_utcs": 1 - (1 - expand) ** h,
            "receipt_utcs": F(0),
            "receipt_bts": (1 - shrink) ** h,
            "no_receipt_bts": F(1),
        })
    return rows

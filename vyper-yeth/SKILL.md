---
name: vyper-yeth
description: yETH-style Vyper protocol detectors: 10 patterns covering iterative-solver invariants, share/dust accounting, multicall sequencing, unsafe division/multiplication, and stale cache reuse. Use when auditing Vyper StableSwap meta-pools or yETH-flavored vaults.
---

Audit yETH-style Vyper protocols (StableSwap-meta-pool flavor) for invariant solver, share accounting, and multicall sequencing bugs. These prompts were derived from real yETH-class findings and target patterns specific to iterative-solver pools with share-based deposits, asymmetric rounding, and admin-fee accounting.

---

## Finds unsafe arithmetic (unsafe_add/sub/mul/div) that can overflow/underflow in value-critical paths.

_Detector: `vyper_unsafe_math_hunter`_

You are auditing a Vyper smart contract for value-impacting arithmetic bugs.

Find any unsigned-integer arithmetic that can wrap (overflow/underflow) because checks are bypassed via unsafe_add, unsafe_sub, unsafe_mul, unsafe_div, or equivalent patterns.

Prioritize arithmetic that influences: mint/burn amounts, total supply, share accounting, pool invariants, reserves, pricing, or user balances.

For each finding, explain:
- The exact operation that can wrap
- Why operands can reach the dangerous ordering (e.g., a subtraction where the right side may exceed the left)
- How wrap leads to economic gain
- The minimal safe fix (guards or checked arithmetic)

Output the specific code locations (function and line numbers if available).

---

## Finds (A - B*C) patterns where the product term can exceed A, causing underflow.

_Detector: `vyper_mul_sub_hunter`_

Scan this Vyper code for the pattern: computing (A - (B * C)) or (A - f(...)) in unsigned arithmetic, especially when B, C, or f(...) depend on user inputs or mutable contract state.

Determine whether there exists any reachable state where the product term exceeds A, causing underflow or wrap.

If found, propose:
- A precondition check that prevents underflow
- A refactor that preserves correctness without unchecked arithmetic

Return the vulnerable locations and recommended code changes.

---

## Finds division operations vulnerable to divide-by-zero that corrupt accounting instead of reverting.

_Detector: `vyper_div_zero_hunter`_

Identify any division operations in this Vyper code that can execute without reverting on divide-by-zero.

This includes unsafe_div, low-level ops, or custom division routines that don't validate denominators.

Evaluate whether a zero denominator is reachable via:
- User-controlled inputs
- Rounding that drives values to zero
- State resets (empty pool, zero supply, zero balances)
- Edge-case states

Flag any case where divide-by-zero returns a value (often 0) that allows execution to proceed and corrupts accounting.

Provide mitigations: explicit denominator checks and invariant assertions.

---

## Finds iterative solvers (Newton, binary search, fixed-point) with weak convergence or missing bounds.

_Detector: `vyper_solver_hunter`_

Detect any iterative numerical method in this Vyper code:
- Fixed-point iteration
- Newton-Raphson
- Binary search
- Any loop-based numerical approximation

These are often used to compute accounting variables such as invariant, supply, exchange rates, or balances.

Check for:
- Missing or weak convergence criteria
- Acceptance of divergent steps
- Integer truncation/rounding that can collapse critical terms to 0 or explode them upward
- Missing bounds on intermediate values

Report any scenario where divergence can produce extreme outputs that feed mint/burn or withdrawals.

Recommend robust guards and failure behavior (revert on non-convergence or out-of-bounds steps).

---

## Finds formulas where truncation can collapse terms to zero, causing regime shifts in invariant curves.

_Detector: `vyper_truncation_hunter`_

Look for accounting formulas in this Vyper code that combine a sum term and a product term (or multiple aggregated terms) where integer truncation can drive a product-like term to zero.

If a term collapsing to zero would change the effective invariant/curve/regime (for example, from stable-like behavior to constant-sum-like behavior), flag it.

Explain how repeated calls could push the system into that regime and how it impacts minting or withdrawals.

Propose defensive checks: reject invalid term values, clamp, recompute at higher precision, or revert.

---

## Finds cached derived variables that become stale when primary state resets, causing accounting inconsistency.

_Detector: `vyper_stale_cache_hunter`_

Find any cached or stored derived variables in this Vyper code:
- Precomputed aggregates
- Packed caches
- Memoized values
- Stored intermediate calculations

These are intended to match primary state (balances, supply, reserves).

Check all reset paths:
- Total supply becomes zero
- Pool becomes empty
- Initialization branches
- Emergency modes

Flag any case where primary state resets but derived caches are not cleared or recomputed, allowing inconsistent internal accounting.

For each finding, show the mismatch and how it could be exploited to mint shares or withdraw assets improperly.

---

## Finds functions that accept zero amounts but still mutate state, enabling state-drift exploits.

_Detector: `vyper_zero_amount_hunter`_

Identify external/public functions in this Vyper code that accept zero amounts (deposit/withdraw/swap/mint/burn parameters) and still execute state changes such as:
- Recalculations
- Cache updates
- Rate updates
- Invariant updates

Treat "zero-amount but state-changing" as a potential state-drift exploit vector.

For each case:
- Explain what changes even when amounts are zero
- Assess whether repeated calls can accumulate drift or push the contract into an invalid state

Recommend: revert on zero amounts or early-return before any state mutation.

---

## Finds asymmetric rounding in paired operations that can be exploited for monotonic state drift.

_Detector: `vyper_rounding_hunter`_

Search for pairs of math routines in this Vyper code that round in different directions (round up vs round down) used across state updates.

Assess whether repeated calls can cause monotonic drift in stored accounting variables:
- Invariants
- Cached aggregates
- Rates
- Balances

Flag any asymmetric rounding that can be exploited by cycling calls to slowly corrupt internal state.

Propose fixes: consistent rounding strategy, error bounds, and invariant checks after updates.

---

## Finds cases where dust deposits can mint disproportionate shares via initialization or empty-pool logic.

_Detector: `vyper_dust_hunter`_

Audit this Vyper code for cases where extremely small inputs (dust deposits, minimal amounts) can mint or credit disproportionately large shares or balances.

Focus on:
- Initialization branches
- Empty-pool logic
- Any branch keyed on "total supply == 0" or similar

If tiny deposits can result in huge minted outputs, explain the arithmetic path (including any wraparound or division by small denominators).

Recommend strict bounds or reinitialization rules.

---

## Finds adversarial call sequences that can push state into exploitable invalid ranges.

_Detector: `vyper_multicall_hunter`_

Assume an attacker can call public functions in arbitrary sequences, including repeating "harmless" functions, and can choose extreme inputs.

Search for any sequence in this Vyper code that can:
- Push internal accounting variables outside normal ranges
- Create inconsistent states (e.g., aggregates contradict balances)
- Then exploit that state to mint shares or withdraw value

Report vulnerable sequences at a conceptual level and list the exact state variables and checks that are missing.

Recommend defenses: post-condition invariants after each external call and stronger state-transition validation.

---
name: symmetry-sniper
description: Find asymmetric logic in paired smart-contract operations that should mirror each other — deposit/withdraw, mint/burn, stake/unstake, add/remove, open/close, and single-vs-batch variants — where the mismatch breaks an invariant, omits a check present on only one side, or lets an attacker extract value by round-tripping. Use when reviewing contracts that expose paired or inverse state-changing entry points.
---

Analyze the codebase for symmetry violations: paired operations that should be logical inverses (or strict mirrors) but differ in ways that break invariants, bypass checks, or create profit/leakage paths.

Only report issues that can cause an invariant break, unauthorized state change, value extraction, fund leakage, locked funds, or accounting drift an attacker can force.

## Applicability gates

Only report if you can support an expected symmetry:

- There are obvious operation pairs by naming/docs/tests/events/interfaces (e.g., deposit/withdraw, mint/burn, stake/unstake, add/remove, open/close), OR
- There are single vs batch variants (doX vs doMany/multicall) operating on the same core state/assets.

Otherwise do not force findings.

## Workflow

### 1) Identify candidate pairs

- Use naming patterns, events, interfaces, and tests to map pairs.
- Include router/wrapper functions vs underlying core functions.

### 2) Build a side-by-side "state + value diff" for each pair

Compare:

- State updates (which mappings/struct fields/totals change and by how much).
- Asset movements (token/ETH transfers, fee collection, burns, escrow changes).
- Authorization and validation (roles, ownership, allowlists, pausing, limits).
- Rounding and fee math (especially if a round-trip could yield profit).
- Edge cases (zero, max, boundary conditions, partial fills, cancellation paths).

### 3) Batch vs single parity checks

For batch/multi operations:

- Ensure per-item validation and access control is preserved.
- Ensure limits/caps apply per-item or per-batch as intended (and cannot be bypassed).
- Ensure failures are handled intentionally (atomic vs partial) and cannot be abused for griefing or accounting drift.

## True-positive criteria

Report only if at least one holds with a concrete scenario:

- **Invariant break:** the pair fails to conserve or correctly invert the relevant quantity (shares, totalAssets, balances, debt) and an attacker can gain value or lock redemptions.
- **Authorization mismatch:** a sensitive check exists on one side but is missing on its counterpart, enabling unauthorized exit/withdraw/burn/close.
- **Fee/rounding asymmetry:** an attacker can round-trip to extract value or bypass fees.
- **Batch bypass:** the batch path skips a check/constraint present in the single path and an attacker can exploit it.

## False-positive filters

- Differences that are explicitly documented and demonstrably safe (e.g., withdraw has extra safety checks but no bypass).
- Functions that are internal-only and not reachable from attacker-controlled entry points.
- Symmetry differences that do not affect security-critical state or asset movement.

## Reporting requirements

- Show both functions (names + key lines), the exact asymmetry, and the minimal exploit or invariant-failure sequence.
- Provide a concrete fix: unify logic in a shared internal function, mirror missing checks/state updates, or enforce per-item validation in batch paths.

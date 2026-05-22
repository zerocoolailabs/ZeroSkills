---
name: vyper
description: Vyper compiler and language footgun detectors: 24 patterns covering reentrancy locks, raw_call return handling, bytes/memory primitives, type conversions, evaluation order, interfaces, precompiles, and create_from_blueprint. Use when auditing Vyper smart contracts.
---

Audit Vyper smart contracts for compiler/language footguns that frontier models often miss. These are bug patterns specific to Vyper's semantics: how it handles reentrancy locks, raw calls, bytes/memory, type conversions, evaluation order, interfaces, precompiles, and `create_from_blueprint`. Apply each section below as a separate sub-detector — each has its own applicability gates and false-positive controls.

---

## Detects cross-function reentrancy vulnerabilities caused by Vyper's misallocated named nonreentrancy locks in versions 0.2.15-0.3.0.

_Detector: `vyper_named_lock_hunter`_

Analyze Vyper code for compiler-level nonreentrancy failures involving named locks that are intended to be shared across functions but may not be enforced at runtime.

Applicability gates (only report if evidence supports dependency on same-key locking):
- The codebase contains Vyper contracts (.vy), AND
- Multiple functions use @nonreentrant("<same key>") (same string key), AND
- Those functions share security-critical state (balances/shares/accounting/roles/config) and/or perform external interactions.

Version gate (important for confidence):
- Attempt to identify the Vyper compiler version (e.g., `# @version` header, build tooling pin, deployment metadata).
- Treat as high-confidence only if the version is in an affected range described by the known issue (e.g., 0.2.15 / 0.2.16 / 0.3.0 as referenced by the vulnerability class). If version is unknown, report as “potentially version-dependent” but still require a concrete exploit path.

Workflow:
1) Enumerate nonreentrant usage
- List all functions annotated with @nonreentrant and group by key string.
- For each group (same key), list shared storage writes and the assets/state they protect.

2) Identify reentrancy windows
- For each function in the group, locate external interactions (raw_call, interface calls, token transfers, callbacks) and check ordering vs effects.
- Mark any path where an external call occurs before all critical storage updates are finalized.

3) Model cross-function reentry
- For each reentrancy window, consider whether attacker-controlled code can re-enter a different function in the same key group and observe/modify inconsistent state.

True-positive criteria:
- You can point to:
  - the @nonreentrant same-key group,
  - an external call window in one function,
  - a reachable reentry path into another same-key function,
  - and a harmful outcome (double-withdraw/double-mint/bypass of limits/corrupted accounting/privilege misuse).

False-positive filters:
- Compiler version is confirmed patched for this class of issue.
- Only one function uses the key (no cross-function dependence).
- Functions are not externally reachable or cannot hit an external call before effects.
- Additional independent reentrancy protections exist that make cross-function reentry infeasible.

Reporting requirements:
- File/function list for the same-key group, compiler version evidence, the reentry window, the reentered function, and the resulting state/value impact.
- Remediation: upgrade compiler, avoid relying on same-key cross-function locks in affected versions, and/or refactor to a single guarded internal function or explicit shared lock storage.

---

## Detects empty-string @nonreentrant decorators that produce no runtime reentrancy checks in affected Vyper versions.

_Detector: `vyper_empty_lock_hunter`_

Analyze Vyper code for empty-string @nonreentrant lock bypass (@nonreentrant("") or @nonreentrant('')) where no runtime lock may be emitted in affected compiler versions.

Applicability gates:
- The codebase contains Vyper contracts (.vy), AND
- There is an exact match of @nonreentrant("") or @nonreentrant('') on a function, AND
- The function is externally reachable and performs security-critical actions (moves funds, updates balances/shares/accounting, changes privileged config) and/or has external interactions.

Version gate:
- Determine compiler version (via `# @version` header or toolchain pin). If unknown, report as “potentially version-dependent” and focus on exploitability.
- Treat as low-confidence if compiler is confirmed patched (e.g., >=0.3.10 as commonly referenced for this class).

Workflow:
1) Locate empty-key decorators
- Grep for the exact empty-string forms.
- For each occurrence, identify the function’s critical state updates and any external calls.

2) Identify reentrancy surface
- If the function makes any external call (token transfer hooks, raw_call, interface calls), model same-function reentry and reentry into other state-mutating functions.

True-positive criteria:
- The function is effectively unguarded (empty-key decorator), reachable by an attacker, and there is a realistic reentrancy window that leads to double-withdraw/double-mint/bypass of limits or corrupted accounting.

False-positive filters:
- Lock name is non-empty.
- Function is not externally reachable or cannot reach an external call and cannot move funds/critical state.
- Compiler is confirmed patched and the decorator is known-safe in the deployed toolchain.

Reporting requirements:
- File/function and the exact decorator line, compiler version evidence, reentrancy window, exploit narrative, impact, and remediation (use non-empty lock keys, upgrade compiler, add explicit reentrancy guard patterns).

---

## Detects raw_call usage where the success flag can return garbage values due to missing max_outsize in affected Vyper versions.

_Detector: `vyper-raw-call_success_hunter`_

Analyze Vyper code for raw_call success-flag miscompilation where the boolean success result can become unpredictable (“garbage True/False”) when revert_on_failure=False and max_outsize is omitted or 0.

Applicability gates:
- Vyper contracts use raw_call(..., revert_on_failure=False), AND
- The call captures/uses the returned success boolean, AND
- max_outsize is omitted (default 0) or explicitly set to 0, AND
- The success boolean gates security-critical behavior (fund movement, accounting, config/role changes, unlocking withdrawals, finalizing positions).

Version gate:
- Identify the compiler version. Treat as high confidence only if the toolchain is in an affected range (the class is often referenced as patched by vyper >=0.3.8). If unknown, report as “potentially version-dependent” but still require a concrete impact path.

Workflow:
1) Enumerate raw_call sites
- List every raw_call with revert_on_failure=False and record whether max_outsize is absent/0.
- Identify whether the returned success value is used in branching/assertions.

2) Validate impact of incorrect success
- Model both failure directions:
  - success may be true on failure (state updates proceed without the external effect),
  - success may be false on success (reverts/skips transitions causing lock/DoS).

True-positive criteria:
- You can show a reachable path where the external call can fail (or succeed) under attacker influence, and the contract’s logic uses the success flag to decide a critical state/value change, producing theft, incorrect crediting, or permanent lock/DoS.

False-positive filters:
- max_outsize is positive.
- revert_on_failure=True.
- Success is ignored and no logic depends on it.
- Compiler is confirmed patched and the pattern is known-safe for the deployed version.

Reporting requirements:
- File/function, the raw_call line, how success gates critical logic, a realistic failure/success scenario, impact, and remediation (set max_outsize>0 where appropriate, avoid relying on raw_call success in affected versions, upgrade compiler, or enforce effects/receipts via balance checks).

---

## Detects raw_call patterns where value forwarding is silently ignored when using delegatecall or staticcall.

_Detector: `vyper-raw-call_value_hunter`_

Analyze Vyper code for raw_call value-forwarding footguns where value= is silently ignored under is_delegate_call=True or is_static_call=True.

Applicability gates:
- Vyper contracts use raw_call with value=..., AND
- The same raw_call sets is_delegate_call=True OR is_static_call=True, AND
- The surrounding logic assumes ETH was forwarded as part of the call (credits user, marks payment settled, executes an action that should require payment), OR the system expects forwarding to prevent funds from accumulating/sticking.

Workflow:
1) Locate suspect raw_call patterns
- Grep for raw_call occurrences where both value= and (is_delegate_call or is_static_call) are present.
- Identify caller-facing functions that expose this behavior (multicall/batch routers are high priority).

2) Validate “payment proof”
- Determine how the code proves payment occurred:
  - If it relies only on “we passed value=”, that is high risk.
  - If it verifies balance deltas or uses explicit receipts, risk is lower.

True-positive criteria:
- There is a reachable path where the contract’s logic grants an outcome contingent on forwarding ETH, but the ETH is not actually forwarded (because value is ignored), leading to free execution/free minting, broken settlement, or stuck funds/accounting divergence.

False-positive filters:
- value= is used only with normal CALL (no delegate/static).
- The code independently verifies payment (balance delta, receipt mechanism) and does not assume forwarding.
- The call is not reachable in production or is clearly test-only.

Reporting requirements:
- File/function, the raw_call site, what the code assumes about forwarding, the resulting exploit/failure mode, and remediation (do not set value with delegate/static, refactor to explicit CALL for forwarding, add balance-delta verification).

---

## Detects slice() calls with variable start/length that can overflow and bypass bounds checks in affected Vyper versions.

_Detector: `vyper-slice_hunter`_

Analyze Vyper code for slice() bounds-check hazards where start+length overflow can bypass bounds checks in affected compiler versions, enabling out-of-bounds reads/writes or length-slot corruption.

Applicability gates:
- Vyper contracts use slice(<bytes_or_array>, start, length), AND
- start and/or length are non-literals (derived from user input, storage, or external return data), AND
- The sliced output influences security-critical logic (authorization, amount computation, indexing, ABI decoding, external call construction) OR is written back to storage.

Version gate:
- Attempt to identify compiler version; if unknown, report as “potentially version-dependent” and focus on reachability + security-critical use.

Workflow:
1) Enumerate slice() usage
- List every slice() call and classify the target (storage Bytes/DynArray, memory Bytes, calldata).
- Determine whether start/length are constant vs variable.

2) Trace control and use
- For variable start/length, trace whether an attacker can influence them.
- Identify whether the slice result is trusted and fed into critical operations (decode, convert, auth checks, external calls).

True-positive criteria:
- Attacker can influence start/length in a reachable path, the slice result is used in a security-critical sink, and there is a plausible overflow/bounds-bypass condition consistent with the affected compiler behavior, leading to unauthorized access, corrupted critical values, or state corruption.

False-positive filters:
- start and length are compile-time constants.
- start/length are tightly bounded by trusted checks and attacker cannot influence them.
- Slice output is not used for any security-critical decision and is not persisted.

Reporting requirements:
- File/function + slice site, parameter provenance, how the slice output is used, impact narrative, and remediation (upgrade compiler, clamp start/length safely, avoid variable slice on affected versions, validate decoded structures).

---

## Detects concat() usage that can cause out-of-bounds memory writes in affected Vyper versions.

_Detector: `vyper-concat_hunter`_

Analyze Vyper code for concat() memory-corruption hazards in affected compiler versions (e.g., CVE-2024-22419 / GHSA-2q8v-3gqq-4f8p class), where concat can write out of bounds and overwrite previously allocated memory.

Applicability gates:
- Vyper contracts use concat(), AND
- concat inputs include attacker-influenced bytes (user input, external return data, attacker-influenced storage) OR concat output is used in security-critical contexts:
  - constructing calldata for external calls (method_id + abi encoding),
  - building raw_call payloads,
  - computing/deriving recipients or amounts,
  - producing return values consumed by other contracts.

Version gate:
- Identify compiler version if possible; if unknown, report as “potentially version-dependent” but still require a concrete path where corrupted memory would affect a security-critical sink.

Workflow:
1) Locate and classify concat sites
- Enumerate concat() calls and classify what the output is used for (external call payload, hashing, return value, internal computation).
- Identify attacker influence over concatenated inputs (length/content).

2) Assess the security impact of memory corruption
- Determine which values could be overwritten in the same execution frame (addresses, amounts, selectors, decoded structs).
- Prioritize cases where concat output directly feeds raw_call/external calls or fund-moving logic.

True-positive criteria:
- concat runs on attacker-influenced inputs and the output (or neighboring memory values) can influence a security-critical operation in the same call, plausibly leading to wrong call target/args, wrong recipient/amount, or corrupted accounting.

False-positive filters:
- concat is used only on small constants with no attacker influence and no security-critical effect.
- concat output is not used for sensitive operations (only logging/metadata).
- Compiler version is confirmed not affected for this advisory class.

Reporting requirements:
- File/function, concat site, attacker influence path, the sensitive sink impacted, and remediation (upgrade compiler, avoid concat in sensitive contexts on affected versions, use safer encoding patterns).

---

## Detects external calls with dynamic return types where malformed returndata can cause input buffer reads.

_Detector: `vyper_return_buffer_hunter`_

Analyze Vyper code for external-call return-data hazards where malformed returndata can cause reads from the input buffer (attacker-controlled calldata) instead of genuine returndata in affected compiler conditions (GHSA-gp3w-2v2m-p686 class).

Applicability gates:
- Vyper contracts make external interface calls that return dynamic types (Bytes/String/DynArray or tuples containing them), AND
- The callee can be attacker-controlled or insufficiently trusted (plugin targets, arbitrary “target” addresses, callbacks/adapters), AND
- The returned data influences security-critical logic (amounts/recipients/auth/routing/pricing/debt/credit).

Version gate:
- Identify compiler version if possible; if unknown, report as “potentially version-dependent” but still require a concrete trust + sink path.

Workflow:
1) Enumerate external calls and return types
- List external interface calls and their declared return types.
- Flag dynamic returns (Bytes/String/DynArray) and record how the return is used.

2) Validate target trust/provenance
- Determine whether the call target is immutable/trusted or attacker-selectable.
- If attacker-selectable, treat return data as adversarial and look for minimal validation patterns.

3) Trace return data to sinks
- Identify where returned bytes/arrays are decoded or used to compute sensitive values.

True-positive criteria:
- Attacker can influence the callee (or return data) and the contract uses dynamic returndata for a sensitive decision without robust validation, making a malformed returndata → input-buffer confusion plausible, leading to auth bypass, wrong recipients/amounts, or state corruption.

False-positive filters:
- Callee is strongly trusted/immutable and cannot be attacker-controlled.
- Return types are fixed-size or the code robustly validates returndata lengths/structure before use.
- Returned values are used only for logging/UI.

Reporting requirements:
- File/function, call site + return type, how attacker controls target/return, sensitive sink usage, and remediation (upgrade compiler, clamp/validate returndata lengths, restrict targets, avoid dynamic returns from untrusted callees).

---

## Detects ecrecover usage where stale memory can be returned when signatures fail to verify in affected Vyper versions.

_Detector: `vyper-ecrecover_hunter`_

Analyze Vyper code for signature-verification pitfalls involving ecrecover where invalid signatures may yield stale/undefined recovered addresses under affected compiler/memory semantics (GHSA-f5x6-7qgp-jhf3 class).

Applicability gates:
- Vyper contracts call ecrecover(...), AND
- The recovered address is used to authorize a security-critical action (fund transfers/withdrawals/approvals/admin config), AND
- The code relies primarily on recovered==expected as the validity check.

Version gate:
- Identify compiler version; if unknown, report as “potentially version-dependent” but still require a concrete auth-gate path.

Workflow:
1) Enumerate ecrecover usage
- List each ecrecover call and what it authorizes (which function, which action).
- Identify whether the code performs additional signature hardening (v/r/s constraints, domain separation, nonce checks, explicit failure handling).

2) Assess stale-data risk and bypass feasibility
- Look for patterns where invalid signatures might not overwrite output buffers and the code does not guard against stale memory results.
- Prioritize cases where recovered is compared directly to a privileged signer and nothing else prevents action.

True-positive criteria:
- ecrecover result gates a privileged action, the code lacks robust validity checks beyond equality, and an attacker could plausibly cause invalid signatures to be treated as valid due to stale/undefined recovered values, leading to fund/privilege compromise.

False-positive filters:
- ecrecover is not used for authorization (only logging/metadata).
- The code performs robust signature verification beyond ecrecover equality (strict v/r/s checks, explicit failure handling, nonce and domain separation).
- Compiler/toolchain is confirmed patched and known-safe for this advisory class.

Reporting requirements:
- File/function, ecrecover site, the exact authorization gate, bypass narrative, impact, and remediation (upgrade compiler, add strict signature validation, clear/guard memory assumptions, consider safer verification libraries/patterns).

---

## Detects internal functions with multiple default parameters that may be applied in wrong order in affected Vyper versions.

_Detector: `vyper_defaults_hunter`_

Analyze Vyper code for internal function default-argument miscompilation hazards where multiple defaults may be applied in the wrong order and typechecking may be bypassed in affected compiler versions (GHSA-ph9x-4vc9-m39g class).

Applicability gates:
- There exist @internal functions with 2+ default parameters, AND
- There are call sites that omit one or more arguments (relying on defaults), AND
- Defaulted parameters influence security-critical behavior (amounts/recipients/roles/fees/config toggles).

Version gate:
- Identify compiler version if possible; if unknown, report as “potentially version-dependent” but still require a concrete security impact.

Workflow:
1) Enumerate internal default usage
- List all internal functions with 2+ defaults.
- List all call sites where not all args are supplied.

2) Assess security sensitivity
- Identify which defaulted parameters affect critical logic and whether callers can influence control flow to reach problematic call sites.

3) Model wrong-default application impact
- Consider how behavior changes if defaults are applied in the wrong order (or with type mismatch), and whether that can grant attacker advantage (wrong recipient, wrong amount, wrong role id).

True-positive criteria:
- A reachable call path uses omitted args to an internal function with 2+ defaults, and misapplied defaults could plausibly change a security-critical parameter leading to theft, authorization bypass, or permanent misconfiguration.

False-positive filters:
- All call sites pass all parameters (defaults unused).
- Defaults are benign and cannot affect security-critical behavior.
- Compiler is confirmed patched for this advisory class.

Reporting requirements:
- File/function, the internal signature + call site(s), which parameter(s) would be wrong, the resulting exploit/failure mode, and remediation (avoid multiple defaults in internal fns on affected versions, pass all args explicitly, upgrade compiler).

---

## Detects Bytes equality comparisons that can produce incorrect results due to dirty bytes in affected Vyper versions.

_Detector: `vyper_bytes_eq_hunter`_

Analyze Vyper code for bytestring comparison correctness hazards where Bytes[N<=32] equality/inequality can behave incorrectly in affected compiler versions (e.g., dirty bytes and/or missing length comparison).

Applicability gates:
- The code compares Bytes types of length <= 32 using == or !=, AND
- The comparison gates security-critical behavior (withdrawals/claims/admin actions/whitelists/routing/auth), AND
- At least one side of the comparison can contain dirty bytes or ambiguous-length values (commonly from slice/concat/user input/external returns).

Version gate:
- Identify compiler version; treat as low-confidence if compiler is confirmed patched (commonly referenced as >=0.3.2 for this class).

Workflow:
1) Locate security-critical Bytes comparisons
- Enumerate ==/!= comparisons where operands are Bytes (not bytes32) and length <= 32.
- Identify how each operand is constructed (user input, slice/concat, stored value, external return).

2) Assess bypass impact
- Determine what the comparison gates (who gets access, who receives funds, what config changes).
- Consider whether an attacker can craft an operand that compares equal incorrectly.

True-positive criteria:
- A Bytes[N<=32] comparison gates a critical action and attacker can influence bytes to exploit incorrect equality semantics, enabling unauthorized action or value movement.

False-positive filters:
- Operands are bytes32 (fixed-size) rather than Bytes.
- Comparison is not security-relevant (only logging/UI).
- Compiler is confirmed patched and the encoding sources are clean/normalized.

Reporting requirements:
- File/function, the comparison site, operand provenance, bypass narrative, impact, and remediation (use bytes32 hashes/keccak comparisons, normalize lengths, upgrade compiler).

---

## Detects JSON-imported interfaces returning bytes that may lack proper length clamping in affected Vyper versions.

_Detector: `vyper_json_iface_hunter`_

Analyze Vyper projects for interface codegen hazards when importing interfaces from JSON ABIs, especially where functions return bytes/Bytes and return-length clamping may be unsafe in affected versions.

Applicability gates:
- The project imports interfaces from JSON ABIs (e.g., .json interfaces), AND
- Any imported function returns bytes/Bytes (dynamic-length), AND
- The returned bytes are used in security-critical logic (decoding, constructing calldata, validating proofs/signatures, computing recipients/amounts), AND
- The callee can be attacker-controlled or insufficiently trusted.

Version gate:
- Identify compiler version; treat as low-confidence if compiler is confirmed patched (commonly referenced as >=0.3.2 for this class), but still evaluate trust and usage.

Workflow:
1) Identify JSON interface imports and risky return types
- Locate JSON ABI interface usage and list functions returning bytes/Bytes.
- Find call sites and record the callee addresses and trust assumptions.

2) Trace returned bytes to sinks
- Determine where returned bytes are decoded/used in ways that could affect funds or authorization.

True-positive criteria:
- Contract calls an attacker-influenced or insufficiently trusted external contract via a JSON-imported interface returning bytes/Bytes, and the returned bytes are used for a sensitive decision without robust length/structure validation, creating a plausible malformed-returndata → memory/logic corruption path.

False-positive filters:
- Interfaces are defined in .vy (not JSON) or returns are fixed-size.
- Callee is strongly trusted/immutable and return data cannot be attacker-influenced.
- Returned bytes are not used for security-critical logic.

Reporting requirements:
- File/function, interface import evidence, the call site + return type, target trust analysis, sensitive sink usage, and remediation (prefer .vy interfaces, add explicit length clamps/validation, restrict targets, upgrade compiler).

---

## Detects type conversion footguns where convert() can cause silent value corruption through padding or sign extension.

_Detector: `vyper-convert_hunter`_

Analyze Vyper code for convert() type-conversion footguns that can silently change values via padding/rotation/sign-extension/narrowing, leading to wrong recipients, wrong amounts, or bypassed validation when developers assume Solidity-like casting.

Applicability gates:
- The code uses convert(), AND
- The conversion result influences security-critical behavior (recipient derivation, amount computation, authorization decisions, calldata construction), AND
- The source value can be attacker-influenced (user input, external return data, attacker-influenced storage) OR is derived from ad-hoc slicing/packing.

Workflow:
1) Enumerate convert() sites and classify conversions
- For each convert(), record source type → target type (bytes/Bytes/bytes32 ↔ address, bytes ↔ uint/int, int ↔ uint, narrowing to smaller widths).

2) Trace provenance and invariants
- Determine whether the source value is attacker-controlled or ambiguous (e.g., from slice/concat).
- Determine what invariants the code assumes about encoding/range (e.g., “this bytes represents an address”).
- Check whether the code validates format/range BEFORE convert() (bounds checks, explicit encoding checks, hashing, ABI decoding).

3) Validate concrete misuse impact
- Identify whether a crafted input could yield an unintended address/amount after convert(), and whether that bypasses checks or redirects funds.

True-positive criteria:
- convert() is applied to attacker-influenced or ambiguously encoded values and the result is used to move funds or authorize actions, enabling a plausible “wrong recipient/wrong amount/bypass” outcome.

False-positive filters:
- convert() is only used on constants or values already strongly validated/ABI-decoded.
- The converted value is subsequently hashed/validated in a way that makes exact conversion irrelevant.

Reporting requirements:
- File/function, convert() site, source provenance, the security-critical sink, a concrete misuse narrative, and remediation (use ABI decoding for structured data, validate encoding/ranges explicitly before convert, avoid ad-hoc slicing+convert for critical values).

---

## Detects expressions with side effects where right-to-left or undefined evaluation order can cause unexpected behavior.

_Detector: `vyper_eval_order_hunter`_

Analyze Vyper code for evaluation-order hazards where operand/argument evaluation order (right-to-left or undefined in some constructs) can change control flow when expressions include side effects.

Applicability gates:
- There exist expressions where at least one operand/argument has side effects (external call, raw_call, internal function with state writes, pop() on storage DynArray, contract creation builtins), AND
- The expression result influences a security-critical decision (authorization, amount/recipient selection, state transition gating) OR affects which external call is made.

Workflow:
1) Identify side-effectful expressions
Scan for:
- Boolean/arithmetic/comparison expressions mixing calls and state reads.
- Function/event/log calls whose arguments include side-effectful expressions (assume argument evaluation order may be undefined).
- Inline expressions where one operand depends on another’s mutation.

2) Check dependency on evaluation order
- For each candidate, rewrite mentally into explicitly sequenced statements in both plausible orders.
- If behavior differs (different state read, different branch taken, different values passed), treat as high risk.

3) Validate exploitability
- Determine whether attacker can influence the side-effectful call (target, return value, whether it reenters) and whether order inversion can bypass checks or change recipients/amounts.

True-positive criteria:
- You can demonstrate that different evaluation orders lead to different security-relevant outcomes (bypassed check, wrong amount/recipient, unintended state change), and the attacker can realistically trigger the path.

False-positive filters:
- All operands are pure (no side effects).
- The expression does not affect security-critical behavior.
- Side effects are already separated into standalone statements before the expression (safe pattern).

Reporting requirements:
- File/function, the exact expression, why order matters, the differing outcomes, attacker trigger path, and remediation (refactor into explicit sequenced statements; avoid side-effectful expressions inside multi-arg constructs; separate event arg computation from state-changing calls).

---

## Detects signed integer array indices that can bypass bounds checks or cause unexpected access patterns.

_Detector: `vyper_signed_idx_hunter`_

Analyze the code for Vyper array indexing hazards where signed integers are used as indices.

Find any access to static arrays or DynArrays where the index expression is (or can become) a signed integer (int*, int128, int256), especially if the index is derived from user input, external call returns, or mutable state.

Vyper-specific risk:
Vyper's typechecker has allowed signed ints as indices in contexts where developers expect unsigned-only indexing, and negative ints can be interpreted as very large numbers (2's complement). This can (a) bypass invariants like `assert i < k`, (b) access unexpected elements if the array is declared large, or (c) force reverts/DoS if the index becomes negative and the bounds check fails.

Hunt procedure:
1) Enumerate all array/DynArray subscripts: `a[i]`, `self.a[i]`, `arr[idx]`.
2) For each, determine whether `i/idx` can be signed. Look for casts, arithmetic that can go negative, or variables typed as `int*`.
3) Identify any "safety invariants" (e.g., `assert idx < N`, `assert idx <= something`) and check if they assume unsigned semantics.
4) Model attacker control: can the attacker push `idx` negative or otherwise signed?

Exploit shapes:
- Invariant bypass: bypasses a guard that assumes `idx >= 0` and only checks upper-bound.
- Unauthorized access: reads/writes unexpected element if array is large enough that the huge 2's complement index passes bounds.
- Permanent liveness failure: attacker manipulates state so `idx` becomes negative, making critical paths revert forever.

False-positive traps:
- Index is provably `uint*` end-to-end and cannot be negative.
- Index is clamped with an explicit non-negativity check (`assert idx >= 0`) before use (and the compiler enforces it in the type system).
- The array access is in non-critical code that cannot affect funds/config/liveness.

---

## Detects undefined evaluation order in builtin and log arguments with side-effectful expressions.

_Detector: `vyper_builtin_eval_hunter`_

Analyze the code for Vyper evaluation-order hazards (undefined builtin/log argument evaluation).

Find any use of Vyper builtins or `log` statements where one or more arguments has side-effects, and another argument depends (directly or indirectly) on those side-effects.

Vyper-specific risk:
In Vyper (notably since v0.4.0), the compiler may evaluate builtin arguments in any order, and the evaluation order of arguments passed to `log` is explicitly undefined. If any argument mutates state (directly or via external calls) while another argument reads that state, the statement can behave differently than the source suggests.

Hunt procedure:
1) Identify builtin calls and `log` statements with arguments that include:
   - internal calls that write state,
   - external calls (including interface calls and raw_call),
   - `pop()` on storage DynArrays,
   - contract creation builtins.
2) For each, determine whether a different evaluation order changes:
   - amounts, recipients, authorizers,
   - array lengths/indices,
   - nonce/state transitions.
3) Rewrite the statement into explicit temporaries (separate statements) and compare the intended semantics vs possible reordered semantics.

Exploit shapes:
- Attacker causes a side-effecting argument to run earlier/later, flipping a check or changing an amount/recipient used in a transfer.
- Attacker triggers a statement that becomes inconsistent across compiler backends/optimizations, leading to stuck state or unexpected value flows.

False-positive traps:
- All arguments are pure reads (no side-effects).
- Side-effecting operations are already isolated into separate statements before the builtin/log call.
- The statement is non-critical (cannot affect funds, auth, or liveness).

---

## Detects send() usage that can cause fund lock or withdrawal DoS due to the 2300 gas stipend limitation.

_Detector: `vyper_send_hunter`_

Analyze the code for Vyper `send()` stipend hazards that create fund-lock and withdrawal DoS.

Find any Ether-transfer logic using Vyper's `send` builtin, especially in withdrawal/refund/payout paths, and determine whether it can permanently block user funds or critical settlement due to the 2300 gas stipend behavior.

Vyper-specific risk:
Vyper's `send` relies on the EVM gas stipend (2300 gas), which may be insufficient for many recipient contracts post-EIP changes and modern patterns. If the recipient requires more gas (or intentionally reverts), `send` can fail and—depending on how failure is handled—either revert the entire flow or strand funds.

Hunt procedure:
1) Enumerate all usages of `send(recipient, amount)` or equivalent patterns.
2) Determine how failure is handled:
   - does failure revert the whole transaction?
   - is there a fallback path (pull payments, claim pattern)?
   - does it zero balances before sending (risk of loss if send fails and state already changed)?
3) Check whether the recipient is user-controlled and can be a contract with complex fallback behavior.

Exploit shapes:
- Permanent withdrawal lock: attacker sets their "recipient" to a contract that always reverts / consumes gas, causing withdrawals to revert forever.
- System-wide liveness failure: a looped payout over many recipients halts entirely when a single `send` fails.

False-positive traps:
- `send` is only used for trusted recipients (rare; prove it).
- Failure is explicitly tolerated and safely queued for later withdrawal (pull-based).
- State updates follow a robust pattern that cannot permanently strand balances if send fails.

---

## Detects interface declarations that may not match target contract ABIs, causing reverts or undefined behavior.

_Detector: `vyper_iface_mismatch_hunter`_

Analyze the code for Vyper interface mismatch hazards (runtime revert/undefined behavior from incorrect interface declarations).

Identify any Vyper interface declarations (inline or .vyi) where the function mutability, return types, or argument types may not match the target contract's actual ABI, and assess whether this can lead to fund loss, stuck flows, or bypassed checks.

Vyper-specific risk:
Vyper warns that if an interface signature does not match the actual called contract, calls can revert or behave unexpectedly (e.g., marking nonpayable as view can revert). In systems that depend on external token/oracle/router behavior, this becomes a liveness and correctness risk.

Hunt procedure:
1) Enumerate all interface declarations and all external calls through them.
2) For each interface function used in fund-moving or auth-sensitive logic, verify:
   - payable/nonpayable/view/pure correctness,
   - return type sizes and tuple layouts,
   - bytes/string/dynamic array return correctness.
3) Identify whether a revert or wrong return value could:
   - lock withdrawals/claims,
   - mis-credit balances,
   - skip a revert branch.

Exploit shapes:
- DoS via mismatch: external call reverts due to interface mismatch, permanently blocking a critical user path.
- Incorrect accounting: wrong return decoding causes amounts/prices to be mis-read and funds misrouted.

False-positive traps:
- Target contract ABI is pinned/verified and interface matches exactly.
- External call is non-critical and revert-safe by design.
- The system tolerates failures without corrupting state.

---

## Detects augmented assignments on DynArray elements where rhs mutates the array, enabling out-of-bounds writes.

_Detector: `vyper_augassign_hunter`_

Analyze the code for a Vyper compiler bug: AugAssign evaluation order on DynArray targets enabling OOB write when rhs mutates the array.

Version gate:
This pattern is potentially dangerous when compiled with vyper <=0.4.0 (patched in 0.4.1). If the compiler version is unknown, treat as suspicious and escalate for verification.

Find any augmented assignment where the LHS indexes into a DynArray and the RHS can change the DynArray length (especially via `.pop()`), e.g. patterns like:
- `a[i] += a.pop()`
- `self.a[i] = f(self.a.pop())`
- any `a[idx] <op>= <expr that mutates a>`

Vyper-specific failure mode:
The compiler may cache the target location and skip re-evaluating bounds checks during the write portion, allowing an out-of-bounds write within the object when rhs shrinks the DynArray.

Exploit shapes:
- Memory/state corruption that can flip critical variables (balances, owner, configuration) leading to token theft or permanent lock.
- Unexpected writes that break invariants and brick accounting/withdrawals.

False-positive traps:
- The RHS cannot mutate the same DynArray (prove no `.pop()`, no internal call that mutates it, no aliasing).
- Index is to a static array (not DynArray) with fixed bounds.
- Compiler is proven vyper >=0.4.1.

---

## Detects precompile calls where the compiler may not check the success flag, allowing incorrect results to propagate.

_Detector: `vyper_precompile_hunter`_

Analyze the code for Vyper precompile-call failure handling bugs where the compiler does not check the success flag for certain precompiles.

Version gate:
Potentially relevant for vyper <=0.4.0 (patched in 0.4.1). If version unknown, prioritize code paths that assume these operations cannot fail.

Find any security-sensitive logic depending on:
- `ecrecover(...)` results (signatures for auth/permit/claims), and/or
- operations that rely on Identity precompile-backed memory copy (dynamic bytes/DynArray handling), especially when outputs are used to determine amounts/recipients/auth.

Vyper-specific failure mode:
The compiler may not check the precompile call success flag. An attacker can supply a specific amount of gas to make the precompile fail while allowing execution to continue, producing incorrect results (e.g., ecrecover returning 0 or unexpected behavior in memory copy scenarios).

Exploit shapes:
- Auth bypass / incorrect authorization decisions if code treats failure outputs as valid (e.g., missing explicit checks for failure cases).
- Incorrect data decoding/copy leading to wrong amounts/recipients or stuck state transitions.
- Liveness failure where downstream logic consumes corrupted values and reverts permanently.

False-positive traps:
- Contract explicitly checks for ecrecover failure (e.g., recovered == empty(address) is rejected) and failure cannot be abused.
- No meaningful logic occurs after a potential failed precompile (only immediate return) and cannot move funds or set config.
- Compiler is proven vyper >=0.4.1.

---

## Detects create_from_blueprint with raw_args where side-effectful args expressions are evaluated twice.

_Detector: `vyper_blueprint_hunter`_

Analyze the code for Vyper contract-creation builtin hazards: double evaluation of `args` in `create_from_blueprint` when `raw_args=True`.

Version gate:
This is relevant for vyper <=0.3.10 (patched in 0.4.0). If version unknown, treat as suspicious whenever side-effects are present in `args`.

Find any use of `create_from_blueprint(target, args_expr, raw_args=True, ...)` where `args_expr` can have side-effects, including:
- `raw_call(...)`
- internal calls that update state
- expressions that mutate counters/nonces/balances
- anything reading and updating the same storage

Vyper-specific failure mode:
The compiler may fail to cache `args_expr` and evaluate it multiple times, causing state transitions to run twice while the developer expects once.

Exploit shapes:
- Double-charge / double-mint / double-withdraw if the side effect increments/decrements balances or counters.
- Broken deployment invariants: created contract parameters differ from intended, leading to admin misconfiguration or permanently stuck modules.
- Unexpected reentrancy-like behavior if `raw_call` is evaluated twice and influences state.

False-positive traps:
- `raw_args` is not used.
- `args_expr` is a pure bytes literal or otherwise provably side-effect-free.
- Compiler is proven vyper >=0.4.0.

---

## Detects extract32 calls where side effects in start expression can cause dirty memory reads.

_Detector: `vyper_extract32_hunter`_

Analyze the code for Vyper built-in `extract32` hazards: dirty-memory reads when `start` has side effects that update the buffer.

Version gate:
This affects vyper <=0.3.10 and is fixed in 0.4.0. Additionally, builtin argument evaluation order issues can amplify risk if side effects exist in arguments.

Find any `extract32(b_expr, start_expr)` where `start_expr` can have side effects that change `b_expr` (directly or indirectly), including:
- internal calls that modify `b` or its length,
- `pop()` on a DynArray used to construct `b`,
- external calls/raw_call that mutate state used to derive `b`.

Vyper-specific failure mode:
If `start_expr` updates `b`, `extract32` can return dirty memory bytes instead of the expected slice, leading to incorrect parsing/decoding and potentially bypassed checks or wrong transfer parameters.

Exploit shapes:
- Attacker manipulates a parsing routine so that extracted 32-byte words are attacker-influenced dirty bytes, causing:
  - wrong recipient,
  - wrong amount,
  - auth bypass (wrong hash/selector/nonce extracted),
  - or permanent stuck decoding state.

False-positive traps:
- Both arguments are pure and have no side effects; buffer `b` is immutable within the statement.
- Compiler is proven vyper >=0.4.0.
- The extracted value is not used in any control flow or fund-moving logic.

---

## Detects range loops with potentially negative start values that cause unconditional reverts in affected Vyper versions.

_Detector: `vyper_range_hunter`_

Analyze the code for a Vyper codegen bug that causes unconditional revert in loops when using `range(start, start + N)` with negative start.

Version gate:
Applies to vyper >=0.3.8 and <=0.3.10 (patched in 0.4.0). If version unknown, prioritize any code where `start` could be signed/negative.

Find loops of the form `for i: ... in range(start, start + N):` where `start` is signed or can become negative due to:
- user input,
- arithmetic underflow/negative deltas,
- state-dependent values.

Vyper-specific failure mode:
An incorrect assertion in codegen treats signed `start` as unsigned (`le` vs `sle`) and can cause the loop to always revert for negative numbers.

Exploit shapes:
- Withdrawal/claim DoS: attacker forces `start` negative (via state manipulation or crafted input), making critical loops revert and blocking funds.
- Permanent liveness failure if `start` is derived from state that can get stuck negative.

False-positive traps:
- `start` is provably unsigned and cannot be negative.
- Loop uses `range(start, stop)` where stop is not `start + N` pattern, or uses safe unsigned math.
- Compiler is proven vyper >=0.4.0.

---

## Detects for loops where conditional iterator expressions are evaluated multiple times, interleaving with loop body writes.

_Detector: `vyper_for_iter_hunter`_

Analyze the code for a Vyper compiler behavior where the iterator target of a `for` loop can be evaluated multiple times, interleaving reads with writes from the loop body.

Version gate:
Affected <=0.4.0; patched 0.4.1. If version unknown, treat iterator expressions with conditionals/ifexp as suspicious.

Find for-loops iterating over list/array expressions (not plain `range()`) where the iterator contains an if-expression or similar construct that can cause repeated evaluation, especially if:
- the iterator reads storage, and
- the loop body writes to that same storage.

Exploit shapes:
- Accounting skew: repeated evaluation reads a value after it was updated, changing iteration semantics and mis-accounting amounts.
- Liveness failure: unexpected iterator behavior causes out-of-bounds, revert, or inconsistent state that blocks withdrawals/settlement.

False-positive traps:
- Iterator is a pure constant literal or pure memory array built without storage reads.
- Loop body does not mutate any state read by the iterator.
- Compiler is proven vyper >=0.4.1.

---

## Detects sqrt() usage where incorrect rounding can break boundary checks in affected Vyper versions.

_Detector: `vyper_sqrt_hunter`_

Analyze the code for Vyper `sqrt()` builtin rounding hazards that can break boundary checks.

Version gate:
Affected <=0.4.0; patched 0.4.1. If version unknown, treat `sqrt(decimal)` in boundary conditions as high risk.

Find any use of `sqrt()` (especially on decimals) where correctness depends on deterministic rounding direction (typically rounding down). Prioritize cases where sqrt output gates:
- withdrawal limits,
- collateralization thresholds,
- AMM boundaries,
- invariant enforcement.

Vyper-specific failure mode:
In affected versions, `sqrt()` may incorrectly return rounded-up results due to oscillating terminal states of the Babylonian method. This can expand boundaries and allow slight over-withdraw / under-collateralization / invariant bypass depending on how it is used.

Exploit shapes:
- Boundary bypass: attacker chooses inputs near a boundary such that rounding up causes a check to pass, extracting slightly more value than intended.
- Liveness failure: inconsistent rounding leads to divergent state transitions and eventual stuck invariants.

False-positive traps:
- Contract uses `isqrt()` and explicitly expects floor behavior.
- sqrt output is not used in any control flow or fund-moving path.
- Compiler is proven vyper >=0.4.1.

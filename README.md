# Zero Skills

Zero-shot vulnerability detectors from **Zero Cool**.

Skills that aim to inject information outside the model's training distribution. The vulnerabilities that win contests and matter in production tend to live outside what frontier models already know. A skill is useful when it extends the model's effective knowledge boundary.

## Why these skills exist

Most public security skills restate well-documented patterns. Reentrancy, access control, integer overflow. Frontier models already encode this knowledge from years of public audits, educational material, and vulnerability databases.

Zero Skills target what the model doesn't know:

- **Domain-specific context** learned through experience finding real bugs
- **Protocol-specific invariants** that must hold but aren't in any training set
- **Nuanced implementation details** around storage semantics, upgrade patterns, and state persistence
- **Post-training information** from incidents and patterns discovered after the model's cutoff
- **Edge cases the model won't infer** because they don't appear often enough in public data

## Skills

### Slot Sleuth (`code-sleuth/SKILL.md`)

EVM storage-safety vulnerability detector. Targets bugs that cause persistent state updates to be lost, overwritten, misdirected, or collide across proxy and upgrade boundaries.

**What it finds:**

- Memory vs storage confusion
- Lost writes (state mutated in memory, never persisted)
- Attacker-influenced storage slot writes
- Storage collisions across proxy/upgrade layouts
- Upgrade layout hazards

The skill runs five detection phases with explicit applicability gates. If the contract doesn't have the relevant storage patterns, it doesn't force findings. It encodes heuristics from human experience finding these bugs in production code.

### Vyper Vanguard (`vyper-vanguard/SKILL.md`)

Vyper-specific language-semantics and protocol-accounting bug detector. Goes beyond compiler-CVE archaeology to cover the patterns that actually produce exploits in modern Vyper codebases.

**What it finds:**

- `raw_call`/`@raw_return` forwarding bugs (wrong target, wrong return bytes, wrong success state)
- Factory and blueprint traps in `create_from_blueprint`, `raw_create`, `create_copy_of`, `create_minimal_proxy_to`
- Reentrancy observation windows including read-only paths consumed by oracles/keepers
- Module-system drift (`uses:`/`initializes:`/`exports:` mismatches and lock-policy gaps)
- Interface/ABI drift (`.vyi`, JSON ABIs, `default_return_value`, `skip_contract_check`, mutability mismatches)
- Bytes/convert/side-effect semantics (`slice`, `concat`, `extract32`, `Bytes[N]` equality, signed/unsigned boundaries)
- Iterative-solver invariant drift, asymmetric rounding, dust/share inflation, zero-amount state mutation, and multicall sequencing
- `unsafe_*` and `pow_mod256` arithmetic in value-impacting paths

The skill explicitly demotes compiler-CVE matching as a side branch — it records the version for sharpening evidence but requires a concrete exploit path before reporting any version-dependent bug.

## Contributing

Build a skill that finds real vulnerabilities, the kind that live outside the training distribution, and we'll pay you for it. [Details coming soon.]

## Contact

**Website:** [zerocool.ai](https://zerocool.ai)
**Twitter:** [@ZeroCool_AI](https://twitter.com/ZeroCool_AI)

Built by security researchers. For teams building onchain.

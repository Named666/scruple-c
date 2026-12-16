# Rust v0.0.7 compatibility target

The normative implementation for observable behavior is the official
[Scruple v0.0.7 release][release], tagged at
[`653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1`][source], together with the
[consensus specification][spec]. Upstream master changes after that tag
are not automatically part of this target. Use the pinned version for
differential acceptance, and retain the v0.0.6 node smoke tests separately
for mixed-version operation. See the [suite inventory](PARITY-TEST-INVENTORY.md)
for previously mapped tests; coverage recorded at v0.0.6 is not release
evidence for v0.0.7.

| Surface | Required equivalence | Remaining gate |
| --- | --- | --- |
| Consensus and persistent state | Same canonical bytes, block/transaction decision, work, active chain, UTXOs and restart behavior for identical inputs. | Map the upstream cases to C evidence, including fork selection, pruned recovery and rollback; historical blocks 1–62 are not exhaustive. |
| Peer operation and transaction relay | Same interoperable messages and observable admission, sync, serving, reconnect and relay policy. | Verify changed v0.0.7 policies for validated height, address promotion, work-based side-branch treatment and request budgets. The per-transaction 10–30 second stem embargo now has deterministic delay-boundary tests; other relay policies and public operation remain open. |
| RPC and command line | Match requests, results, authentication, limits, cancellation, error and exit contracts under the same configuration. | Inventory the full release command and RPC surfaces, including mining template validation and the current wallet commands. |
| Solo and pool mining | Same work and accepted block/share results, with compatible lifecycle and transport behavior. | Prove public testnet adoption and standalone mainnet operation. Compare v0.0.7 pool sessions, slow TLS, share limits, and reconnect accounting. |
| Wallet and multisig | Interchange wallet files and partial transactions; match balance, spend, recovery and safety prompts. | Verify current secret-key validation, HD reconciliation, ambiguous submission handling, complete multisig workflows, recovery and operator prompts with synthetic wallets. |
| GUI and packages | Provide the equivalent supported user workflows and verify installed builds. | Match the v0.0.7 wallet, node, mining and pool screens and supported-platform packaging; the current C web interface is not a packaged equivalent. |

The implementation can use SQLite instead of redb without changing consensus or
wire behavior. Database migration and file interoperability are separate
acceptance checks: do not represent the formats as interchangeable. Compare
nondeterministic behavior using the same permitted range, ordering guarantees
and observable invariants, not identical random draws or wall-clock timings.

The v0.0.7 wallet loader rederives cached HD keys to verify their recorded
indexes. Interoperability fixtures must generate valid receive and change
keys with the official wallet API; changing the index of an existing key is
not a valid way to create a change record. Matching payout selection for
valid wallets does not verify C's rejection of inconsistent wallet records.

Before marking an area complete, record the exact Rust and C revisions,
the upstream case or documented contract, and the matching C test result.
Unmapped cases, intentional operational differences, and unverified public
gates stay open. Passing the current C suite against v0.0.7 is necessary;
it does not by itself establish 100% compatibility.

[release]: https://github.com/scruple-money/scruple/releases/tag/v0.0.7
[source]: https://github.com/scruple-money/scruple/tree/653b6e82b6c9fb75383ddeda6c4c2bcf0b4570a1
[spec]: https://scruple.money/spec/

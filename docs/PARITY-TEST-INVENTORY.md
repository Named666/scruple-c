# Upstream integration-test inventory

The [scorecard](PARITY-SCORECARD.md) records the exact baselines. This table
accounts for all 20 Rust integration suite files under tests/ at the pinned
release, plus the two new files on observed master. It does **not** assert
that every test within a suite is mapped. C paths below are evidence pointers,
not blanket equivalence. "Partial" means the listed C gates cover only
some expectations; "unmapped" means a suite-level C counterpart has not been
confirmed. Rust unit tests embedded in source and platform/GUI test suites
require their own inventories.

| Pinned Rust suite (tests/) | Status | C evidence or next comparison |
| --- | --- | --- |
| adversarial_review.rs | Unmapped | Match defensive accept/reject and state invariants; use maintained C policy/storage tests where applicable. |
| adversarial_round3.rs | Unmapped | Same gate; recheck newer upstream expectations separately. |
| anti_inscription_policy.rs | Unmapped | Compare the policy-only expectations with mempool tests before assigning credit. |
| btc_inspired_consensus.rs | Partial | tests/parity/compare.py, tests/devnet/body_probe.c, tests/wire.c; map commit/reject outcomes beyond primitives. |
| btc_inspired_mempool.rs | Partial | tests/parity/compare_mempool.py, tests/p2p/reorg_mempool_roundtrip.py, tests/p2p/bump_rpc_roundtrip.py; broaden policy/state checks. |
| btc_inspired_p2p_rpc.rs | Partial | tests/p2p/peer_policy_roundtrip.py, tests/p2p/peer_rpc_roundtrip.py, tests/p2p/rpc_roundtrip.py; map remaining policy/RPC behaviors. |
| btc_inspired_wallet.rs | Partial | tests/p2p/wallet_balance_roundtrip.py, tests/p2p/wallet_rescan_roundtrip.py, tests/p2p/wallet_payment_roundtrip.py; check application workflow gaps. |
| codec_lwma_fuzz.rs | Partial | tests/wire.c, tests/parity/compare.py; differential cases are not full property or fuzz parity. |
| dust_byoe_coincontrol.rs | Partial | tests/parity/compare_wallet_entropy.py, tests/parity/compare_mempool.py, tests/p2p/wallet_preview_roundtrip.py; full coin-control lifecycle separate. |
| end_to_end.rs | Partial | tests/p2p/daemon_mining_roundtrip.py, tests/p2p/wallet_tx_roundtrip.py; map full state/CLI flow. |
| explorer_rpc.rs | Partial | tests/p2p/block_rpc_roundtrip.py, tests/p2p/rpc_client_roundtrip.py, tests/p2p/prune_rpc_roundtrip.py. |
| mining_address_rotation.rs | Partial | tests/p2p/wallet_rpc_roundtrip.py and tests/p2p/sync_mining_rpc_roundtrip.py; stock Rust client rotating payouts is not full native wallet lifecycle. |
| multisig.rs | Partial | Native consensus verification and replacement fixtures do not cover multisig vault creation, pairing, backup or offline cosigning. |
| p2p_rpc_mining.rs | Partial | tests/p2p/template_rpc_roundtrip.py, tests/p2p/submit_block_rpc_roundtrip.py and tests/p2p/sync_mining_rpc_roundtrip.py. |
| persistence_reorg_genesis.rs | Partial | tests/devnet/store_probe.c, tests/p2p/repair_roundtrip.py and tests/p2p/reorg_mempool_roundtrip.py; add full restart/failure matrix. |
| sqisign_nonfork_hardening.rs | Partial | tests/parity/compare_sqi_verify.py and primitive/address/signing comparisons; map validation/resource cases separately. |
| testnet_vps.rs | Partial — isolated only | tests/p2p/daemon_testnet_roundtrip.py, tests/p2p/testnet_observer_roundtrip.py; public C sync, mining, relay and independent exact active-chain acceptance remain open. |
| ux_edges_and_rbf.rs | Partial | tests/p2p/bump_rpc_roundtrip.py, tests/p2p/scoped_bump_alert_roundtrip.py and wallet preview/payment fixtures; UX gaps remain. |
| wallet_hd_crypto.rs | Partial | tests/parity/compare_wallet_hd.py, compare_wallet_bip39.py in the same directory, tests/wallet_crypto/interop.py. |
| wallet_ux_safety.rs | Partial | tests/wallet_view/interop.py, tests/wallet_create/ and tests/p2p/wallet_pending_roundtrip.py; full operator and failure behavior unverified. |

## Master-only or changed suites

| Upstream scope | Status |
| --- | --- |
| security_p2_wallet_cli.rs | New; unreviewed for equivalence. Inventory individual defensive requirements and map to safe tests with synthetic wallets. |
| security_p2p_chain_fixes.rs | New; unreviewed for equivalence. Map defensive peer, chain and storage invariants. |
| adversarial_round3, btc_inspired_p2p_rpc, btc_inspired_wallet, multisig, testnet_vps, ux_edges_and_rbf | Existing files changed; pinned evidence is not proof of new behavior. |

For each individual case added to the ledger, record its upstream revision,
suite and test name; C fixture or intentional-difference rationale; exact
observable outcome (accept/reject, wire bytes, active tip, UTXOs, file state,
or UI behavior); and the verified workflow or other reproducible evidence.
Keep findings useful for fixing and preventing failures, not reproducing
attacks against live installations.

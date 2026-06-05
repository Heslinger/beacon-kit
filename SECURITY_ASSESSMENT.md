# BeaconKit Web3 Security Assessment

**Scope**: Full codebase audit of BeaconKit consensus client  
**Date**: June 2026  
**Methodology**: Adversarial threat modeling — Phase 1 (System Invariant Mastery) → Phase 2 (Attack Surface Analysis) → Phase 3 (Concrete Exploitation)

---

<details>
<summary><strong>System Model</strong></summary>

## Phase 1: System & Invariant Mastery

### Actor Lifecycle
- **Validators**: BLS key holders who deposit BERA via `DepositContract.sol` to participate in consensus. Capped at `ValidatorSetCap` (69 on mainnet) active validators.
- **Block Proposers**: Validators selected by CometBFT round-robin to build and propose blocks.
- **EL Operators**: Execution-layer identity for validators, set at first deposit; controls EL-layer delegation only, CL consensus is unaffected.
- **General Depositors**: Anyone can call `deposit()` — permissionless, minimum 1 BERA.

### Value Flow
1. **Inflow**: Depositor calls `DepositContract.deposit()` with `msg.value ≥ 1 BERA`. The full ETH/BERA is **burned** to `address(0)` via `_safeTransferETH`.
2. **CL Credit**: `Deposit` event is picked up by the CL node's `FetchPreviousDepositsPreFulu` at `Eth1FollowDistance` block lag and stored in the `DepositKVStore`.
3. **Validator Creation**: On block inclusion, `processDeposit` increments `Eth1DepositIndex`, then `applyDeposit` creates or top-ups the validator balance in `BeaconDB`.
4. **EVM Inflation**: Every block, a synthetic "withdrawal" mints `EVMInflationPerBlock` native token to `EVMInflationAddress`, credited outside validator balance accounting.
5. **Outflow**: Via EIP-7002 withdrawal requests. Partial withdrawals go through a pending queue; full exits require `InitiateValidatorExit`.

### Core Invariants (Must Always Be True)
1. `Eth1DepositIndex` advances monotonically and matches the CL-processed deposit count.
2. Block deposits must exactly match the local deposit store's view (pre-Fulu).
3. No more than `ValidatorSetCap` validators may be active in any given epoch.
4. The first withdrawal in every payload must be the EVM inflation withdrawal.
5. Validator balances are decremented exactly once per processed withdrawal.
6. An active proposer must not be `Slashed`.

### External Dependencies
- **EL RPC (Engine API)**: JWT-authenticated. `FetchPreviousDepositsPreFulu` fetches `Deposit` events directly via `FilterDeposit` — not covered by Engine API JWT path; uses separate eth_filter RPC which is **not retried on failure**.
- **EL Deposit Contract**: No on-chain BLS verification; event authenticity relies on EL log integrity.
- **CometBFT**: BFT consensus with safety guarantee for `< 1/3` adversarial stake.

</details>

---

## Findings Summary

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| BK-01 | Deposit Fetch Silent Failure — Liveness Attack | **HIGH** | Active |
| BK-02 | No Validator Activation Churn Cap — One-Epoch Full Set Takeover | **HIGH** | Active |
| BK-03 | Deposit Store Prune Off-by-End Bug — Latent Desync | **MEDIUM** | Dormant |
| BK-04 | `IncreaseBalance` Missing Uint64 Overflow Guard | **LOW** | Active |
| BK-05 | Missing `SHARD_COMMITTEE_PERIOD` — Rapid Validator Cycling | **LOW** | Active (Intentional) |
| BK-06 | Node API Exposes Full Beacon State Without Authentication | **MEDIUM** | Active (Config Risk) |
| BK-07 | Slashing Entirely Absent from State Transition | **INFORMATIONAL** | By Design |
| BK-08 | Hardcoded Mainnet Validator Injection Bypasses BLS | **INFORMATIONAL** | By Design |

---

## BK-01: Deposit Fetch Silent Failure — Liveness Attack

**Severity**: HIGH  
**Impact**: Any node where the EL RPC becomes temporarily unavailable will fail to update its local deposit store. When that node is subsequently selected as the block proposer, it cannot build a valid block because its deposit store is incomplete. If EL RPC disruptions are widespread or targeted, the chain halts.

**Root Cause**:

`beacon/deposits/deposits.go:114–118`:
```go
deposits, err := depositContract.ReadDeposits(ctx, blockToFetch)
if err != nil {
    logger.Error("Failed to read deposits", "block", blockNum, "error", err)
    return  // ← silent return; no error propagated
}
```

The function signature is `func FetchPreviousDepositsPreFulu(...)` with no return value — it *cannot* propagate errors even if the caller wanted to handle them. This is called from `PostFinalizeBlockOps` after every finalized block:

`beacon/blockchain/finalize_block.go:131–133`:
```go
deposits.FetchPreviousDepositsPreFulu(
    ctx, s.depositContract, blk, s.eth1FollowDistance, s.storageBackend.DepositStore(), s.logger,
)
```

When the proposer later calls `SetDepositsOnBlockBody`, the stale deposit store triggers a hard error:

`beacon/deposits/deposits.go:181–185`:
```go
if uint64(len(deposits)) < depositIndex {
    return errors.Wrapf(ErrDepositStoreIncomplete,
        "all historical deposits not available, expected: %d, got: %d",
        depositIndex, len(deposits),
    )
}
```

The block cannot be built. All validators that fail deposit fetch in the same block window become unable to propose blocks until their stores resynchronize.

**Attack Path**:

1. Attacker identifies the current round-robin proposer sequence from CometBFT state.
2. Attacker targets the upcoming proposer's EL client — via DoS, network partition, or exploiting the proposer's own EL configuration — causing `FilterDeposit` to fail.
3. `FetchPreviousDepositsPreFulu` silently no-ops; deposit store lags by one block.
4. When the targeted node's proposer turn arrives, `SetDepositsOnBlockBody` returns `ErrDepositStoreIncomplete`.
5. `ValidatorService.BuildBlockAndSidecars` fails; CometBFT receives no proposal for the round.
6. CometBFT times out the round and increments to the next proposer. Chain liveness degrades by one round's worth of latency.
7. If the attacker can sustain EL disruption across multiple consecutive proposers (e.g., by targeting a shared EL provider), the chain stalls until consensus timeout retries find an unaffected proposer.

**Remediation**:

1. Change `FetchPreviousDepositsPreFulu` to return an error:
   ```go
   func FetchPreviousDepositsPreFulu(...) error {
       ...
       deposits, err := depositContract.ReadDeposits(ctx, blockToFetch)
       if err != nil {
           return fmt.Errorf("failed reading deposits at block %d: %w", blockToFetch, err)
       }
       ...
   }
   ```

2. Propagate this error up through `PostFinalizeBlockOps`. Callers can decide whether to retry or allow liveness to degrade gracefully with a clear error log.

3. Add a retry loop with exponential backoff (matching the pattern in `execution/client/errors.go`) for deposit fetch operations, since transient EL RPC failures should be recoverable.

---

## BK-02: No Validator Activation Churn Cap — One-Epoch Full Set Takeover

**Severity**: HIGH  
**Impact**: A well-capitalized adversary can replace the **entire** active validator set in a single epoch transition, temporarily seizing full control of CometBFT consensus (100% of proposer turns, 100% of voting weight) for the duration of that epoch.

**Root Cause**:

The code explicitly omits a churn limit:

`state-transition/core/state_processor_validators.go:49–50`:
```go
// We do not currently have a cap on validators churn,
// so we can process validators activations in a single loop
```

`state-transition/core/state_processor_validators.go:155–156`:
```go
// We do not currently have a cap on validators churn, so we exit
// validators in the next epoch
```

`processRegistryUpdates` activates **every** eligible pending validator in one epoch. `processValidatorSetCap` then evicts the lowest-effective-balance validators to restore the cap, but the transition period (one epoch) has the attacker's validators in complete control.

The activation path:
```go
func (sp *StateProcessor) processRegistryUpdates(st *statedb.StateDB) error {
    activationEpoch := currEpoch + 1
    ...
    for si, val := range vals {
        if val.IsEligibleForActivationQueue(minActivationBalance) {
            val.SetActivationEligibilityEpoch(activationEpoch)
        }
        if val.IsEligibleForActivation(currEpoch) {
            val.SetActivationEpoch(activationEpoch)  // ← no limit
        }
    }
}
```

In Ethereum mainnet, `MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT = 8` restricts how many new validators can join per epoch. BeaconKit has no equivalent.

**Attack Path** (Preconditions: attacker controls ≥ 17.25 M BERA on mainnet with `ValidatorSetCap = 69`):

1. **Epoch N−1**: Attacker generates 70+ BLS keypairs and submits 70 deposits, each with `MinActivationBalance + ε` (250,001 BERA per validator). Maximum deposits per block is 16; attacker spreads across multiple blocks within the epoch.
2. **Epoch N boundary** (`processEpoch` execution):
   - `processRegistryUpdates` marks all 70 new validators as `activationEpoch = N+1`.
   - `processEffectiveBalanceUpdates` sets their effective balances.
   - `processValidatorSetCap` finds `N+1` active validators > 69 cap, sorts by effective balance ascending, evicts the 1+ lowest-balance incumbents. The attacker's validators (each > incumbent minimums) survive; genuine validators with minimum-or-lower stake are evicted.
3. **Epoch N+1**: Attacker controls all 69 validator slots. CometBFT consensus is 100% attacker-controlled for this epoch. During this epoch, the attacker:
   - Controls all block proposals.
   - Controls all pre-vote and pre-commit signals.
   - Can deliberately slow or stall the chain without violating CometBFT BFT (they hold all keys).
4. **Remediation path**: Legitimate validators must re-deposit (if they were evicted) or wait for the attacker to eventually exit. The evicted validators' funds are returned via the normal withdrawal process.

**Note on limitations**: This attack does **not** break CometBFT safety (double-spend prevention) because the attacker genuinely controls >2/3 of stake — this is a Proof-of-Stake economic takeover, not a protocol bug in the classical sense. However, the **absence of a churn cap** makes this catastrophically cheaper to execute: in Ethereum, replacing 69 validators would take 69/8 ≈ 9 epochs; in BeaconKit it takes 1 epoch.

**Remediation**:

Add an activation churn cap to `processRegistryUpdates`:
```go
const maxChurnPerEpoch = 4  // or cs.MaxActivationsPerEpoch()

activated := 0
for si, val := range vals {
    if activated >= maxChurnPerEpoch {
        break
    }
    if val.IsEligibleForActivation(currEpoch) {
        val.SetActivationEpoch(activationEpoch)
        activated++
    }
}
```

Similarly, cap evictions in `processValidatorSetCap` to a per-epoch churn limit, so sudden replacement of the entire set requires multiple epochs — giving incumbents and governance time to react.

---

## BK-03: Deposit Store Prune — Off-by-End Loop Bug

**Severity**: MEDIUM (currently dormant; will activate if pruning is re-enabled)  
**Impact**: When deposit pruning is enabled, nodes will delete the **wrong** set of deposit entries, causing permanent deposit store desynchronization across nodes. Nodes with different deposit store states will reject each other's proposed blocks (`ErrDepositMismatch`), halting consensus.

**Root Cause**:

`storage/deposit/v1/store.go:147–163`:
```go
func (kv *KVStore) Prune(ctx context.Context, start, end uint64) error {
    if start > end {
        return errors.Wrapf(storage.ErrInvalidRange, ...)
    }

    for i := range end {  // ← BUG: iterates i ∈ [0, end), not [start, end)
        if err := kv.store.Remove(ctx, start+i); err != nil {
            return errors.Wrapf(err, "failed to prune deposit %d", start+i)
        }
    }
    ...
}
```

`for i := range end` produces `i ∈ {0, 1, ..., end−1}`. The intent is to remove deposits `[start, end)` — i.e., `end − start` entries. The bug removes `end` entries at indices `start, start+1, ..., start+end−1`.

**Example**:
- Call `Prune(ctx, 10, 15)`: should delete indices 10, 11, 12, 13, 14 (5 entries).
- Actual behavior: deletes indices 10, 11, 12, 13, 14, **15, 16, 17, 18, 19, 20, 21, 22, 23, 24** (15 entries) — deleting deposits that haven't been processed yet.

**Current Mitigation** (dormant):

`beacon/blockchain/pruning.go:47–52`:
```go
func depositPruneRangeFn([]*ctypes.Deposit, PruningChainSpec) (uint64, uint64) {
    // ... every node must keep the full deposit list ...
    return 0, 0
}
```

Returns `(0, 0)` for all calls, so `Prune(ctx, 0, 0)` is a no-op.

**Attack Path** (if pruning is re-enabled):

1. Node A and Node B both have deposit indices 0–100 stored.
2. Pruning is triggered with `Prune(ctx, 50, 60)` intending to remove deposits 50–59.
3. Node A (with the bug) removes indices 50–109 — deleting future deposits 60–109.
4. Node B (patched or on different code) removes only 50–59.
5. Later, a block includes deposits at indices 60–69 (which Node A has deleted).
6. Node A's `ValidateNonGenesisDepositsPreFulu` fails with `ErrDepositMismatch` because its store is missing those entries.
7. Node A rejects valid blocks, forks from consensus.

**Remediation**:

```go
for i := start; i < end; i++ {
    if err := kv.store.Remove(ctx, i); err != nil {
        return errors.Wrapf(err, "failed to prune deposit %d", i)
    }
}
```

---

## BK-04: `IncreaseBalance` Missing Uint64 Overflow Guard

**Severity**: LOW  
**Impact**: If a validator's balance plus a new deposit amount exceeds `math.MaxUint64` (18.4 billion BERA in gwei), the balance silently wraps to a near-zero value. The validator's effective balance is then recomputed as near-zero, causing them to be immediately ejected by `processValidatorSetCap`. Funds are permanently unrecoverable from the CL — they appear as deposited (burned on EL) but the CL validator balance shows near-zero. This is not practically triggerable on mainnet due to supply constraints but is a correctness hazard.

**Root Cause**:

`state-transition/core/state/statedb.go:79–86`:
```go
func (s *StateDB) IncreaseBalance(idx math.ValidatorIndex, delta math.Gwei) error {
    balance, err := s.GetBalance(idx)
    if err != nil {
        return err
    }
    return s.SetBalance(idx, balance+delta)  // ← unchecked uint64 addition
}
```

`math.Gwei` is defined as `uint64`. Go does not panic on integer overflow; it silently wraps. The Ethereum consensus spec uses Python's arbitrary-precision integers and does not have this issue.

**Remediation**:

```go
func (s *StateDB) IncreaseBalance(idx math.ValidatorIndex, delta math.Gwei) error {
    balance, err := s.GetBalance(idx)
    if err != nil {
        return err
    }
    newBalance := balance + delta
    if newBalance < balance { // overflow check
        return fmt.Errorf("IncreaseBalance overflow: balance=%d, delta=%d", balance, delta)
    }
    return s.SetBalance(idx, newBalance)
}
```

---

## BK-05: Missing `SHARD_COMMITTEE_PERIOD` — Rapid Validator Cycling

**Severity**: LOW (Intentional Design Deviation with Known Risk)  
**Impact**: Validators can be activated and fully exit within 3–4 epochs (`MinValidatorWithdrawabilityDelay = 2` on mainnet). Combined with BK-02, this creates a "flash validator" pattern where an attacker briefly occupies a validator slot, proposes manipulated blocks, and exits before on-chain governance can react.

**Root Cause**:

`state-transition/core/state_processor_withdrawals.go:331–334`:
```go
// In Ethereum specs here it's checked that
// currentEpoch < validator.ActivationEpoch + config.SHARD_COMMITTEE_PERIOD
// We ignore config.SHARD_COMMITTEE_PERIOD, since data shards are not relevant for us.
// Moreover here validator is active so currentEpoch >= validator.ActivationEpoch
return nil
```

In Ethereum, `SHARD_COMMITTEE_PERIOD = 256` epochs prevents validators from withdrawing until they have served at least 256 epochs. BeaconKit removes this guard entirely.

**Attack Path** (flash-validator rapid stake rotation):

1. Epoch N: Attacker deposits 250,001 BERA for a new validator.
2. Epoch N+1: Validator becomes active.
3. Epoch N+1: Attacker immediately submits EIP-7002 withdrawal request (full exit).
4. `verifyWithdrawalConditions` checks: validator active ✓, exit not initiated ✓, no SHARD_COMMITTEE_PERIOD check.
5. Epoch N+3: Validator exits and withdrawal is processed (stake returned).

In those 2 active epochs, the attacker was a valid block proposer. CometBFT BFT still prevents double-spend attacks, but the extremely short lock-up weakens economic security assumptions for slashing deterrence (which is already absent — see BK-07).

**Remediation**:

Consider introducing `MinValidatorActiveDuration` (equivalent to `SHARD_COMMITTEE_PERIOD`) to require validators to remain active for a minimum number of epochs before they can withdraw. This is especially important if slashing is ever re-enabled.

---

## BK-06: Node API Exposes Full Beacon State Without Authentication

**Severity**: MEDIUM (Operational Risk)  
**Impact**: Any client that can reach the Node API bind address receives unauthenticated access to the full beacon state, all validator balances, withdrawal credentials, RANDAO mixes, and Merkle proofs. Withdrawal credentials contain execution-layer withdrawal addresses — leaking this data enables targeted phishing and deanonymization of validator operators.

**Root Cause**:

`node-api/middleware/middleware.go:30–45` — the middleware stack is CORS + request validation only. No API key, JWT, mTLS, or IP allowlisting.

`node-api/handlers/debug/state.go:30–67` exposes the entire marshalled beacon state:
```go
beaconState, err := state.GetMarshallable()
return beacontypes.StateResponse{
    Finalized: true,
    Data:      beaconState,  // full state SSZ → JSON
}, nil
```

`node-api/handlers/proof/validator_credentials.go:32–79` exposes withdrawal credentials with Merkle proofs to any caller.

**Default Config** (safe):  
`node-api/server/config.go`: `Enabled: false`, `Address: "127.0.0.1:3500"`.

**Risk Path**: Operators who enable the API and bind to `0.0.0.0` (e.g., for block explorer integration) expose these endpoints to the public internet without any authentication layer.

**Remediation**:

1. Add an API key middleware that checks `Authorization: Bearer <token>` against a configurable secret.
2. Document that binding to non-localhost addresses requires a reverse proxy with authentication.
3. Consider rate-limiting expensive endpoints (`/eth/v2/debug/beacon/states/:state_id`, `/eth/v1/beacon/states/:state_id/validators`).

---

## BK-07 (Informational): Slashing Entirely Absent from State Transition

**Severity**: INFORMATIONAL (By Design)

All slashing-related code is disabled:

`state-transition/core/state_processor.go:271–314`:
```go
// Currently, beacon-kit does not enforce rewards, penalties, and slashing for validators.
func (sp *StateProcessor) processEpoch(...) {
    // if err = sp.processRewardsAndPenalties(st); err != nil { ... }  // commented out
    // if err = sp.processSlashingsReset(st); err != nil { ... }       // commented out
}
```

Block body fields for slashings are SSZ-rejected:
```go
func (b *BeaconBlockBody) ValidateAfterDecodingSSZ() error {
    errUnused := common.EnforceAllUnused(
        b.GetProposerSlashings(),
        b.GetAttesterSlashings(),
        ...
    )
}
```

The `Slashed` field on `Validator` can never become `true` through normal block processing. A validator that double-signs faces **zero on-chain economic punishment**. Security relies entirely on CometBFT's Byzantine fault tolerance (`< 1/3` adversarial stake) rather than Ethereum-style slashing deterrents.

**Operational Risk**: This is explicitly documented and intentional. However, it must be clearly communicated to validators and stakers, as the security model differs fundamentally from standard Ethereum staking. Combined with BK-02 (no churn cap) and BK-05 (no `SHARD_COMMITTEE_PERIOD`), the absence of slashing means economic penalties for misbehavior are effectively zero.

---

## BK-08 (Informational): Hardcoded Mainnet Validator Injection Bypasses BLS Verification

**Severity**: INFORMATIONAL (Intentional Governance Mechanism)

`state-transition/core/state_processor_fixes.go:63–85`:
```go
func (sp *StateProcessor) processLuganodesRecovery(st *state.StateDB) error {
    deposit := ctypes.Deposit{
        Pubkey:      luganodesPubKeyBytes,
        Credentials: luganodesCredentials,
        Amount:      luganodesAmount, // ~901,393.69 BERA
    }
    // Calls addValidatorToRegistry directly — bypasses VerifySignature check
    if err := sp.addValidatorToRegistry(st, &deposit); err != nil {
```

This runs exactly once at the Electra1 fork (`upgradeToElectra1`) on mainnet only (`sp.cs.IsMainnet()`). It injects a validator with significant stake bypassing the BLS deposit signature check that all regular deposits must pass.

This is a trusted hardfork-level governance action baked into the binary. It represents the team's ability to inject validators via code upgrades, which is an expected capability for a permissioned consensus client. However, auditors and stakers should be aware that the binary itself can determine validator set membership independently of the deposit contract.

---

## Remediation Priority

| Priority | Finding | Effort |
|----------|---------|--------|
| P0 | BK-01: Add error propagation and retry to deposit fetch | Low — change function signature, add retry loop |
| P0 | BK-02: Add activation churn cap to `processRegistryUpdates` | Medium — requires chain spec parameter + loop modification |
| P1 | BK-03: Fix prune loop to `for i := start; i < end; i++` | Trivial — one-line fix |
| P2 | BK-04: Add overflow check in `IncreaseBalance` | Trivial — add `if newBalance < balance` check |
| P2 | BK-06: Add authentication middleware to Node API | Medium — new middleware component + config flag |
| P3 | BK-05: Consider `MinValidatorActiveDuration` parameter | Low-to-Medium — design decision |
| P4 | BK-07: Document non-slashing security model | Documentation only |

# Solana Ecosystem Post-Quantum Readiness Report (PQ-Readiness)

> **Language:** English

> **Interactive Standalone Report:** **[reports/solpq_report.html](reports/solpq_report.html)** (single file, 0 external CDNs, interactive filters/sorting, inline SVGs, clean print-to-PDF layout).
> **Independent Verification ($A \Leftrightarrow B$):** Any figure, multisig threshold, ELF syscall, or `SHA-256` digest in this report can be independently verified in 5 minutes with standard CLI utilities (`curl`, `solana`, `spl-token`, `readelf`, `node`) without trusting `SolPQ` — see **[VERIFY_YOURSELF.md](VERIFY_YOURSELF.md)**, the live dogfooding run log **[EXAMPLE_CHECK.md](EXAMPLE_CHECK.md)**, and the machine-readable snapshot **[offline_verification.json](offline_verification.json)**.

- **On-Chain Snapshot Date:** December 9, 2026 (**Mainnet slots `479,322,217`–`479,322,601`**)
- **On-Chain Stability Check (Dec 8 → Dec 9, 2026):** Re-verified across a 24-hour mainnet window: all **12/12** program deploys and `upgradeAuthority` accounts, **10/10** multisig thresholds & signers, **8/8** `PYUSD` TLV extensions, and all **19/19 `Class A–E`** assignments remained 100% invariant. Expected runtime deltas were strictly operational: live `supply` mutations across the 7 mints (`PYUSD` `~715.2M → ~691.7M`), routine `tx_index` increments on `jupiter-v6` (`tx_index=211`) and `pump-fun` nested Squads v4 (`tx_index=6034`), and minor EOA balance shifts (`5gUuDF...` `~501,414 SOL`, `HckQ93...` `~61.33 SOL`).
- **Data Provenance:** Live Solana Mainnet RPC, strictly read-only inspection via **SolPQ** ([src/lib/solana/analyzers.ts](src/lib/solana/analyzers.ts)) + independent zero-dependency offline byte-level verification via [tools/sol_decode.py](tools/sol_decode.py) (pinned by `SHA-256` and `--slot`) against raw account fixtures in [fixtures/](fixtures/), recorded in [offline_verification.json](offline_verification.json).
- **Confirmed Solana PQC Roadmap:**
  - **March 31, 2027** — target mainnet launch for the native **Recovery Keys** program (`Falcon-512` / `FN-DSA`, `ML-DSA-44`, `SLH-DSA-128s`, Anza **`Ed25519-PoKoS`** ZK proofs; 4,096-byte transaction limit expansion). *This is a migration tooling deployment target, not a predicted Q-Day date.*
  - **Late 2027** — target horizon for validator consensus signature upgrades (hash-based schemes, *Quantumglow*).
- **Sample Scope:** **19 core Solana Mainnet protocols, foundational programs, and tokens** (**12 programs**, **7 SPL / Token-2022 mints**).

---

## 1. Methodology: Deterministic `Class A–E` & Raw Vector (`k_QDay`, `T_react`, `RT`, `HNDL`)

To avoid subjective weighting across an opaque 0–100 scale, **SolPQ** ([src/lib/scoring.ts](src/lib/scoring.ts)) computes a **deterministic weakest-link resilience class (`Class A–E`)** paired with a **raw 4-parameter vector**:

- **`k_QDay`** — minimum number of independent Ed25519 keys a quantum adversary must break to seize a critical authority (`∞` for `Immutable`/`Revoked`, `5+1` where `Orca` enforces Vote vs. Initiate/Execute role separation, `PDA` for an opaque off-curve PDA, `1..6` for verified multisigs and EOAs).
- **`T_react`** — on-chain execution timelock (`24h`, `1h`, `0h`, `N/A`), bounding the emergency reaction window for defenders.
- **`RT` (Runtime ELF Crypto)** — classical elliptic-curve or RSA primitives statically detected in ELF `.dynsym` / bytecode (`secp256k1`, `curve25519_ops`, `secp256r1`, `alt_bn128`, `big_mod_exp`).
- **`HNDL` (Harvest-Now-Decrypt-Later)** — active confidentiality encryption exposure (`Twisted ElGamal` in `Token-2022` `ConfidentialTransfer*` extensions or direct `ZkE1Gama1Proof`/`ZkTokenProof` references). Does **not** false-positive on generic `sol_curve_group_op`.

| Class | Weakest-Link Criterion | Practical Security Meaning |
|:---:|:---|:---|
| **Class A** | `Immutable / Revoked` ($k = \infty$), `RT = None`, `HNDL = No` | Zero Ed25519 admin keys exist; depends solely on Solana L1 consensus (*Quantumglow*). |
| **Class B** | Hardened multisig ($k \ge 4$ **and** $T_{\text{react}} \ge 1\text{h}$), `RT = None`, `HNDL = No` | High quorum requirement backed by an enforced on-chain reaction window before upgrades take effect. |
| **Class C** | Multisig without timelock ($k \ge 3$, $T_{\text{react}} = 0\text{h}$) or opaque `Off-Curve PDA`, `RT = None`, `HNDL = No` | Quorum compromise executes immediately, or governance requires auditing upstream PDA contracts. |
| **Class D** | Low threshold $k = 2$ with `0h` timelock **or** `RT` crypto in ELF **or** single-EOA internal roles in state | Weak threshold, runtime bytecode migration required, or privileged single-EOA role inside program state. |
| **Class E** | Single EOA / `1-of-N` ($k = 1$) on critical authorities **or** active `HNDL` (`Twisted ElGamal`) | Immediate Wave-1 priority: single point of failure and/or retroactive decryption risk. |

> **Backward Compatibility Note:** Legacy dual-axis scores (`Gov`, `PQ`, composite `0–100`, explicit `-5 L1 cap`) remain in the **SolPQ** API/UI for compatibility, while `Class A–E` and the raw parameter vector serve as the primary decision-grade metrics. Dependency analysis (`dependencies`) also inspects token owner programs (`SPL Token` vs. `Token-2022`), multisig/DAO governance programs (`Squads v4/v3/Mesh`, `Coral/Serum Multisig`, `SPL Governance`), `TransferHook` programs, and `LayerZero v2 OFTStore` bridges.

### Verified On-Chain Decoders in Codebase
- **Multisigs ([src/lib/solana/multisig.ts](src/lib/solana/multisig.ts)):**
  - `Squads v4` (`SQDS4...`) — parses `config_authority` (`@40..72`, downgrading controlled multisigs), rejects upper permission bits (`permissions & ~7`), detects Vote vs. Initiate/Execute role separation, and slices off `trailingReallocBytes`.
  - `Squads v3` (`SMPLecH5...`) and **`Squads Mesh`** (`SMPLVC8...`, Anchor IDL `mesh v0.0.1`) — reads live 32-byte `external_authority` immediately after `keys` (`Pyth` true `realloc` tail = `224` B).
  - **`Coral / Serum Multisig`** (`msigmtwzgXJHj2ext4XJjCDmpbcMuufFb5cHuwg6Xdt`) — cryptographically verifies Signer PDA via `nonce` (`Marinade 6-of-13`).
- **Static ELF Scanner ([src/lib/solana/bpf.ts](src/lib/solana/bpf.ts)):** cross-checked against `anza-xyz/agave/syscalls/src/lib.rs` and `solana-sdk-ids` (removed non-existent `sol_zk_token_elgamal_op`; added `sol_big_mod_exp`, `sol_curve_{validate_point,decompress,pairing_map}`, `KeccakSecp256k1`, `Secp256r1SigVerify`, `ZkE1Gama1Proof`, `ZkTokenProof`; cleanly separated `curve25519_ops` from `zk_elgamal`).
- **Deep PDA Decoders ([src/lib/solana/pdaDecoders.ts](src/lib/solana/pdaDecoders.ts)):** exact upstream `SPL Governance` discriminants `0..24` (`3=GovernanceV1`, `4=ProgramGovernanceV1`, `9=MintGovernanceV1`, `10=TokenGovernanceV1`, ignoring `Proposal`/`VoteRecord`), full `Pump.fun Global PDA` (`1,104` B: `authority`, `fee_recipient`, `withdraw_authority`, `set_creator`, `admin_set_creator`, `holder_reward`), strict `LayerZero v2 OFTStore` (`oft_type ∈ {0, 1}`).
- **Tokens & ATAs ([src/lib/solana/tlv.ts](src/lib/solana/tlv.ts)):** handles **`PermissionedBurn` (ID `28`, 32 B)**, current **`AccountApproval(u8)`** (`fee_key_epoch` in bits `1..7` for `ConfidentialTransferAccount`), 2-byte padding `355 -> 357`, `resolveSquadsVault: true` on extension authorities, and fail-closed on unknown extension IDs (`29+`).

---

## 2. Live Top-19 Audit Results: `Class A–E` & Raw Vector (December 9, 2026)

| Class | Protocol / Token | Type | `k_QDay` | `T_react` | `RT` (ELF) | `HNDL` | Verified Authority |
|:---:|:---|:---|:---:|:---:|:---|:---:|:---|
| **Class A** | **Squads Protocol v4** | Program | **`∞`** | `N/A` | `None` | `No` | **Immutable** (`upgradeAuthority: null`, slot `302,582,236`) |
| **Class A** | **SPL Token Program** | Program | **`∞`** | `N/A` | `None` | `No` | **Immutable** (`BPFLoaderUpgradeable`, slot `419,472,000`) |
| **Class A** | **Bonk (BONK)** | SPL Mint | **`∞`** | `N/A` | `None` | `No` | **Revoked** (`mint` & `freeze` revoked) |
| **Class A** | **Jupiter (JUP)** | SPL Mint | **`∞`** | `N/A` | `None` | `No` | **Revoked** (`mint` & `freeze` revoked) |
| **Class B** | **Orca Whirlpool** | Program | **`5+1`** | **`24h`** | `None` | `No` | **Squads v4 `5-of-9`** (9 Vote-only + 4 Init/Exec = **13 on-curve**; 594 B realloc) |
| **Class B** | **Kamino Lending** | Program | **`5`** | **`24h`** | `None` | `No` | **Squads v4 `5-of-10`** (10 on-curve; 98 B realloc) |
| **Class B** | **Drift Protocol v2** | Program | **`4`** | **`1h`** | `None` | `No` | **Squads v4 `4-of-5`** (5 voters, **6 on-curve**; 329 B realloc) |
| **Class C** | **SPL Stake Pool (Jito)** | Program | **`6`** | `0h` | `None` | `No` | **Squads v3 `6-of-10`** (10 on-curve; 288 B zero tail) |
| **Class C** | **Marinade Liquid Staking** | Program | **`6`** | `0h` | `None` | `No` | **Coral Multisig `6-of-13`** (`magrsHFQ...`, immutable `msigmt...`, 384 B zero tail) |
| **Class C** | **Raydium AMM v4** | Program | **`3`** | `0h` | `None` | `No` | **Squads v4 `3-of-4`** (4 on-curve; 296 B zero tail) |
| **Class C** | **Jito Staked SOL (JitoSOL)** | SPL Mint | **`PDA`** | `N/A` | `None` | `No` | **Mint: Off-Curve PDA** · **Freeze: Revoked** |
| **Class C** | **Marinade Staked SOL (mSOL)** | SPL Mint | **`PDA`** | `N/A` | `None` | `No` | **Mint: Off-Curve PDA** · **Freeze: Revoked** |
| **Class D** | **Pyth Receiver** | Program | **`6`** | `0h` | **`secp256k1`** | `No` | **Squads Mesh `6-of-9`** (`SMPLVC8...`, `extAuth=9HKkxg5...`; 224 B realloc) |
| **Class D** | **Jupiter Aggregator v6** | Program | **`4`** | `0h` | **`secp256k1`** | `No` | **Squads v3 `4-of-7`** (7 on-curve; 320 B realloc) |
| **Class D** | **SPL Token-2022** | Program | **`4`** | `0h` | **`curve25519_ops`** | `No` | **Squads v3 `4-of-6`** (`BnD535...ACiMZ`, 6 on-curve) |
| **Class D** | **Pump.fun** | Program | **`3`** | `0h` | `None` | `No` | **Squads v4 `3-of-4`** + **internal Global EOAs (`39azUY...`, `HckQ93...`)** |
| **Class D** | **USD Coin (USDC)** | SPL Mint | **`2`** | `0h` | `None` | `No` | **SPL Multisig `2-of-4`** (Mint) · **`2-of-4`** (Freeze), 8 Ed25519 |
| **Class D** | **Tether USD (USDT)** | SPL Mint | **`2`** | `0h` | `None` | `No` | **SPL Multisig `2-of-3`** (Mint & Freeze), 3 Ed25519 |
| **Class E** | **PayPal USD (PYUSD)** (~691.7M) | Token-2022 | **`1`** | `0h` | `None` | **`Yes`** | **Mint: `1-of-6`** (1 EOA + 5 PDAs) · **Freeze + 9 T22 auths: 1 EOA** (`2apBGM...`) · **Paxos 2/5 veto in LayerZero** |

---

## 2.1. Reproducible Visualizations

All charts below are generated reproducibly from [offline_verification.json](offline_verification.json) via [tools/generate_charts.py](tools/generate_charts.py) (both SVG and 300-DPI PNG) and embedded as inline SVGs inside the standalone HTML report **[reports/solpq_report.html](reports/solpq_report.html)**.

### Top-19 Distribution Across `Class A–E`
![Class A-E Distribution](reports/assets/class_distribution.png)
*(Vector SVG: [reports/assets/class_distribution.svg](reports/assets/class_distribution.svg))*

### Post-Quantum Migration Priority Matrix (`k_QDay + T_react` vs. Blast Radius)
![Migration Priority Matrix](reports/assets/migration_priority.png)
*(Vector SVG: [reports/assets/migration_priority.svg](reports/assets/migration_priority.svg))*

### Cross-Protocol Key Overlaps & Supply Chain Dependencies
![Cross-Protocol Key Overlaps](reports/assets/cross_protocol_overlaps.png)
*(Vector SVG: [reports/assets/cross_protocol_overlaps.svg](reports/assets/cross_protocol_overlaps.svg))*

---

## 3. Key Supply Chain & Cross-Protocol Findings

1. **`Marinade Liquid Staking` (`MarBms...q7aD`) — Resolved to `Coral / Serum Multisig 6-of-13`:**
   - PDA `551FBX...oyzBp` (`bump=253`) is cryptographically verified as the Signer PDA of `magrsHFQ...9Wed` (13 unique on-curve Ed25519 keys, immutable program `msigmt...6Xdt`).
   - Detected direct signer overlap **`3LPh9LN88kxSe3shxLZ2R4jiNmHh2U2F9h9TmVKjc18P`** between `Jito Stake Pool` (`3yqoHF[3]`) and `Marinade` (`magrsHFQ[11]`).
   - **10 of 10** upgradeable programs in the sample are now resolved to concrete `M-of-N` multisigs (`0` opaque PDAs among programs).
2. **`PYUSD` (`2b1kV6...24GXo`) & Paxos Unilateral Veto in `LayerZero Endpoint v2`:**
   - **8 TLV extensions = 9 active authorities** + `freezeAuthority` converge on EOA `2apBGMsS...YJjk`; ext `16` has an active ElGamal withdraw key `2u9rVXG8n3sN1ChKwrkQZaWoPapzC49iBXd2Y9Kpg5cJ` (**`HNDL Exposed`**).
   - 3 signers (`G1SRHec1...`, immutable `account:Minter`, seeds `[b"minter", minter_eoa, pyusd_mint]`) share `admin = 2apBGMsS...` and back 3 funded hot-minter EOAs capped at **`500M` / `1B` / `10` PYUSD**.
   - **Critical Overlap:** the `1B` PYUSD hot-minter EOA — **`5gUuDFHswKi2QMA1qJHf6FEVhNCrHnyAdfWniMaUUPE4`** (~`501,414 SOL`) — is simultaneously **`keys[1]` in the `4-of-5` Squads v3 `DazbcrVY...` (`LayerZero Endpoint v2`)**, alongside `keys[0] = 2apBGMsS...`. Therefore **Paxos holds 2 of 5 keys** (a unilateral veto over `EndpointV2` upgrades and key rotations on Solana).
   - Signer `[4]` `HVU44Q...` resolves to **Paxos PATH** (`PATHoSqt...`), upgradeable by `2apBGMsS...`, whose ELF imports `sol_secp256k1_recover`.
   - The underlying **`SPL Token-2022`** standard itself is upgradeable via **Squads v3 `4-of-6`** (`BnD535...ACiMZ`).
3. **`Pyth Receiver` (`rec5EK...LtFJ`) — `Squads Mesh` + DAO Governance + Runtime ECDSA:**
   - `SMPLVC8...` is **Pyth/Squads Mesh** (IDL `mesh v0.0.1` at `G64dgFqV...`), `6-of-9` on-curve Ed25519 (including vanity key `opsLibxV...MpA7`).
   - Bytes `346..378` hold live **`external_authority = 9HKkxg5...`** (`Pyth DAO GovernanceV2`: `50% YesVote`, `25M PYTH`, `7d` vote); true `realloc` tail = **`224` B (`160` non-zero)**, not `256` B.
   - Upgrades to `SMPLVC8...`, `pytGY6...`, and `pytS9TjG...` are governed by `ProgramGovernanceV2` `HVx4oW7...` (`67% YesVote`). The `Pyth Receiver` ELF imports `sol_secp256k1_recover`.
4. **`Pump.fun` (`6EF8rr...wF6P`) — Full `1,104`-Byte `Global` PDA:**
   - External `upgradeAuthority` = **Squads v4 `3-of-4`** (`timelock = 0`).
   - Inside `Global` PDA (`4wTV1Y...axnjf`): `authority` = `Squads v4 (3/4)`, `fee_recipient` + 22 fee array entries = off-curve PDAs, **`withdraw_authority` and `set_creator`** = single EOA `39azUY...jUJjg`, **`holder_reward`** = single EOA `HckQ93...Zg9t` (~`61.33 SOL`), and `admin_set_creator` (`xzexJV...`) embeds a **nested self-referential Squads v4** `EAm1vq7...` (`2-of-11`, `member[2]` == its own `Vault #0` `2ajVpV5w...`).
5. **Exact `Orca` & `Drift` Member Breakdown:** all 8 audited live Squads v4 accounts have `config_authority == 1111...1111` (not controlled). **Orca:** `9` voting signers (`13` total on-curve members), `594` B `realloc` (`295` non-zero). **Drift:** `5` voting signers (`6` total on-curve), `329` B `realloc` (`33` non-zero).

---

## 4. Summary Statistics (19 Assets)

- **Deterministic `Class A–E` Distribution:** **`4` Class A** (`21.1%`) · **`3` Class B** (`15.8%`) · **`5` Class C** (`26.3%`) · **`6` Class D** (`31.6%`) · **`1` Class E** (`5.3%`).
- **Upgradeable Programs Behind Multisigs:** **10 of 10** (`3/4`–`6/13`, `0` governed by single EOAs), though only **3 of 10** enforce an on-chain timelock (`Orca 24h`, `Kamino 24h`, `Drift 1h`).
- **Ed25519 Independence:** only **4 of 19 (`21.1%`)** assets are fully independent of Ed25519 keys (`Class A`: `Squads v4`, `SPL Token`, `BONK`, `JUP`). The remaining **15 of 19 (`78.9%`)** rely on Ed25519 signers or opaque PDAs.
- **Runtime ELF Crypto / HNDL:** `2` programs importing `secp256k1_recover` (`Pyth Receiver`, `Jupiter v6`), `1` program importing `curve25519_ops` (`SPL Token-2022`), `1` asset confirmed **`HNDL Exposed`** (`PYUSD`, ElGamal withdraw key in ext `16`).
- **Reference (Legacy 0–100 Indices):** mean `Gov = 79.47/100`, `PQ = 40.00/100`, composite `67.37/100`.

---

## 5. Limitations & Threat Model Boundaries

To prevent misinterpretation of static audit results, we explicitly document the method's boundaries:

1. **Off-Chain Custodians (`PYUSD` / `2apBGM...`):** an on-chain single EOA may sit atop an institutional MPC or HSM setup. This does **not** eliminate the recorded risk for four reasons:
   - **(a)** for the network and external auditors, off-chain custody is an unverifiable black box with no on-chain threshold and no on-chain timelock;
   - **(b)** on Q-Day, exactly **one** Ed25519 public key ($k = 1$) is published on-chain and exposed to Shor's algorithm;
   - **(c)** institutional MPC/HSM deployments lack a BIP-39 mnemonic seed, preventing emergency recovery via `Ed25519-PoKoS` and requiring proactive migration;
   - **(d)** off-chain custody does not alter the **`2/5`** Paxos veto asymmetry in `LayerZero Endpoint v2`.
2. **Static Nature of ELF Inspection:** `.dynsym` imports (`sol_secp256k1_recover` in `Jupiter v6`, `Paxos PATH`, `Pyth Receiver`; `sol_curve_group_op` in `Token-2022`) cryptographically prove linkage in deployed bytecode, but do **not** establish runtime reachability on critical execution paths — flagging static attack surface for protocol developers to review.
3. **HNDL Scope:** standard `PYUSD` transfers are public plaintext on-chain. *Harvest-Now-Decrypt-Later* exposure (`Twisted ElGamal`, key `2u9rVX...` in ext `16`) applies **exclusively** to confidential transfers enabled via `Token-2022`. Quantifying live confidential transfer volume lies outside a static snapshot.
4. **Internal `Pump.fun` Roles & Upstream LST Admins:** `Pump.fun Global` PDA fields reflect verified on-chain account state (`fixtures/pump_global.b64`) without speculating on team ops. Upstream LST controllers — `JitoSOL` `poolManager` (`5eosrve6LktMZgVNszYzebgmmC7BjLK8NoWyRQtcmGTF`) and `mSOL` `stateAdmin` (`42VJbDihcS81YJPbuhHnHgvo1ehu42j8VK9sNwrnAarR`) — are logged in [offline_verification.json](offline_verification.json) for follow-up evaluation.

---

## 6. What NOT to Fear

- **A quantum computer will not appear "tomorrow."** **March 31, 2027** is the deployment target for mainnet `Recovery Keys` migration tooling — **not** a predicted Q-Day.
- **Classical Ed25519 security remains solid today.** Moreover, off-curve `PDA` addresses (no private key) and `SHA-256` (PoH, PDA derivation) are already post-quantum safe.
- **Immutable contracts and revoked authorities cannot be "un-revoked" by a quantum computer.** For `Squads v4`, `SPL Token`, `BONK`, and `JUP`, the authority field is `None` — there is no point on the curve for Shor's algorithm to invert.
- **Classical governance across top Solana DeFi is strong (`Gov: 79.47/100`).** **10 of 10** audited upgradeable programs use verified `M-of-N` multisigs (`3/4`–`6/13`), providing a sound foundation for orderly `Recovery Keys` migration.

---

## 7. Objective Conclusions: Ecosystem Readiness if Elliptic Curves Fell Tomorrow

1. **If Ed25519 broke overnight, the ecosystem would not yet be ready (`PQ: 40/100`, `0/19` active PQ signatures).** Solana's distinct exposure is publishing raw 32-byte Ed25519 public keys even on receive-only "cold" wallets.
2. **Structural bottleneck — non-seed cold keys (funds, MPC/HSM custodians, validators, vanity keys like `opsLib...`).** These keys cannot use `Ed25519-PoKoS` recovery and must rotate assets and roles proactively.
3. **Supply-chain dependencies and key overlaps amplify blast radius:** even well-governed protocols inherit upstream risk (`Token-2022 4/6`, `LayerZero Endpoint v2 4/5` with Paxos `2/5` keys, `SMPLVC8...` under `67%` DAO quorum, internal EOAs inside `Pump.fun Global`).
4. **HNDL demands earlier action than Q-Day:** confidential balances/transfers under `Twisted ElGamal` (`PYUSD`) are already exposed to retrospective decryption once quantum hardware arrives.
5. **Full offline reproducibility:** all reference dumps are verified offline without RPC using [tools/sol_decode.py](tools/sol_decode.py) (including `coral-ms`, `squads-v3 --mesh`, `token-2022`, `pump-global`) and independent CLI tools via [VERIFY_YOURSELF.md](VERIFY_YOURSELF.md).

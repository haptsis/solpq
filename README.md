# SolPQ — Independent Verification Kit (Preliminary Release)

> **Status:** Verification kit & raw on-chain snapshot (Dec 9, 2026; Solana Mainnet slots `479,322,217`–`479,322,601`). The full web scanner (`src/`) and interactive HTML report will be pushed in a follow-up commit.

Don't trust charts or claims blindly — including mine. This release contains only the minimal, dependency-free tools and pinned Mainnet fixtures needed to independently verify every multisig threshold, `SHA-256` digest, ELF syscall, and cross-protocol overlap from the audit.

---

## What's Included

| File / Directory | Description |
| :--- | :--- |
| [PQ_READINESS_REPORT.md](PQ_READINESS_REPORT.md) | Full Solana Ecosystem Post-Quantum Readiness report (`Class A–E` methodology & findings). |
| [VERIFY_YOURSELF.md](VERIFY_YOURSELF.md) | 5-minute Zero-Trust CLI guide (`curl`, `python3`, `node`) to verify live Mainnet accounts directly against RPC. |
| [EXAMPLE_CHECK.md](EXAMPLE_CHECK.md) | Logged blind verification run (`13/13 PASS`). |
| [offline_verification.json](offline_verification.json) | Machine-readable snapshot of 19 audited protocols/tokens + 8 auxiliary ELFs pinned by slot and `SHA-256`. |
| [tools/sol_decode.py](tools/sol_decode.py) | Standalone zero-dependency Python 3 (`stdlib` only, 0 RPC) binary & Ed25519 decoder. |
| [fixtures/](fixtures/) | 6 pinned raw Mainnet account dumps for offline verification (`Orca`, `Token-2022`, `Pyth Mesh`, `PYUSD`, `Marinade Coral`, `Pump.fun Global`). |

---

## Quick Offline Check (Zero Internet, Zero Dependencies)

```bash
python3 tools/sol_decode.py squads-v4 @fixtures/orca.txt
python3 tools/sol_decode.py squads-v3 @fixtures/token2022_sq3.b64
python3 tools/sol_decode.py squads-v3 @fixtures/pyth_sq3.b64 --mesh
python3 tools/sol_decode.py token-2022 @fixtures/pyusd_mint.b64
python3 tools/sol_decode.py coral-ms @fixtures/marinade_coral.b64 --multisig-addr magrsHFQxkkioAy45VWnZnFBBdKVdy2ZiRoRGYT9Wed
python3 tools/sol_decode.py pump-global @fixtures/pump_global.b64
```

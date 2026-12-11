\# SolPQ — Independent Verification Kit (Preliminary Release)



&#x20;Status Verification kit \& raw on-chain snapshot (Dec 9, 2026; Solana Mainnet slots `479,322,217`–`479,322,601`). The full web scanner (`src`) and interactive HTML report will be pushed in a follow-up commit.



Don't trust charts or claims blindly — including mine. This release contains only the minimal, dependency-free tools and pinned Mainnet fixtures needed to independently verify every multisig threshold, `SHA-256` digest, ELF syscall, and cross-protocol overlap from the audit.



\## What's Included



\- \[VERIFY\_YOURSELF.md](VERIFY\_YOURSELF.md) — 5-minute Zero-Trust CLI guide (`curl`, `python3`, `node`) to verify live Mainnet accounts directly against RPC.

\- \[EXAMPLE\_CHECK.md](EXAMPLE\_CHECK.md) — Logged blind verification run (`1313 PASS`).

\- \[offline\_verification.json](offline\_verification.json) — Machine-readable snapshot of 19 audited protocolstokens + 8 auxiliary ELFs pinned by slot and `SHA-256`.

\- \[toolssol\_decode.py](toolssol\_decode.py) — Standalone zero-dependency Python 3 (`stdlib` only, 0 RPC) binary \& Ed25519 decoder.

\- `fixtures` — 6 pinned raw Mainnet account dumps for offline verification (`Orca`, `Token-2022`, `Pyth Mesh`, `PYUSD`, `Marinade Coral`, `Pump.fun Global`).



\## Quick Offline Check (Zero Internet, Zero Dependencies)



```bash

python3 toolssol\_decode.py squads-v4 @fixturesorca.txt

python3 toolssol\_decode.py squads-v3 @fixturestoken2022\_sq3.b64

python3 toolssol\_decode.py squads-v3 @fixturespyth\_sq3.b64 --mesh

python3 toolssol\_decode.py token-2022 @fixturespyusd\_mint.b64

python3 toolssol\_decode.py coral-ms @fixturesmarinade\_coral.b64 --multisig-addr magrsHFQxkkioAy45VWnZnFBBdKVdy2ZiRoRGYT9Wed

python3 toolssol\_decode.py pump-global @fixturespump\_global.b64


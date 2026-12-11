# Example Verification Run (`EXAMPLE_CHECK.md`)

> **Language:** English | [Русский](docs/ru/EXAMPLE_CHECK.md)

> Logged live "blind" dogfooding run of the commands in [VERIFY_YOURSELF.md](VERIFY_YOURSELF.md) inside a clean temporary directory `<TEMP>/solpq_verify_check`, executed without reading `SolPQ` source code and cross-checked against [offline_verification.json](offline_verification.json).

---

## 1. Environment & Run Metadata

- **UTC Verification Window:** `2026-12-09T08:05:36Z` – `2026-12-09T08:05:44Z` (8 seconds; Mainnet slots `479,322,591`–`479,322,615`)
- **OS:** `Windows 11 (10.0.26200)`
- **Available Tools:**
  - `python` / `python3`: `Python 3.14.7` (standard library only)
  - `node`: `v26.13.0` (`@solana/web3.js` resolved via `NODE_PATH=<repo>/node_modules`)
  - `curl.exe`: `8.22.0 (Windows / Schannel)`
- **Missing Optional CLIs (noted candidly):** `solana`, `spl-token`, `readelf` / `llvm-readelf`, `xxd`, `sha256sum`, `bash`. For every step referencing those optional tools, the pure-Python alternatives documented in [VERIFY_YOURSELF.md](VERIFY_YOURSELF.md) were executed.
- **RPC Transport Note (observed during dogfooding):**
  1. Public `https://api.mainnet-beta.solana.com` returned `HTTP 403 Forbidden` from the local network.
  2. Built-in `curl.exe` (Windows Schannel) raised `SEC_E_UNTRUSTED_ROOT (0x80090325)`.
  3. Per the troubleshooting note in [VERIFY_YOURSELF.md](VERIFY_YOURSELF.md), a private `RPC_URL` (from environment variable, key never printed) and `python3` `urllib.request` (OpenSSL, strict TLS verification enabled) were used to pipe raw JSON responses into the exact guide one-liners.

---

## 2. Step-by-Step Execution Log (Cases 0–5)

### Step 0. Fetch Raw `Orca Squads v4` Account Bytes & Check `SHA-256`

**Command from guide (`ADDR=BQsDWkL417U4tVE2sDnPks469pKdm6YzFgKH77doiEjF`):**

```bash
curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["BQsDWkL417U4tVE2sDnPks469pKdm6YzFgKH77doiEjF",{"encoding":"base64"}]}' \
  | python3 -c 'import base64,hashlib,json,sys; raw=base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0]); open("account.bin","wb").write(raw); print(hashlib.sha256(raw).hexdigest(), len(raw), "account.bin")'
```

**Observed terminal output:**

```text
3e379b46fe2842a86adbd0bd783953f2ba3c983a1a6d5c71b5967cba6f931ebc 1155 account.bin
```

**Comparison with `offline_verification.json`:** `ms.sha = 3e379b46...931ebc`, `len = 1155` → **`PASS`**.

---

### Case 1. `Orca Whirlpool` — `ProgramData`, `Squads v4`, and `Vault #0 PDA`

> *(Because `solana` CLI is absent in this environment, self-contained steps `1.2`, `1.3`, and `1.4` from the guide were run.)*

#### 1.2. Fetch `programdata.bin` (`CtXfPzz36dH5Ws4UYKZvrQ1Xqzn42ecDW6y8NKuiN8nD`, `dataSlice 0..64`) & Decode Header

**Command from guide:**

```bash
curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["CtXfPzz36dH5Ws4UYKZvrQ1Xqzn42ecDW6y8NKuiN8nD",{"encoding":"base64","dataSlice":{"offset":0,"length":64}}]}' \
  | python3 -c 'import base64,json,sys; raw=base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0]); open("programdata.bin","wb").write(raw); print("saved programdata.bin:", len(raw), "bytes")'

python3 -c '
import struct
A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(d):
    n = int.from_bytes(d, "big"); out = []
    while n: n, r = divmod(n, 58); out.append(A[r])
    return "1" * (len(d) - len(d.lstrip(b"\x00"))) + "".join(reversed(out))
b = open("programdata.bin", "rb").read()
tag, slot, has_auth = struct.unpack_from("<IQB", b, 0)
auth = b58(b[13:45]) if has_auth == 1 else "None (IMMUTABLE)"
print(f"bytes={len(b)} tag={tag} slot={slot} has_auth={has_auth} authority={auth} elf_magic={b[45:49]!r}")
'
```

**Observed terminal output:**

```text
saved programdata.bin: 64 bytes
bytes=64 tag=3 slot=457152296 has_auth=1 authority=GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV elf_magic=b'\x7fELF'
```

**Comparison with `offline_verification.json`:** `deploy = 457152296`, `ua = GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV`, `\x7fELF` starting at byte `45` → **`PASS`**.

#### 1.3. Byte-Level `Squads v4` (`account.bin`) Decode in Pure Python

**Observed terminal output:**

```text
config_auth_zero=True threshold=5-of-9 voters (members=13) time_lock=86400s trailing=594B (295 non-zero)
```

**Comparison with `offline_verification.json`:** `caZero=true`, `thr=5`, `voters=9`, `members=13`, `tl=86400`, `trail=594`, `trailNz=295` → **`PASS`**.

#### 1.4. Cryptographic Proof: `Vault #0 PDA == Upgrade Authority` (`node`)

**Observed terminal output:**

```text
Orca vault0: GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV bump: 254 match: true
Drift vault0: 8jj7zJgdr5bDndc7evM74FMGwzLPmd4u4QxNzFi1BMai bump: 254 match: true
```

**Comparison with `offline_verification.json`:** both derived Vault #0 PDAs matched byte-for-byte (`match: true`) → **`PASS`**.

---

### Case 2. Dump Full ELFs & Scan `.dynsym` Imports (`SPL Token-2022`, `Pyth Receiver`, `Jupiter v6`)

> *(Because `solana` and `readelf` are absent in this environment, Option B from `2.1` and the pure-Python ELF64 `SHT_DYNSYM=11` parser from `2.2` were run.)*

**Observed terminal output (`SPL Token-2022` `DoU57AYuPFu2QU514RktNPG22QhApEjnKxnBcu4BHDTY`):**

```text
pdLen=1382061 elfLen=1382016 diff=45
pdSha : babc437405bea7f9d4083097a7266db84de58330bdc41c2b54f1f4e4c66aaa94
elfSha: 15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d
UNDEF crypto syscalls in .dynsym: ['sol_curve_group_op']
```

**Observed terminal output (`Pyth Receiver` `96QrNCjmh32H9quY9DX4NEH81nECVsbkATBDZeoVbvLV`):**

```text
pdLen=1355965 elfLen=1355920 diff=45
pdSha : 7d6b25889921f04901994d4c9a07d6a8b0c191c8b1c3b0178b72592e060dbe64
elfSha: 0d6bf9142c2eb1fdb8ead48054491369bed3a8d6846c5887e362844155599ab2
UNDEF crypto syscalls in .dynsym: ['sol_secp256k1_recover']
```

**Observed terminal output (`Jupiter v6` `4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT`):**

```text
pdLen=2892269 elfLen=2892224 diff=45
pdSha : 8f5a6968288ba4a3992240273f2b6aee64cceb8106456b3e054f5e91bd0c1a2f
elfSha: 8dc677fecd01ec65c5e4c85c42851a92e262dd83eab9df4705a93411a46310e9
UNDEF crypto syscalls in .dynsym: ['sol_secp256k1_recover']
```

**Comparison with `offline_verification.json`:** `pdLen`, `elfLen = pdLen - 45`, `pdSha`, `elfSha`, and `.dynsym` imports matched 100% across all three programs → **`PASS`**.

---

### Case 3. `USDC`, `PYUSD` & Paxos Veto (`2/5`) in `LayerZero Endpoint v2`

> *(Because `spl-token` and `xxd` are absent in this environment, the pure-Python commands from `3.1`–`3.4` were run.)*

#### 3.1. `USDC` Mint Multisig (`BJE5MMbqXjVwjAF7oxwPYXnTXDyspzZyt4vwenNw5ruG`)

```text
b9067759c4d45249272c80afc2ed0d10d3070e71f3e0bbe62bcf3b3e11a54877 header: 02 04 01 (2-of-4, init=True)
```

**Verification:** `mintMs.sha` and `02 04 01` (`2-of-4`) matched 100% → **`PASS`**.

#### 3.2. `PYUSD` Token-2022 Mint (`2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo`) & TLV `type = 16`

```text
len: 866 sha256: 20c0b411b63f094b20de54e7e6a4786be5c971be85b7a76f10dd4fbe2ce63fe4
mintAuth : DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX | freezeAuth: 2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk | AccountType: 1
ext#16 ConfidentialTransferFeeConfig:
  authority          : 2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk
  elgamal_withdraw_pk: 2u9rVXG8n3sN1ChKwrkQZaWoPapzC49iBXd2Y9Kpg5cJ
  harvest_to_mint    : 1
TLV extensions count: 8 types: [(3, 32), (12, 32), (1, 108), (4, 65), (16, 129), (14, 64), (18, 64), (19, 174)]
```

**Verification:** `sha256` (`20c0b411b63f...fe4`), `len = 866`, `mintAuth`, `freezeAuth`, `AccountType = 1`, all 8 TLV extensions, and the ElGamal withdraw pubkey `2u9rVXG8n3sN1ChKwrkQZaWoPapzC49iBXd2Y9Kpg5cJ` matched the December 9 snapshot and `fixtures/pyusd_mint.b64` 100% → **`PASS`**.

#### 3.3. `PYUSD` Mint Multisig (`DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX`)

```text
ca2d412af84cc76fc304df8293e6d46421c88088515d59d2037084dba2bfd46e header: 01 06 01 (1-of-6, init=True)
```

**Verification:** `mintMs.sha` and `01 06 01` (`1-of-6`) matched 100% → **`PASS`**.

#### 3.4. `LayerZero Endpoint v2` Squads v3 (`DazbcrVYizBrecec7vHJnSrhinc6y3nMWtkPj76hudui`)

**Observed terminal output (pure Python + `tools/sol_decode.py squads-v3 @lz_ms.b64`):**

```text
sha256=2e804d103fc5c3f221d325b1ca3285cd4e1945bb0999570ae91ace0bc993f126 len=410 threshold=4-of-5
  keys[0]: 2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk
  keys[1]: 5gUuDFHswKi2QMA1qJHf6FEVhNCrHnyAdfWniMaUUPE4
  keys[2]: 7frRKdbQCwK7bUrj8DVdt6ngGn1ypoR89J87EpjNPHs3
  keys[3]: GTzaBWhq6h4zQSsqVjsD14ABWosjXy5g9xrzrqsLUyar
  keys[4]: HS3MnMgZwS7gFZ2Rrx455kjvUv84u58eB2bwhgiccz2i
--- tools/sol_decode.py squads-v3 @lz_ms.b64 ---
=== Squads v3 Multisig (410 bytes) ===
SHA-256       : 2e804d103fc5c3f221d325b1ca3285cd4e1945bb0999570ae91ace0bc993f126
Multisig PDA  : DazbcrVYizBrecec7vHJnSrhinc6y3nMWtkPj76hudui (bump=251, derived_bump=251)
Authority #1  : 4QMpxbFQpupw6QzteuYnjgnfaP6BGZx4fW3PZTfBzTuY (bump=255)
threshold     : 4-of-5
Summary       : 4-of-5 | 5 ON-CURVE, 0 OFF-CURVE (PDA), 0 ZERO/DEFAULT, 0 duplicate(s)
Trailing bytes: 192 (0 non-zero stale realloc bytes; IGNORED by parser)
```

**Verification:** `lzMsSha = 2e804d10...`, threshold `4-of-5`, both Paxos keys (`2apBGM...` and `5gUuDF...`) present at `[0]` and `[1]` ($5 - 2 = 3 < 4$, unilateral veto) → **`PASS`**.

---

### Case 4. Independent Ed25519 Curve Verification (`node` / `@solana/web3.js`)

**Observed terminal output:**

```text
2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk -> ON-CURVE (Ed25519 pubkey)
AuVW19qwit2bxZqcspGZLsbq2ZiqosvryTNXE8UZSeGh -> OFF-CURVE (PDA)
```

**Verification:** `ON-CURVE` for Paxos EOA, `OFF-CURVE` for `OFTStore` PDA → **`PASS`**.

---

### Case 5. Offline Verification of All 6 Fixtures via `tools/sol_decode.py` (0 RPC)

**Key excerpts from observed stdout:**

```text
--- fixtures/orca.txt (squads-v4) ---
  SHA-256       : 3e379b46fe2842a86adbd0bd783953f2ba3c983a1a6d5c71b5967cba6f931ebc
  Vault #0 PDA  : GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV (bump=254)
  Effective     : 5-of-9 voters | 9 voting on-curve Ed25519 keys (13 total on-curve members, ...)
  Trailing bytes: 594 (295 non-zero stale realloc bytes; IGNORED by parser)

--- fixtures/token2022_sq3.b64 (squads-v3) ---
  SHA-256       : 14da11e00a4cb95b04d884015656106776798afed1b036361c5bdf83422101a2
  Authority #1  : AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz (bump=254)
  Summary       : 4-of-6 | 6 ON-CURVE, 0 OFF-CURVE (PDA), 0 ZERO/DEFAULT, 0 duplicate(s)

--- fixtures/pyth_sq3.b64 (squads-v3 --mesh) ---
  SHA-256       : fa26298cd07885834fd95780d77f6ded70f7ab87312c03d11279dbf247df3b88
  Authority #1  : 6oXTdojyfDS8m5VtTaYB9xRCxpKGSvKJFndLUPV3V3wT (bump=254)
  external_auth : 9HKkxg5dpqjUEW1U2r76SpQCH7uvDMciytNYxrpwMVNc | OFF-CURVE (PDA)
  Trailing bytes: 224 (160 non-zero stale realloc bytes; IGNORED by parser)

--- fixtures/pyusd_mint.b64 (token-2022) ---
  SHA-256       : 20c0b411b63f094b20de54e7e6a4786be5c971be85b7a76f10dd4fbe2ce63fe4
  Extensions    : 8 TLV extension(s), 9 active extension authorities
  TLV Malformed : False
  HNDL Exposed  : True (withdraw_elgamal=2u9rVXG8n3sN1ChKwrkQZaWoPapzC49iBXd2Y9Kpg5cJ)

--- fixtures/marinade_coral.b64 (coral-ms --multisig-addr magrsHFQ...9Wed) ---
  SHA-256       : ce688fd95c1ae4cb2ad4d862c4ea7949f8c10950ca8dfc501ee6254ebbfa4928
  Signer PDA    : 551FBXSXdhcRDDkdcb3ThDRg84Mwe5Zs6YjJ1EEoyzBp (using nonce=253)
  Summary       : 6-of-13 | 13 ON-CURVE, 0 OFF-CURVE (PDA), 0 ZERO/DEFAULT, 0 duplicate(s)
  Trailing bytes: 384 (0 non-zero stale realloc bytes; IGNORED by parser)

--- fixtures/pump_global.b64 (pump-global) ---
  SHA-256       : bc556ef56844abf3580516e9b7f24b291ce4041328a9f2b7c6eea87f934a7e5b
  withdraw_auth : 39azUYFWPz3VHgKCf3VChUwbpURdCHRxjWVowf5jUJjg | ON-CURVE (Ed25519 pubkey)
  set_creator   : 39azUYFWPz3VHgKCf3VChUwbpURdCHRxjWVowf5jUJjg | ON-CURVE (Ed25519 pubkey)
  adm_set_creat : UqN2p5bAzBqYdHXcgB6WLtuVrdvmy9JSAtgqZb3CMKw | OFF-CURVE (PDA)
  holder_reward : HckQ93Xqjjo8mwt5pNPWvyCTZXQZ858rvzmm7ZRrZg9t | ON-CURVE (Ed25519 pubkey)
```

---

## 3. Summary Results Table

| Case | Expected (`offline_verification.json`) | Observed (Live / Offline Run) | Status |
| :--- | :--- | :--- | :---: |
| **Step 0** (`Orca` Squads v4) | `sha256: 3e379b46...`, `1,155` B | `3e379b46...`, `1,155` B | **PASS** |
| **Case 1.2** (`Orca` `ProgramData`) | `tag=3`, `slot=457,152,296`, `GwH3Hi...x4PV`, `\x7fELF` | `tag=3`, `slot=457,152,296`, `GwH3Hi...x4PV`, `\x7fELF` | **PASS** |
| **Case 1.3** (`Orca` Python Squads v4) | `caZero=True`, `5-of-9`, `13` members, `86400s`, `594B` (`295` nz) | `caZero=True`, `5-of-9`, `13` members, `86400s`, `594B` (`295` nz) | **PASS** |
| **Case 1.4** (`Vault #0` PDA `node`) | `Orca` & `Drift` `match: true` | `Orca` & `Drift` `bump: 254, match: true` | **PASS** |
| **Case 2** (`Token-2022` ELF) | `1,382,061` / `1,382,016` B, `15a2e615...`, `sol_curve_group_op` | `1,382,061` / `1,382,016` B, `15a2e615...`, `['sol_curve_group_op']` | **PASS** |
| **Case 2** (`Pyth Receiver` ELF) | `1,355,965` / `1,355,920` B, `0d6bf914...`, `sol_secp256k1_recover` | `1,355,965` / `1,355,920` B, `0d6bf914...`, `['sol_secp256k1_recover']` | **PASS** |
| **Case 2** (`Jupiter v6` ELF) | `2,892,269` / `2,892,224` B, `8dc677fe...`, `sol_secp256k1_recover` | `2,892,269` / `2,892,224` B, `8dc677fe...`, `['sol_secp256k1_recover']` | **PASS** |
| **Case 3.1** (`USDC` Mint MS) | `b9067759...`, `02 04 01` (`2-of-4`) | `b9067759...`, `02 04 01` (`2-of-4`) | **PASS** |
| **Case 3.2** (`PYUSD` TLV ext `16`) | `20c0b411...`, `8` ext, `2apBGM...`, ElGamal `2u9rVX...` | `20c0b411...`, `8` ext, `2apBGM...`, ElGamal `2u9rVX...` | **PASS** |
| **Case 3.3** (`PYUSD` Mint MS) | `ca2d412a...`, `01 06 01` (`1-of-6`) | `ca2d412a...`, `01 06 01` (`1-of-6`) | **PASS** |
| **Case 3.4** (`LayerZero` `4-of-5`) | `2e804d10...`, `4-of-5`, `keys[0..1]` = both Paxos keys | `2e804d10...`, `4-of-5`, `2apBGM...` & `5gUuDF...` ($5-2<4$) | **PASS** |
| **Case 4** (`Ed25519` curve `node`) | `2apBGM...` ON-CURVE, `AuVW19...` OFF-CURVE | `2apBGM...` ON-CURVE, `AuVW19...` OFF-CURVE | **PASS** |
| **Case 5** (6 fixtures `sol_decode.py`) | 6/6 `SHA-256` & fields from `cachedFixturesMatchLive` | 6/6 byte-exact match (`exit 0`) | **PASS** |

---

## 4. Temporary Artifact Cleanup

The temporary working directory `<TEMP>/solpq_verify_check_20261209` (including `account.bin`, `programdata.bin`, `programdata_full.bin`, `prog.so`, `usdc_mint_ms.bin`, `pyusd_ms.bin`, `lz_ms.b64`) was completely deleted (`CLEANUP_WORKDIR_EXISTS: False`); no temporary files were created in the repository root.

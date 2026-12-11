# Verify Yourself in 5 Minutes (Zero-Trust Audit Guide)

> **Language:** English | [Русский](docs/ru/VERIFY_YOURSELF.md)

> **$A \Leftrightarrow B$ Principle:** You **do not need** to trust the author, the `SolPQ` web UI, or `tools/sol_decode.py`. Every single number in [PQ_READINESS_REPORT.md](PQ_READINESS_REPORT.md) and [offline_verification.json](offline_verification.json) can be independently verified in 5–10 minutes using standard CLI tools (`curl`, `python3`, `sha256sum`, `solana`, `spl-token`, `readelf`, `node`) directly against Solana Mainnet RPC.

---

## Prerequisites

Baseline standard utilities:

- **`curl`** + **`python3`** (standard library only) + **`node`** with `@solana/web3.js` (installed via `npm install` at repo root) — **sufficient to complete 100% of Cases 0–5 on Linux, macOS, and Windows**.
- **Optional (faster on Linux/macOS):** `sha256sum`, `xxd`, GNU `readelf` (or `llvm-readelf`), `solana` CLI, and `spl-token` CLI. Wherever optional CLIs appear below, equivalent dependency-free pure-Python commands are included.

> **Tips on RPC Rate Limits, Windows TLS, and `node`:**
> - Public `https://api.mainnet-beta.solana.com` may rate-limit bursts or reject large (`10 MB`) `getAccountInfo` calls (or return `403` depending on network); substitute your own `RPC_URL` if needed.
> - On Windows, built-in `curl.exe` uses Schannel and may raise `SEC_E_UNTRUSTED_ROOT` behind some proxies/CAs — in that case, pipe the response via `python3` `urllib.request` (OpenSSL with strict TLS verification enabled) into the exact same one-liners; a complete logged run is documented in [EXAMPLE_CHECK.md](EXAMPLE_CHECK.md).
> - If running `node -e 'require("@solana/web3.js")...'` from an external temporary directory outside the repo root, pass `NODE_PATH=<path_to_repo>/node_modules`.

---

## Step 0. Fetch Raw Account Bytes & Verify `SHA-256`

Replace `ADDR` with any address from [offline_verification.json](offline_verification.json) and dump its raw bytes to `account.bin`:

```bash
RPC_URL="https://api.mainnet-beta.solana.com"
ADDR="BQsDWkL417U4tVE2sDnPks469pKdm6YzFgKH77doiEjF"

curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getAccountInfo\",\"params\":[\"$ADDR\",{\"encoding\":\"base64\"}]}" \
  | python3 -c 'import base64,hashlib,json,sys; raw=base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0]); open("account.bin","wb").write(raw); print(hashlib.sha256(raw).hexdigest(), len(raw), "account.bin")'

# On Linux/macOS, cross-check with system sha256sum:
sha256sum account.bin
```

For `Orca Whirlpool Squads v4 Multisig` (`BQsDWkL417U4tVE2sDnPks469pKdm6YzFgKH77doiEjF`, `1,155` bytes), the expected digest is:

```text
3e379b46fe2842a86adbd0bd783953f2ba3c983a1a6d5c71b5967cba6f931ebc  1155 account.bin
```

> **Important Note on `SHA-256` Mutability:**
> - For **static accounts** (`Program`, `ProgramData`, `Multisig` accounts such as `Squads v4`, `Squads v3`, `Coral Multisig`, `SPL Multisig`), `SHA-256` matches [offline_verification.json](offline_verification.json) byte-for-byte unless an upgrade or signer rotation occurred after the snapshot slots (`479,322,217`–`479,322,601`).
> - For **active token mints** (`USDC`, `USDT`, `JUP`, `JitoSOL`, `PYUSD`), the whole-account `SHA-256` **changes on every mint or burn** due to the 8-byte `supply` field (`@36..44`). For instance, between Dec 8 slot `478,929,541` (`acctSha: 4449e43f...`, `supply: 715,243,452.98`) and Dec 9 slot `479,322,217` (`fixtures/pyusd_mint.b64`, `fixtureSha: 20c0b411...`, `supply: 691,703,321.79`), `PYUSD`'s digest changed while every authority (`mintAuthority`, `freezeAuthority`, 8 TLV extensions, 9 extension authorities, and the ElGamal withdraw pubkey) remained byte-identical. For live mints, compare the authority fields directly.

---

## Case 1. Inspect a Program with Timelocked Multisig (`Orca Whirlpool` & `Drift Protocol v2`)

### 1.1. Inspect `ProgramData`, Deploy Slot, and `Upgrade Authority` via `solana` CLI

```bash
solana program show whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc --url mainnet-beta
solana program show dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH --url mainnet-beta
```

Expected reference values from [offline_verification.json](offline_verification.json):

| Protocol | `ProgramData` | Deploy Slot | `Upgrade Authority` (Vault #0) | Parent `Squads v4` |
| :--- | :--- | ---: | :--- | :--- |
| **Orca Whirlpool** | `CtXfPzz36dH5Ws4UYKZvrQ1Xqzn42ecDW6y8NKuiN8nD` | `457,152,296` | `GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV` | `BQsDWkL417U4tVE2sDnPks469pKdm6YzFgKH77doiEjF` |
| **Drift Protocol v2** | `7dLgmtcTavcguNoynVimF9ZNVb13FvhXVRfj2HyrDGaP` | `429,731,225` | `8jj7zJgdr5bDndc7evM74FMGwzLPmd4u4QxNzFi1BMai` | `7qipzLR9j1JcvdxE1XJEFgvoyFmgBpgw5hMdHBMPcJtM` |

### 1.2. Fetch `ProgramData` & Parse the 45-Byte Header Byte-by-Byte (No `solana` CLI Needed)

Fetch `ProgramData` directly into `programdata.bin` (either the first `64` bytes via `dataSlice` — fast even on `10 MB` accounts on public RPCs — or full account without `dataSlice` to verify `pdLen` and the ELF):

```bash
# Quick fetch of Orca Whirlpool's 64-byte ProgramData header (CtXfPz...N8nD):
RPC_URL="https://api.mainnet-beta.solana.com"
PD_ADDR="CtXfPzz36dH5Ws4UYKZvrQ1Xqzn42ecDW6y8NKuiN8nD"

curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getAccountInfo\",\"params\":[\"$PD_ADDR\",{\"encoding\":\"base64\",\"dataSlice\":{\"offset\":0,\"length\":64}}]}" \
  | python3 -c 'import base64,json,sys; raw=base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0]); open("programdata.bin","wb").write(raw); print("saved programdata.bin:", len(raw), "bytes")'
```

*(If you want the full `ProgramData` to verify `pdLen` and `elfLen`, omit `"dataSlice":{"offset":0,"length":64}` — or use a compact `ProgramData` as in Case 2.)*

The `UpgradeableLoaderState::ProgramData` header is strictly **45 bytes**: `tag (u32 LE = 3)` at `@0..4`, `slot (u64 LE)` at `@4..12`, `has_auth (u8 = 0|1)` at `@12`, `upgrade_authority (32B Pubkey)` at `@13..45`. The ELF (`\x7fELF`) starts at byte offset `45`:

```bash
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

Expected output for `Orca Whirlpool` (`CtXfPz...N8nD`):

```text
bytes=64 tag=3 slot=457152296 has_auth=1 authority=GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV elf_magic=b'\x7fELF'
```

### 1.3. Byte-Level `Squads v4` Inspection in Pure Python (`Orca` Example)

Decode `account.bin` from Step 0 (`BQsDWkL417U4tVE2sDnPks469pKdm6YzFgKH77doiEjF`, `1,155` B) with `stdlib` Python only — checking discriminator (`0..8`), `config_authority` (`40..72`), `threshold` (`72..74`), `time_lock` (`74..78`), Vote permission bitmask (`mask & 2 != 0`), and `realloc` tail slicing:

```bash
python3 -c '
import hashlib, struct
b = open("account.bin", "rb").read()
assert b[:8] == hashlib.sha256(b"account:Multisig").digest()[:8], "bad discriminator"
config_auth_zero = all(x == 0 for x in b[40:72])
threshold, time_lock = struct.unpack_from("<HI", b, 72)
rc_tag = b[94]
off = (95 + 32) if rc_tag == 1 else 95
bump = b[off]; off += 1
members_len, = struct.unpack_from("<I", b, off); off += 4
voters = 0
for _ in range(members_len):
    mask = b[off + 32]
    if mask & 2:
        voters += 1
    off += 33
trailing = b[off:]
nz = sum(1 for x in trailing if x != 0)
print(f"config_auth_zero={config_auth_zero} threshold={threshold}-of-{voters} voters (members={members_len}) time_lock={time_lock}s trailing={len(trailing)}B ({nz} non-zero)")
'
```

Expected output for `Orca Whirlpool`:

```text
config_auth_zero=True threshold=5-of-9 voters (members=13) time_lock=86400s trailing=594B (295 non-zero)
```

*(For `Drift Protocol v2` `7qipzLR9j1JcvdxE1XJEFgvoyFmgBpgw5hMdHBMPcJtM`, `sha256: 9a958594d0d48d5e60a090244add98b3ebd1806ebe83dd68f67d8ec5848a0cd7`: `config_auth_zero=True threshold=4-of-5 voters (members=6) time_lock=3600s trailing=329B (33 non-zero)`.)*

### 1.4. Cryptographic Proof: `Vault #0 PDA == Upgrade Authority`

```bash
node -e '
const { PublicKey } = require("@solana/web3.js");
const SQDS4 = new PublicKey("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf");
for (const [name, ms, expected] of [
  ["Orca", "BQsDWkL417U4tVE2sDnPks469pKdm6YzFgKH77doiEjF", "GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV"],
  ["Drift", "7qipzLR9j1JcvdxE1XJEFgvoyFmgBpgw5hMdHBMPcJtM", "8jj7zJgdr5bDndc7evM74FMGwzLPmd4u4QxNzFi1BMai"],
]) {
  const [vault0, bump] = PublicKey.findProgramAddressSync(
    [Buffer.from("multisig"), new PublicKey(ms).toBuffer(), Buffer.from("vault"), Buffer.from([0])],
    SQDS4
  );
  console.log(name, "vault0:", vault0.toBase58(), "bump:", bump, "match:", vault0.toBase58() === expected);
}
'
```

Expected output: `match: true` (`bump: 254`) for both protocols.

---

## Case 2. Inspect Runtime Cryptography in Program ELF (`Jupiter v6`, `Pyth Receiver`, `SPL Token-2022`)

### 2.1. Dump ELF & Verify `elfLen = pdLen - 45` and `SHA-256`

**Option A** — via `solana program dump`:

```bash
solana program dump JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 jup_v6.so --url mainnet-beta
solana program dump rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ pyth_rec.so --url mainnet-beta
solana program dump TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb token2022.so --url mainnet-beta
```

**Option B (no `solana` CLI)** — fetch `ProgramData` via `curl` and strip the 45-byte header (`SPL Token-2022` `DoU57AYuPFu2QU514RktNPG22QhApEjnKxnBcu4BHDTY`, `1.38 MB`; or substitute `Pyth Receiver` `96QrNCjmh32H9quY9DX4NEH81nECVsbkATBDZeoVbvLV` / `Jupiter v6` `4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT`):

```bash
RPC_URL="https://api.mainnet-beta.solana.com"
PD_ADDR="DoU57AYuPFu2QU514RktNPG22QhApEjnKxnBcu4BHDTY"

curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getAccountInfo\",\"params\":[\"$PD_ADDR\",{\"encoding\":\"base64\"}]}" \
  | python3 -c '
import base64, hashlib, json, sys
pd = base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0])
elf = pd[45:]
open("programdata_full.bin", "wb").write(pd)
open("prog.so", "wb").write(elf)
print(f"pdLen={len(pd)} elfLen={len(elf)} diff={len(pd)-len(elf)}")
print("pdSha :", hashlib.sha256(pd).hexdigest())
print("elfSha:", hashlib.sha256(elf).hexdigest())
'

# Equivalent slicing with standard Linux/macOS tools:
tail -c +46 programdata_full.bin > prog.so
wc -c programdata_full.bin prog.so
sha256sum programdata_full.bin prog.so
```

Reference digests (`elfLen = pdLen - 45`) from [offline_verification.json](offline_verification.json):

| Protocol | `ProgramData` | Deploy Slot | `pdLen` | `elfLen` | `elfSha` (`sha256(prog.so)`) |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Jupiter v6** | `4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT` | `475,802,870` | `2,892,269` | `2,892,224` | `8dc677fecd01ec65c5e4c85c42851a92e262dd83eab9df4705a93411a46310e9` |
| **Pyth Receiver** | `96QrNCjmh32H9quY9DX4NEH81nECVsbkATBDZeoVbvLV` | `327,047,637` | `1,355,965` | `1,355,920` | `0d6bf9142c2eb1fdb8ead48054491369bed3a8d6846c5887e362844155599ab2` |
| **SPL Token-2022** | `DoU57AYuPFu2QU514RktNPG22QhApEjnKxnBcu4BHDTY` | `460,497,271` | `1,382,061` | `1,382,016` | `15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d` |

### 2.2. Independent `.dynsym` Import Scan (`readelf` or Pure-Python ELF64)

**Via `readelf` (Linux/macOS):**

```bash
readelf -Ws jup_v6.so    | grep -E "secp256|curve|alt_bn128|big_mod_exp|ed25519"
readelf -Ws pyth_rec.so  | grep -E "secp256|curve|alt_bn128|big_mod_exp|ed25519"
readelf -Ws token2022.so | grep -E "secp256|curve|alt_bn128|big_mod_exp|ed25519"
```

**Alternative without `readelf` (pure Python 3 ELF64 section parser: `SHT_DYNSYM=11`, `SHN_UNDEF=0`):**

```bash
python3 -c '
import re, struct
b = open("prog.so", "rb").read()
assert b[:4] == b"\x7fELF" and b[4] == 2, "not ELF64"
e_shoff, = struct.unpack_from("<Q", b, 40)
e_shentsize, e_shnum = struct.unpack_from("<HH", b, 58)
shs = [struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize) for i in range(e_shnum)]
pat = re.compile(r"secp256|curve|alt_bn128|big_mod_exp|ed25519|elgamal")
found = []
for sh in shs:
    if sh[1] == 11:  # SHT_DYNSYM
        strtab = shs[sh[6]]
        s_off, s_sz = strtab[4], strtab[5]
        for off in range(sh[4], sh[4] + sh[5], sh[9] or 24):
            st_name, _, _, st_shndx = struct.unpack_from("<IBBH", b, off)
            if st_shndx == 0 and st_name < s_sz:
                end = b.index(b"\x00", s_off + st_name)
                name = b[s_off + st_name : end].decode("ascii", "replace")
                if pat.search(name):
                    found.append(name)
print("UNDEF crypto syscalls in .dynsym:", found)
'
```

Expected output (`UND` = external Agave syscall import):

- **`Jupiter v6` (`jup_v6.so`):** `['sol_secp256k1_recover']`
- **`Pyth Receiver` (`pyth_rec.so`):** `['sol_secp256k1_recover']`
- **`SPL Token-2022` (`token2022.so`):** `['sol_curve_group_op']` *(and **absence** of the non-existent Agave syscall `sol_zk_token_elgamal_op`)*

---

## Case 3. Inspect Token Mints, TLV Extensions & Paxos Veto in LayerZero (`USDC`, `PYUSD`, `LayerZero Endpoint v2`)

### 3.1. Classic SPL Mint (`USDC`) & 355-Byte `SPL Multisig`

```bash
# With spl-token CLI:
spl-token display EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --url mainnet-beta

# Direct dump of USDC mintAuthority (BJE5MM...5ruG) & header check (m, n, is_init):
RPC_URL="https://api.mainnet-beta.solana.com"
curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["BJE5MMbqXjVwjAF7oxwPYXnTXDyspzZyt4vwenNw5ruG",{"encoding":"base64"}]}' \
  | python3 -c 'import base64,hashlib,json,sys; raw=base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0]); open("usdc_mint_ms.bin","wb").write(raw); print(hashlib.sha256(raw).hexdigest(), "header:", raw[:3].hex(" "), f"({raw[0]}-of-{raw[1]}, init={bool(raw[2])})")'

# Equivalent with system tools (Linux/macOS):
sha256sum usdc_mint_ms.bin
xxd -l 3 usdc_mint_ms.bin
```

Expected output:

```text
b9067759c4d45249272c80afc2ed0d10d3070e71f3e0bbe62bcf3b3e11a54877 header: 02 04 01 (2-of-4, init=True)
```

`02 04 01` means **`2-of-4`, `is_initialized = true`**. Similarly for `freezeAuthority` `7dGbd2QZcCKcTndnHcTL8q7SMVXAkp688NTQYwrRCrar` (`sha256: 371cacce67833f2d9085c82175b0bbfd8237d9dda1e9221ffbe1eedc463fdca0`): `02 04 01`.

### 3.2. `Token-2022` (`PYUSD`), 8 TLV Extensions (9 Authorities) & ElGamal Withdraw Key

**Via `spl-token` CLI:**

```bash
spl-token display 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo --url mainnet-beta
```

**Alternative without `spl-token` CLI (fetch and parse TLV starting at byte `166`, block `type = 16`):**

```bash
RPC_URL="https://api.mainnet-beta.solana.com"
curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",{"encoding":"base64"}]}' \
  | python3 -c '
import base64, hashlib, json, struct, sys
A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(d):
    n = int.from_bytes(d, "big"); out = []
    while n: n, r = divmod(n, 58); out.append(A[r])
    return "1" * (len(d) - len(d.lstrip(b"\x00"))) + "".join(reversed(out))

raw = base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0])
print("len:", len(raw), "sha256:", hashlib.sha256(raw).hexdigest())
print("mintAuth :", b58(raw[4:36]), "| freezeAuth:", b58(raw[50:82]), "| AccountType:", raw[165])
tlv, off, exts = raw[166:], 0, []
while off + 4 <= len(tlv):
    t, l = struct.unpack_from("<HH", tlv, off)
    if t == 0: break
    p = tlv[off+4 : off+4+l]; off += 4 + l; exts.append((t, l))
    if t == 16 and l == 129:
        print("ext#16 ConfidentialTransferFeeConfig:")
        print("  authority          :", b58(p[0:32]))
        print("  elgamal_withdraw_pk:", b58(p[32:64]))
        print("  harvest_to_mint    :", p[64])
print("TLV extensions count:", len(exts), "types:", exts)
'
```

Expected values (invariant regardless of live `supply`):
- `Mint authority`: `DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX`
- `Freeze authority`: `2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk`
- `AccountType`: `1` (`Mint`), **8 TLV extensions** `[(3, 32), (12, 32), (1, 108), (4, 65), (16, 129), (14, 64), (18, 64), (19, 174)]` — **9 active authorities** in total pointing to `2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk` (`TransferFeeConfig` carries two authorities).
- Inside `type = 16` (`ConfidentialTransferFeeConfig`, `len = 129`): `elgamal_withdraw_pk = 2u9rVXG8n3sN1ChKwrkQZaWoPapzC49iBXd2Y9Kpg5cJ`.

### 3.3. Inspect `PYUSD` `1-of-6` Mint Multisig

```bash
RPC_URL="https://api.mainnet-beta.solana.com"
curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX",{"encoding":"base64"}]}' \
  | python3 -c 'import base64,hashlib,json,sys; raw=base64.b64decode(json.load(sys.stdin)["result"]["value"]["data"][0]); open("pyusd_ms.bin","wb").write(raw); print(hashlib.sha256(raw).hexdigest(), "header:", raw[:3].hex(" "), f"({raw[0]}-of-{raw[1]}, init={bool(raw[2])})")'

# On Linux/macOS:
sha256sum pyusd_ms.bin && xxd -l 3 pyusd_ms.bin
```

Expected output:

```text
ca2d412af84cc76fc304df8293e6d46421c88088515d59d2037084dba2bfd46e header: 01 06 01 (1-of-6, init=True)
```

`01 06 01` means **`1-of-6`, `is_initialized = true`** — any single one of the 6 signers can trigger minting.

### 3.4. Verify Paxos Veto (`2/5`) in `LayerZero Endpoint v2` (`DazbcrVY...`)

One of the 6 `PYUSD` mint signers is `LayerZero v2 OFTStore` (`AuVW19...SeGh`), which routes through `LayerZero Endpoint v2` (`76y77prsiCMvXMjuoZ5VRrhG5qYBrUMYTE5WgHqgjEn6`). Upgrades to `EndpointV2` are controlled by Squads v3 multisig `DazbcrVYizBrecec7vHJnSrhinc6y3nMWtkPj76hudui`. Dump it and inspect its signers:

```bash
RPC_URL="https://api.mainnet-beta.solana.com"
curl -sS -X POST "$RPC_URL" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["DazbcrVYizBrecec7vHJnSrhinc6y3nMWtkPj76hudui",{"encoding":"base64"}]}' \
  | python3 -c '
import base64, hashlib, json, struct, sys
A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58(d):
    n = int.from_bytes(d, "big"); out = []
    while n: n, r = divmod(n, 58); out.append(A[r])
    return "1" * (len(d) - len(d.lstrip(b"\x00"))) + "".join(reversed(out))

b64 = json.load(sys.stdin)["result"]["value"]["data"][0]
open("lz_ms.b64", "w").write(b64)
raw = base64.b64decode(b64)
thr, = struct.unpack_from("<H", raw, 8)
klen, = struct.unpack_from("<I", raw, 54)
print(f"sha256={hashlib.sha256(raw).hexdigest()} len={len(raw)} threshold={thr}-of-{klen}")
for i in range(klen):
    print(f"  keys[{i}]: {b58(raw[58 + i*32 : 58 + (i+1)*32])}")
'

# Alternatively via tools/sol_decode.py:
python3 tools/sol_decode.py squads-v3 @lz_ms.b64
```

Expected output (`sha256: 2e804d103fc5c3f221d325b1ca3285cd4e1945bb0999570ae91ace0bc993f126`, threshold **`4-of-5`**):
- **`keys[0]`:** `2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk` — primary `PYUSD` EOA (`freezeAuthority`, all 9 Token-2022 extensions, `admin` of all 3 `Minter` PDAs and `OFTStore`).
- **`keys[1]`:** `5gUuDFHswKi2QMA1qJHf6FEVhNCrHnyAdfWniMaUUPE4` — funded hot-minter EOA capped at `1B PYUSD` in `Minter` PDA `BfWsvypxRvQ4KUhyJ2gLeFEkhRx3LgfkVahXMj6Kz3LN`.

**Conclusion:** $5 - 2 = 3 < 4$ — without Paxos's participation, the remaining 3 signers mathematically cannot reach the `4-of-5` quorum. Paxos holds a **unilateral veto** over `LayerZero Endpoint v2` upgrades and key rotations on Solana.

---

## Case 4. Independent Ed25519 Curve Check (`ON-CURVE` vs. `OFF-CURVE`)

```bash
node -e '
const { PublicKey } = require("@solana/web3.js");
for (const addr of [
  "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk",
  "AuVW19qwit2bxZqcspGZLsbq2ZiqosvryTNXE8UZSeGh",
]) {
  const onCurve = PublicKey.isOnCurve(new PublicKey(addr).toBytes());
  console.log(addr, "->", onCurve ? "ON-CURVE (Ed25519 pubkey)" : "OFF-CURVE (PDA)");
}
'
```

Expected output:

```text
2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk -> ON-CURVE (Ed25519 pubkey)
AuVW19qwit2bxZqcspGZLsbq2ZiqosvryTNXE8UZSeGh -> OFF-CURVE (PDA)
```

---

## Case 5. Quick Offline Verification of All 6 Fixtures via `tools/sol_decode.py` (0 RPC, 0 Dependencies)

All 6 reference dumps reside in `fixtures/` and are pinned under `summary.cachedFixturesMatchLive` in [offline_verification.json](offline_verification.json):

```bash
# 1. Orca Whirlpool — Squads v4 (5-of-9 voters, 13 on-curve members, 24h timelock, 594B realloc tail)
python3 tools/sol_decode.py squads-v4 @fixtures/orca.txt

# 2. SPL Token-2022 — Squads v3 (4-of-6 on-curve signers, Authority #1 = AeLmXC...twgz)
python3 tools/sol_decode.py squads-v3 @fixtures/token2022_sq3.b64

# 3. Pyth Receiver — Squads Mesh (6-of-9, live external_authority = 9HKkxg5..., 224B realloc tail)
python3 tools/sol_decode.py squads-v3 @fixtures/pyth_sq3.b64 --mesh

# 4. PayPal USD (PYUSD) — Token-2022 Mint (8 TLV extensions, 9 active authorities, HNDL Exposed = True)
python3 tools/sol_decode.py token-2022 @fixtures/pyusd_mint.b64

# 5. Marinade Finance — Coral / Serum Multisig (6-of-13, offline Signer PDA = 551FBX...oyzBp, bump=253)
python3 tools/sol_decode.py coral-ms @fixtures/marinade_coral.b64 --multisig-addr magrsHFQxkkioAy45VWnZnFBBdKVdy2ZiRoRGYT9Wed

# 6. Pump.fun — Anchor Global PDA (1,104 bytes: authority, fee_recipient, withdraw/set_creator/holder_reward EOAs)
python3 tools/sol_decode.py pump-global @fixtures/pump_global.b64
```

For reproducible artifact pinning, append `--slot <SLOT> --out-meta audit_meta.json` to any command — the decoder records the CLI command, `SHA-256`, byte length, slot, UTC timestamp, and full stdout in JSON.

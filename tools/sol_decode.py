#!/usr/bin/env python3
"""
Offline Solana binary & Ed25519 decoder (zero dependencies, no RPC).
Supports Base64 or Hex raw account data from Solana Explorer / Solscan / RPC dumps.
Includes SHA-256 artifact pinning (--slot, --out-meta) for reproducible audits.
"""
import argparse
import base64
import binascii
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
import struct
import sys

# --- Base58 & Program IDs ---
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {c: i for i, c in enumerate(B58_ALPHABET)}
SYSTEM_PROGRAM = "11111111111111111111111111111111"
SQUADS_V4_ID = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"
SQUADS_V3_ID = "SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu"
SQUADS_MESH_ID = "SMPLVC8MxZ5Bf5EfF7PaMiTCxoBAcmkbM2vkrvMK8ho"
CORAL_MS_ID = "msigmtwzgXJHj2ext4XJjCDmpbcMuufFb5cHuwg6Xdt"

MAX_SEEDS = 16
MAX_SEED_LEN = 32

T22_EXT_NAMES = {
    0: "Uninitialized",
    1: "TransferFeeConfig",
    2: "TransferFeeAmount",
    3: "MintCloseAuthority",
    4: "ConfidentialTransferMint",
    5: "ConfidentialTransferAccount",
    6: "DefaultAccountState",
    7: "ImmutableOwner",
    8: "MemoTransfer",
    9: "NonTransferable",
    10: "InterestBearingConfig",
    11: "CpiGuard",
    12: "PermanentDelegate",
    13: "NonTransferableAccount",
    14: "TransferHook",
    15: "TransferHookAccount",
    16: "ConfidentialTransferFeeConfig",
    17: "ConfidentialTransferFeeAmount",
    18: "MetadataPointer",
    19: "TokenMetadata",
    20: "GroupPointer",
    21: "TokenGroup",
    22: "GroupMemberPointer",
    23: "TokenGroupMember",
    24: "ConfidentialMintBurn",
    25: "ScaledUiAmountConfig",
    26: "PausableConfig",
    27: "PausableAccount",
    28: "PermissionedBurn",
}

# Exact upstream GovernanceAccountType enum:
# solana-labs/solana-program-library `governance/program/src/state/enums.rs`
SPL_GOV_ACCOUNT_TYPES = {
    0: "Uninitialized",
    1: "RealmV1",
    2: "TokenOwnerRecordV1",
    3: "GovernanceV1",
    4: "ProgramGovernanceV1",
    5: "ProposalV1",
    6: "SignatoryRecordV1",
    7: "VoteRecordV1",
    8: "ProposalInstructionV1",
    9: "MintGovernanceV1",
    10: "TokenGovernanceV1",
    11: "RealmConfig",
    12: "VoteRecordV2",
    13: "ProposalTransactionV2",
    14: "ProposalV2",
    15: "ProgramMetadata",
    16: "RealmV2",
    17: "TokenOwnerRecordV2",
    18: "GovernanceV2",
    19: "ProgramGovernanceV2",
    20: "MintGovernanceV2",
    21: "TokenGovernanceV2",
    22: "SignatoryRecordV2",
    23: "ProposalDeposit",
    24: "RequiredSignatory",
}
SPL_GOV_REALM_TYPES = {1, 16}
SPL_GOV_GOVERNANCE_TYPES = {3, 4, 9, 10, 18, 19, 20, 21}


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def b58decode(s: str) -> bytes:
    cleaned = s.strip()
    if not cleaned:
        raise ValueError("Empty Base58 string")
    n = 0
    for ch in cleaned:
        if ch not in B58_MAP:
            raise ValueError(f"Invalid Base58 char: {ch!r}")
        n = n * 58 + B58_MAP[ch]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(cleaned) - len(cleaned.lstrip("1"))
    return b"\x00" * pad + raw


# --- Pure-Python Ed25519 Curve Check matching `solana-ed25519` / `curve25519-dalek` ---
P = (1 << 255) - 19
D = (-121665 * pow(121666, P - 2, P)) % P


def is_on_curve(pubkey_bytes: bytes, strict_canonical: bool = False) -> bool:
    """
    Matches Solana runtime `Pubkey::is_on_curve()` (`solana-ed25519` / `curve25519-dalek`
    `decompress().is_some()`): masks bit 255, reduces y mod P (accepts non-canonical y >= P
    like `FieldElement::from_bytes`), and checks Euler's criterion ignoring sign bit.
    Pass `strict_canonical=True` to additionally reject y >= P and negative-zero encodings.
    """
    if len(pubkey_bytes) != 32:
        return False
    raw_int = int.from_bytes(pubkey_bytes, "little")
    sign_bit = (raw_int >> 255) & 1
    y_raw = raw_int & ((1 << 255) - 1)
    if strict_canonical and y_raw >= P:
        return False
    y = y_raw % P
    y2 = (y * y) % P
    u = (y2 - 1) % P
    v = (D * y2 + 1) % P
    x2 = (u * pow(v, P - 2, P)) % P
    if x2 == 0:
        return not (strict_canonical and sign_bit == 1)
    return pow(x2, (P - 1) // 2, P) == 1


def is_nonzero(b: bytes) -> bool:
    return any(x != 0 for x in b)


def is_zero_pubkey(pubkey_bytes: bytes) -> bool:
    return len(pubkey_bytes) == 32 and not is_nonzero(pubkey_bytes)


def key_tag(pubkey_bytes: bytes) -> str:
    if len(pubkey_bytes) != 32:
        return f"INVALID_LEN({len(pubkey_bytes)})"
    if not is_nonzero(pubkey_bytes):
        return "ZERO/DEFAULT"
    return (
        "ON-CURVE (Ed25519 pubkey)"
        if is_on_curve(pubkey_bytes)
        else "OFF-CURVE (PDA)"
    )


def _validate_pda_inputs(program_id_b58: str, seeds: list[bytes]) -> bytes:
    prog = b58decode(program_id_b58)
    if len(prog) != 32:
        raise ValueError(f"Program ID must decode to 32 bytes, got {len(prog)}")
    if len(seeds) > MAX_SEEDS:
        raise ValueError(f"Too many PDA seeds: {len(seeds)} > MAX_SEEDS ({MAX_SEEDS})")
    for i, seed in enumerate(seeds):
        if len(seed) > MAX_SEED_LEN:
            raise ValueError(
                f"Seed #{i} length {len(seed)} exceeds MAX_SEED_LEN ({MAX_SEED_LEN})"
            )
    return prog


def create_program_address(program_id_b58: str, seeds: list[bytes]) -> str:
    prog = _validate_pda_inputs(program_id_b58, seeds)
    h = hashlib.sha256()
    for seed in seeds:
        h.update(seed)
    h.update(prog)
    h.update(b"ProgramDerivedAddress")
    digest = h.digest()
    if is_on_curve(digest):
        raise ValueError("Derived address lies on the Ed25519 curve (invalid PDA)")
    return b58encode(digest)


def find_pda(program_id_b58: str, seeds: list[bytes]) -> tuple[str, int]:
    prog = _validate_pda_inputs(program_id_b58, seeds)
    if len(seeds) + 1 > MAX_SEEDS:
        raise ValueError(f"Too many PDA seeds (including bump): {len(seeds) + 1} > {MAX_SEEDS}")
    for bump in range(255, -1, -1):
        h = hashlib.sha256()
        for seed in seeds:
            h.update(seed)
        h.update(bytes([bump]))
        h.update(prog)
        h.update(b"ProgramDerivedAddress")
        digest = h.digest()
        if not is_on_curve(digest):
            return b58encode(digest), bump
    raise RuntimeError("Failed to derive PDA")


# --- Raw Input Loader (Base64 / Hex / stdin / @file) ---
def load_raw(source: str, fmt: str = "auto") -> bytes:
    if source == "-":
        text = sys.stdin.read()
    elif source.startswith("@"):
        with open(source[1:], "r", encoding="utf-8") as f:
            text = f.read()
    else:
        text = source

    cleaned = "".join(text.split())
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
        fmt = "hex"

    if not cleaned:
        return b""

    if fmt == "hex":
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid hex input: {exc}") from exc
    if fmt == "b64":
        try:
            return base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid base64 input: {exc}") from exc

    # Auto-detect: pure hex chars & even length -> hex, otherwise strict base64
    is_hex = len(cleaned) % 2 == 0 and all(
        c in "0123456789abcdefABCDEF" for c in cleaned
    )
    if is_hex:
        return bytes.fromhex(cleaned)
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid auto-detected base64 input: {exc}") from exc


def anchor_disc(name: str) -> bytes:
    return hashlib.sha256(f"account:{name}".encode()).digest()[:8]


def print_artifact_header(data: bytes, slot: int | None) -> str:
    digest = hashlib.sha256(data).hexdigest()
    print(f"SHA-256       : {digest}")
    if slot is not None:
        print(f"Pinned Slot   : {slot:,}")
    return digest


def print_trailing_bytes(trailing: bytes, full: bool) -> None:
    if not trailing:
        return
    nz = sum(1 for b in trailing if b != 0)
    if full or len(trailing) <= 64:
        preview = trailing.hex()
    else:
        preview = (
            f"{trailing[:64].hex()}... "
            f"(use --full-trailing for all {len(trailing)} bytes)"
        )
    print(
        f"Trailing bytes: {len(trailing)} "
        f"({nz} non-zero stale realloc bytes; IGNORED by parser)"
    )
    print(f"Trailing hex  : {preview}")


# --- Decoders ---
def cmd_curve(args) -> bytes | None:
    for addr in args.addresses:
        raw = b58decode(addr)
        if len(raw) != 32:
            print(f"{addr:<44} | len={len(raw)} | INVALID_LEN")
            continue
        rt = is_on_curve(raw, strict_canonical=False)
        st = is_on_curve(raw, strict_canonical=True)
        note = " [NON-CANONICAL vs strict]" if rt != st else ""
        print(f"{addr:<44} | len={len(raw)} | {key_tag(raw)}{note}")
    return None


def parse_seed(token: str) -> bytes:
    kind, sep, val = token.partition(":")
    if not sep:
        raise ValueError(f"Seed {token!r} missing prefix. Use str:, pk:, u8:, u32:, hex:")
    if kind == "str":
        return val.encode("utf-8")
    if kind == "pk":
        pk = b58decode(val)
        if len(pk) != 32:
            raise ValueError(f"pk: seed must decode to 32 bytes, got {len(pk)}")
        return pk
    if kind == "u8":
        return struct.pack("<B", int(val))
    if kind == "u32":
        return struct.pack("<I", int(val))
    if kind == "hex":
        return bytes.fromhex(val)
    raise ValueError(f"Unknown seed prefix {kind!r}. Use str:, pk:, u8:, u32:, hex:")


def cmd_pda(args) -> bytes | None:
    seeds = [parse_seed(s) for s in args.seeds]
    pda, bump = find_pda(args.program_id, seeds)
    print(f"PDA  : {pda}")
    print(f"Bump : {bump}")
    return None


def cmd_spl_ms(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) != 355:
        sys.exit(f"Expected exact 355 bytes for SPL Multisig, got {len(data)}")
    m, n, is_init = struct.unpack_from("<BBB", data, 0)
    if is_init not in (0, 1):
        sys.exit(f"Non-canonical is_initialized bool: {is_init} (expected 0 or 1)")
    if is_init == 1 and (n < 1 or n > 11 or m < 1 or m > n):
        sys.exit(f"Invalid SPL Multisig threshold/signer count: m={m}, n={n} (expected 1 <= m <= n <= 11)")
    if is_init == 0 and n > 11:
        sys.exit(f"Invalid uninitialized SPL Multisig signer count n={n} > 11")

    print(f"=== SPL / Token-2022 Multisig ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    print(f"Header hex    : {data[:3].hex(' ')}")
    print(f"Threshold     : {m}-of-{n}")
    print(f"Initialized   : {bool(is_init)} (raw={is_init})")
    if is_init == 0:
        print("WARNING       : UNINITIALIZED 355-byte multisig — anyone can claim via InitializeMultisig!")

    seen = set()
    on_cnt = off_cnt = zero_cnt = dup_cnt = 0
    for i in range(n):
        pk = data[3 + i * 32 : 3 + (i + 1) * 32]
        addr = b58encode(pk)
        if is_zero_pubkey(pk):
            zero_cnt += 1
        elif is_on_curve(pk):
            on_cnt += 1
        else:
            off_cnt += 1
        dup = " [DUPLICATE!]" if addr in seen else ""
        if dup:
            dup_cnt += 1
        seen.add(addr)
        print(f"  [{i:2d}] {addr:<44} | {key_tag(pk)}{dup}")
    print(
        f"Summary       : {on_cnt} ON-CURVE, {off_cnt} OFF-CURVE (PDA), "
        f"{zero_cnt} ZERO/DEFAULT, {dup_cnt} duplicate(s)"
    )
    return data


def cmd_squads_v4(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 100:
        sys.exit(f"Expected >= 100 bytes for Squads v4 Multisig, got {len(data)}")
    disc = data[:8]
    exp_disc = anchor_disc("Multisig")
    print(f"=== Squads v4 Multisig ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    print(f"Discriminator : {disc.hex()} ({'OK' if disc == exp_disc else 'MISMATCH!'})")

    off = 8
    create_key = data[off : off + 32]; off += 32
    config_auth = data[off : off + 32]; off += 32
    threshold, time_lock, tx_idx, stale_idx = struct.unpack_from("<HIQQ", data, off)
    off += 22

    rc_tag = data[off]; off += 1
    if rc_tag == 0:
        rent_collector = None
    elif rc_tag == 1:
        if off + 32 > len(data):
            sys.exit(f"Truncated Squads v4 rent_collector pubkey at offset {off} (len={len(data)})")
        rent_collector = data[off : off + 32]; off += 32
    else:
        sys.exit(f"Invalid Squads v4 rent_collector Option tag: {rc_tag} (expected 0 or 1)")

    if off + 5 > len(data):
        sys.exit(f"Truncated Squads v4 bump/members_len header at offset {off} (len={len(data)})")
    bump = data[off]; off += 1
    members_len, = struct.unpack_from("<I", data, off); off += 4

    if members_len > 128 or off + members_len * 33 > len(data):
        sys.exit(f"Truncated/invalid Squads v4 members vector: members_len={members_len}, data={len(data)}")

    ms_pda, ms_bump = find_pda(SQUADS_V4_ID, [b"multisig", b"multisig", create_key])
    vault0, v0_bump = find_pda(SQUADS_V4_ID, [b"multisig", b58decode(ms_pda), b"vault", b"\x00"])

    print(f"Multisig PDA  : {ms_pda} (bump={bump}, derived_bump={ms_bump})")
    print(f"Vault #0 PDA  : {vault0} (bump={v0_bump})")
    print(f"create_key    : {b58encode(create_key)} | {key_tag(create_key)}")
    print(f"config_auth   : {b58encode(config_auth)} | {key_tag(config_auth)}")
    if not is_zero_pubkey(config_auth):
        print("WARNING       : CONTROLLED MULTISIG — non-zero config_authority can rewrite members/threshold/timelock without a vote!")
    print(
        f"rent_collector: {b58encode(rent_collector) + ' | ' + key_tag(rent_collector) if rent_collector else 'None'}"
    )
    print(f"threshold     : {threshold}")
    print(f"time_lock     : {time_lock} sec ({time_lock / 3600:.2f} h)")
    print(f"tx_index      : {tx_idx} (stale={stale_idx})")
    print(f"members_len   : {members_len}")

    seen = set()
    voters = initiators = executors = 0
    on_curve_voters = on_curve_all = zero_cnt = bad_mask_cnt = dup_cnt = 0
    for i in range(members_len):
        pk = data[off : off + 32]
        mask = data[off + 32]
        off += 33
        addr = b58encode(pk)
        is_zero = is_zero_pubkey(pk)
        on_c = (not is_zero) and is_on_curve(pk)
        zero_cnt += int(is_zero)
        on_curve_all += int(on_c)
        perms = []
        if mask & 1:
            perms.append("Initiate")
            initiators += 1
        if mask & 2:
            perms.append("Vote")
            voters += 1
            on_curve_voters += int(on_c)
        if mask & 4:
            perms.append("Execute")
            executors += 1
        bad_mask = ""
        if mask & ~7:
            bad_mask_cnt += 1
            bad_mask = f" [INVALID_BITS=0x{mask & ~7:02x}!]"
        dup = " [DUPLICATE!]" if addr in seen else ""
        if dup:
            dup_cnt += 1
        seen.add(addr)
        print(
            f"  [{i:2d}] {addr:<44} | mask={mask} ({','.join(perms) or 'NONE':<21}) | "
            f"{key_tag(pk)}{bad_mask}{dup}"
        )

    if bad_mask_cnt:
        print(f"WARNING       : {bad_mask_cnt} member(s) have invalid upper permission bits (mask & ~7 != 0)!")
    if threshold < 1 or (voters > 0 and threshold > voters):
        print(f"WARNING       : Unusual threshold={threshold} vs voters={voters}!")
    print(
        f"Effective     : {threshold}-of-{voters} voters | "
        f"{on_curve_voters} voting on-curve Ed25519 keys ({on_curve_all} total on-curve members, "
        f"total={members_len}, zero={zero_cnt}, dup={dup_cnt}, init={initiators}, exec={executors})"
    )
    print_trailing_bytes(data[off:], getattr(args, "full_trailing", False))
    return data


def cmd_squads_v3(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 58:
        sys.exit(f"Expected >= 58 bytes for Squads v3 / Mesh Ms account, got {len(data)}")
    prog_id = SQUADS_MESH_ID if (args.mesh or args.legacy) else args.program_id
    is_mesh = prog_id == SQUADS_MESH_ID
    disc = data[:8]
    exp_disc = anchor_disc("Ms")
    header_title = "Squads Mesh Multisig (mesh v0.0.1)" if is_mesh else "Squads v3 Multisig"
    print(f"=== {header_title} ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    print(f"Program ID    : {prog_id}{' (SQUADS MESH)' if is_mesh else ''}")
    print(f"Discriminator : {disc.hex()} ({'OK' if disc == exp_disc else 'MISMATCH!'})")

    threshold, auth_idx, tx_idx, ms_change_idx, bump = struct.unpack_from("<HHIIB", data, 8)
    create_key = data[21:53]
    allow_ext = data[53]
    if allow_ext not in (0, 1):
        sys.exit(f"Non-canonical allow_external_execute bool: {allow_ext} (expected 0 or 1)")
    keys_len, = struct.unpack_from("<I", data, 54)
    off = 58

    if keys_len < 1 or keys_len > 128 or off + keys_len * 32 > len(data):
        sys.exit(f"Truncated/invalid keys vector: keys_len={keys_len}, data={len(data)}")
    if threshold < 1 or threshold > keys_len:
        sys.exit(f"Invalid threshold={threshold} for keys_len={keys_len}")
    if is_mesh and off + keys_len * 32 + 32 > len(data):
        sys.exit(f"Truncated Squads Mesh external_authority field (need {off + keys_len * 32 + 32} bytes, got {len(data)})")

    ms_pda, ms_bump = find_pda(prog_id, [b"squad", create_key, b"multisig"])
    auth1_pda, a1_bump = find_pda(
        prog_id, [b"squad", b58decode(ms_pda), struct.pack("<I", 1), b"authority"]
    )

    print(f"Multisig PDA  : {ms_pda} (bump={bump}, derived_bump={ms_bump})")
    print(f"Authority #1  : {auth1_pda} (bump={a1_bump})")
    print(f"create_key    : {b58encode(create_key)} | {key_tag(create_key)}")
    print(f"threshold     : {threshold}-of-{keys_len}")
    print(f"authority_idx : {auth_idx} | tx_index={tx_idx} | ms_change_index={ms_change_idx}")
    print(f"allow_external: {bool(allow_ext)} (raw={allow_ext})")

    seen = set()
    on_cnt = off_cnt = zero_cnt = dup_cnt = 0
    for i in range(keys_len):
        pk = data[off : off + 32]
        off += 32
        addr = b58encode(pk)
        if is_zero_pubkey(pk):
            zero_cnt += 1
        elif is_on_curve(pk):
            on_cnt += 1
        else:
            off_cnt += 1
        dup = " [DUPLICATE!]" if addr in seen else ""
        if dup:
            dup_cnt += 1
        seen.add(addr)
        print(f"  [{i:2d}] {addr:<44} | {key_tag(pk)}{dup}")

    if is_mesh:
        ext_auth = data[off : off + 32]
        off += 32
        print(f"external_auth : {b58encode(ext_auth)} | {key_tag(ext_auth)}")

    print(
        f"Summary       : {threshold}-of-{keys_len} | "
        f"{on_cnt} ON-CURVE, {off_cnt} OFF-CURVE (PDA), {zero_cnt} ZERO/DEFAULT, {dup_cnt} duplicate(s)"
    )
    print_trailing_bytes(data[off:], getattr(args, "full_trailing", False))
    return data


def cmd_coral_ms(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 25:
        sys.exit(f"Expected >= 25 bytes for Coral/Serum Multisig, got {len(data)}")
    prog_id = args.program_id
    disc = data[:8]
    exp_disc = anchor_disc("Multisig")
    print(f"=== Coral / Serum Multisig ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    print(f"Program ID    : {prog_id}")
    print(f"Discriminator : {disc.hex()} ({'OK' if disc == exp_disc else 'MISMATCH!'})")

    owners_len, = struct.unpack_from("<I", data, 8)
    owners_end = 12 + owners_len * 32
    struct_end = owners_end + 13
    if owners_len < 1 or owners_len > 128 or struct_end > len(data):
        sys.exit(f"Truncated/invalid Coral owners vector: owners_len={owners_len}, data={len(data)}")

    threshold, nonce, owner_set_seqno = struct.unpack_from("<QBI", data, owners_end)
    if threshold < 1 or threshold > owners_len:
        sys.exit(f"Invalid Coral threshold={threshold} for owners_len={owners_len}")

    print(f"threshold     : {threshold}-of-{owners_len}")
    print(f"nonce (bump)  : {nonce} | owner_set_seqno={owner_set_seqno}")
    if args.multisig_addr:
        ms_bytes = b58decode(args.multisig_addr)
        if len(ms_bytes) != 32:
            sys.exit(f"--multisig-addr must decode to 32 bytes, got {len(ms_bytes)}")
        try:
            signer_pda = create_program_address(prog_id, [ms_bytes, bytes([nonce])])
            print(f"Signer PDA    : {signer_pda} (using nonce={nonce})")
        except ValueError as exc:
            print(f"Signer PDA    : INVALID for nonce={nonce} ({exc})")

    seen = set()
    on_cnt = off_cnt = zero_cnt = dup_cnt = 0
    for i in range(owners_len):
        pk = data[12 + i * 32 : 12 + (i + 1) * 32]
        addr = b58encode(pk)
        if is_zero_pubkey(pk):
            zero_cnt += 1
        elif is_on_curve(pk):
            on_cnt += 1
        else:
            off_cnt += 1
        dup = " [DUPLICATE!]" if addr in seen else ""
        if dup:
            dup_cnt += 1
        seen.add(addr)
        print(f"  [{i:2d}] {addr:<44} | {key_tag(pk)}{dup}")

    print(
        f"Summary       : {threshold}-of-{owners_len} | "
        f"{on_cnt} ON-CURVE, {off_cnt} OFF-CURVE (PDA), {zero_cnt} ZERO/DEFAULT, {dup_cnt} duplicate(s)"
    )
    print_trailing_bytes(data[struct_end:], getattr(args, "full_trailing", False))
    return data


def _read_coption_pubkey(data: bytes, offset: int) -> tuple[bool, bytes, bool]:
    """Returns (is_some, pubkey_bytes, is_valid_tag)."""
    tag, = struct.unpack_from("<I", data, offset)
    if tag not in (0, 1):
        return False, data[offset + 4 : offset + 36], False
    return tag == 1, data[offset + 4 : offset + 36], True


def cmd_token_2022(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 82:
        sys.exit(f"Expected >= 82 bytes for SPL / Token-2022 Mint, got {len(data)}")

    print(f"=== Token-2022 / SPL Mint Decoder ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)

    malformed = False
    has_mint_auth, mint_auth, mint_tag_ok = _read_coption_pubkey(data, 0)
    supply, = struct.unpack_from("<Q", data, 36)
    decimals = data[44]
    is_init = data[45]
    has_freeze_auth, freeze_auth, freeze_tag_ok = _read_coption_pubkey(data, 46)

    if is_init not in (0, 1):
        malformed = True
    if not mint_tag_ok or not freeze_tag_ok:
        malformed = True

    print(f"Initialized   : {bool(is_init)} (raw={is_init}){' [NON-CANONICAL!]' if is_init not in (0, 1) else ''}")
    print(f"Decimals      : {decimals} | Supply raw: {supply:,}")
    print(
        "Mint Auth     : "
        + (
            "[INVALID COption TAG!]"
            if not mint_tag_ok
            else (b58encode(mint_auth) + " | " + key_tag(mint_auth) if has_mint_auth else "None (REVOKED)")
        )
    )
    print(
        "Freeze Auth   : "
        + (
            "[INVALID COption TAG!]"
            if not freeze_tag_ok
            else (b58encode(freeze_auth) + " | " + key_tag(freeze_auth) if has_freeze_auth else "None (REVOKED)")
        )
    )
    print("Note          : An ON-CURVE pubkey may be an SPL/Token-2022 Native Multisig (verify with 'spl-ms').")

    if len(data) == 82:
        print(f"TLV Extensions: None (classic 82-byte mint) | Header Malformed: {malformed}")
        return data
    if len(data) < 166:
        print(f"Warning       : Non-standard length {len(data)} (expected 82 or >= 166 for TLV)")
        print("TLV Malformed : True")
        return data

    acc_type = data[165]
    acc_type_name = {0: "Uninitialized", 1: "Mint", 2: "Account"}.get(
        acc_type, f"Unknown({acc_type})"
    )
    if acc_type != 1:
        malformed = True
    print(f"AccountType   : {acc_type} ({acc_type_name}){' [EXPECTED 1=Mint!]' if acc_type != 1 else ''}")

    tlv = data[166:]
    off = 0
    seen_types = set()
    ext_count = 0
    auth_count = 0
    hndl_exposed = False
    hndl_keys: list[str] = []
    pad_bytes = 0

    print("--- TLV Extensions ---")
    while off < len(tlv):
        if off + 2 > len(tlv):
            if is_nonzero(tlv[off:]):
                malformed = True
            else:
                pad_bytes = len(tlv) - off
            break
        ext_type, = struct.unpack_from("<H", tlv, off)
        if ext_type == 0:
            if is_nonzero(tlv[off:]):
                malformed = True
            else:
                pad_bytes = len(tlv) - off
            break
        if off + 4 > len(tlv):
            malformed = True
            break
        ext_len, = struct.unpack_from("<H", tlv, off + 2)
        start = off + 4
        end = start + ext_len
        if end > len(tlv):
            malformed = True
            break
        if ext_type in seen_types:
            malformed = True
        seen_types.add(ext_type)
        payload = tlv[start:end]
        off = end
        ext_count += 1
        name = T22_EXT_NAMES.get(ext_type, f"Unknown#{ext_type}")
        print(f"  [ext #{ext_count}] id={ext_type:2d} {name} ({ext_len} bytes)")

        def show_auth(label: str, slice32: bytes) -> None:
            nonlocal auth_count
            if len(slice32) == 32 and is_nonzero(slice32):
                auth_count += 1
                print(f"      {label:<20}: {b58encode(slice32)} | {key_tag(slice32)}")
            else:
                print(f"      {label:<20}: None (REVOKED)")

        def check_bool(label: str, val: int) -> None:
            nonlocal malformed
            bad = val not in (0, 1)
            if bad:
                malformed = True
            print(f"      {label:<20}: {bool(val)} (raw={val}){' [INVALID PodBool!]' if bad else ''}")

        if ext_type == 1 and ext_len == 108:  # TransferFeeConfig
            show_auth("fee_config_auth", payload[0:32])
            show_auth("withdraw_auth", payload[32:64])
        elif ext_type == 3 and ext_len == 32:  # MintCloseAuthority
            show_auth("close_authority", payload[0:32])
        elif ext_type == 4 and ext_len == 65:  # ConfidentialTransferMint
            show_auth("authority", payload[0:32])
            check_bool("auto_approve", payload[32])
            auditor = payload[33:65]
            hndl_exposed = True
            if is_nonzero(auditor):
                aud_b58 = b58encode(auditor)
                hndl_keys.append(f"auditor={aud_b58}")
                print(f"      elgamal_auditor_pk  : {aud_b58} [HNDL Curve25519/Ristretto255]")
            else:
                print("      elgamal_auditor_pk  : None (still uses Twisted ElGamal)")
        elif ext_type == 6 and ext_len == 1:  # DefaultAccountState
            if payload[0] not in (1, 2):
                malformed = True
            st = {1: "Initialized", 2: "Frozen"}.get(payload[0], f"INVALID({payload[0]})")
            print(f"      default_state       : {st}")
        elif ext_type == 9 and ext_len == 0:  # NonTransferable
            print("      non_transferable    : True (no authority)")
        elif ext_type == 10 and ext_len == 52:  # InterestBearingConfig
            show_auth("rate_authority", payload[0:32])
        elif ext_type == 12 and ext_len == 32:  # PermanentDelegate
            show_auth("delegate", payload[0:32])
        elif ext_type == 14 and ext_len == 64:  # TransferHook
            show_auth("hook_authority", payload[0:32])
            prog = payload[32:64]
            print(f"      hook_program_id     : {b58encode(prog) if is_nonzero(prog) else 'None'}")
        elif ext_type == 16 and ext_len == 129:  # ConfidentialTransferFeeConfig
            show_auth("authority", payload[0:32])
            w_elg = payload[32:64]
            if is_nonzero(w_elg):
                w_b58 = b58encode(w_elg)
                hndl_exposed = True
                hndl_keys.append(f"withdraw_elgamal={w_b58}")
                print(f"      elgamal_withdraw_pk : {w_b58} [HNDL Curve25519/Ristretto255]")
            else:
                print("      elgamal_withdraw_pk : None")
            check_bool("harvest_to_mint", payload[64])
        elif ext_type in (18, 20, 22) and ext_len == 64:  # Metadata/Group/GroupMember Pointer
            show_auth("authority", payload[0:32])
            target = payload[32:64]
            print(f"      pointer_address     : {b58encode(target) if is_nonzero(target) else 'None'}")
        elif ext_type == 19 and ext_len >= 64:  # TokenMetadata
            show_auth("update_authority", payload[0:32])
            print(f"      mint                : {b58encode(payload[32:64])}")
        elif ext_type == 21 and ext_len == 80:  # TokenGroup
            show_auth("update_authority", payload[0:32])
        elif ext_type == 23 and ext_len == 72:  # TokenGroupMember
            print("      group_member        : (no authority)")
        elif ext_type == 24 and ext_len == 196:  # ConfidentialMintBurn
            hndl_exposed = True
            s_elg = payload[100:132]
            if is_nonzero(s_elg):
                s_b58 = b58encode(s_elg)
                hndl_keys.append(f"supply_elgamal={s_b58}")
                print(f"      elgamal_supply_pk   : {s_b58} [HNDL Curve25519/Ristretto255]")
        elif ext_type == 25 and ext_len == 56:  # ScaledUiAmountConfig
            show_auth("authority", payload[0:32])
        elif ext_type == 26 and ext_len == 33:  # PausableConfig
            show_auth("authority", payload[0:32])
            check_bool("paused", payload[32])
        elif ext_type == 28 and ext_len == 32:  # PermissionedBurn
            show_auth("burn_authority", payload[0:32])
        else:
            malformed = True
            print(f"      [UNPARSED / UNEXPECTED SIZE: id={ext_type}, len={ext_len}]")

    print("--- Summary ---")
    print(
        f"Extensions    : {ext_count} TLV extension(s), "
        f"{auth_count} active extension authorit{'y' if auth_count == 1 else 'ies'}"
    )
    if pad_bytes:
        pad_note = (
            " (includes MULTISIG_SIZE 355->357 guard pad)"
            if len(data) == 357 and pad_bytes == 2
            else ""
        )
        print(f"Zero Padding  : {pad_bytes} trailing zero byte(s){pad_note}")
    print(f"TLV Malformed : {malformed}")
    print(
        f"HNDL Exposed  : {hndl_exposed}"
        f"{' (' + ', '.join(hndl_keys) + ')' if hndl_keys else ''}"
    )
    return data


def cmd_spl_gov(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 33:
        sys.exit(f"Expected >= 33 bytes for SPL Governance account, got {len(data)}")
    acc_type = data[0]
    acc_name = SPL_GOV_ACCOUNT_TYPES.get(acc_type, f"Unknown({acc_type})")
    print(f"=== SPL Governance / Realms ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    print(f"Account Type  : {acc_type} ({acc_name})")
    if acc_type in SPL_GOV_REALM_TYPES:
        community_mint = data[1:33]
        print(f"Community Mint: {b58encode(community_mint)} | {key_tag(community_mint)}")
    elif acc_type in SPL_GOV_GOVERNANCE_TYPES:
        if len(data) < 65:
            sys.exit(f"Truncated {acc_name} account: expected >= 65 bytes, got {len(data)}")
        realm = data[1:33]
        governed = data[33:65]
        print(f"Realm         : {b58encode(realm)} | {key_tag(realm)}")
        print(f"Governed Acct : {b58encode(governed)} | {key_tag(governed)}")
        if len(data) >= 69:
            reserved_u32, = struct.unpack_from("<I", data, 65)
            print(f"Field @65 u32 : {reserved_u32}")
    elif acc_type in (2, 17):  # TokenOwnerRecordV1 / V2
        if len(data) >= 97:
            print(f"Realm         : {b58encode(data[1:33])} | {key_tag(data[1:33])}")
            print(f"Governing Mint: {b58encode(data[33:65])} | {key_tag(data[33:65])}")
            print(f"Token Owner   : {b58encode(data[65:97])} | {key_tag(data[65:97])}")
    elif acc_type == 11:  # RealmConfig
        print(f"Realm         : {b58encode(data[1:33])} | {key_tag(data[1:33])}")
    elif acc_type in (5, 14):  # ProposalV1 / V2
        if len(data) >= 65:
            print(f"Governance    : {b58encode(data[1:33])} | {key_tag(data[1:33])}")
            print(f"Governing Mint: {b58encode(data[33:65])} | {key_tag(data[33:65])}")
    elif acc_type == 0:
        print("Status        : Uninitialized SPL Governance account")
    else:
        print(f"First Pubkey  : {b58encode(data[1:33])} | {key_tag(data[1:33])} (non-Governance subtype; @33..65 layout differs)")
    return data


def cmd_lz_oft(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 154:
        sys.exit(f"Expected >= 154 bytes for LayerZero v2 OFTStore, got {len(data)}")
    disc = data[:8]
    exp_disc = anchor_disc("OFTStore")
    oft_type = data[8]
    if oft_type not in (0, 1):
        sys.exit(f"Invalid OFTType enum value: {oft_type} (expected 0=Native or 1=Adapter)")
    ld2sd, = struct.unpack_from("<Q", data, 9)
    token_mint = data[17:49]
    token_escrow = data[49:81]
    endpoint_prog = data[81:113]
    bump = data[113]
    tvl_ld, = struct.unpack_from("<Q", data, 114)
    admin = data[122:154]

    print(f"=== LayerZero v2 OFTStore ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    print(f"Discriminator : {disc.hex()} ({'OK' if disc == exp_disc else 'MISMATCH!'})")
    print(
        f"oft_type      : {oft_type} ({'Native' if oft_type == 0 else 'Adapter'}) | "
        f"ld2sd={ld2sd} | bump={bump}"
    )
    print(f"token_mint    : {b58encode(token_mint)}")
    print(f"token_escrow  : {b58encode(token_escrow)} | {key_tag(token_escrow)}")
    print(f"endpoint_prog : {b58encode(endpoint_prog)}")
    print(f"tvl_ld        : {tvl_ld:,}")
    print(f"admin         : {b58encode(admin)} | {key_tag(admin)}")
    if len(data) > 154:
        print(f"Extended bytes: {len(data) - 154} additional byte(s) after core 154-byte prefix")
    return data


def detect_elf_crypto(elf: bytes) -> list[str]:
    """
    Matches verified `anza-xyz/agave` syscalls and `solana-sdk-ids` precompiles.
    Separates generic `curve25519_ops` from `zk_elgamal` proof program IDs.
    """
    if len(elf) < 4 or elf[:4] != b"\x7fELF":
        return []
    found = []
    if (
        b"sol_secp256k1_recover" in elf
        or b58decode("KeccakSecp256k11111111111111111111111111111") in elf
    ):
        found.append("secp256k1_recover")
    if b58decode("Secp256r1SigVerify1111111111111111111111111") in elf:
        found.append("secp256r1_verify")
    if b"sol_alt_bn128_group_op" in elf or b"sol_alt_bn128_compression" in elf:
        found.append("alt_bn128")
    if any(
        sym in elf
        for sym in (
            b"sol_curve_group_op",
            b"sol_curve_multiscalar_mul",
            b"sol_curve_validate_point",
            b"sol_curve_decompress",
            b"sol_curve_pairing_map",
        )
    ):
        found.append("curve25519_ops")
    if (
        b58decode("ZkE1Gama1Proof11111111111111111111111111111") in elf
        or b58decode("ZkTokenProof1111111111111111111111111111111") in elf
    ):
        found.append("zk_elgamal")
    if b"sol_big_mod_exp" in elf:
        found.append("big_mod_exp")
    if b58decode("Ed25519SigVerify111111111111111111111111111") in elf:
        found.append("ed25519_verify")
    return found


def cmd_bpf(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 4:
        sys.exit(f"Expected >= 4 bytes for BPFLoaderUpgradeable account, got {len(data)}")
    tag, = struct.unpack_from("<I", data, 0)
    print(f"=== BPFLoaderUpgradeable ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    if tag == 1:
        if len(data) < 5:
            sys.exit(f"Truncated Buffer (tag=1) account: expected >= 5 bytes, got {len(data)}")
        has_auth = data[4]
        if has_auth not in (0, 1):
            sys.exit(f"Invalid Buffer authority Option tag: {has_auth} (expected 0 or 1)")
        if has_auth == 1 and len(data) < 37:
            sys.exit(f"Truncated Buffer authority pubkey: has_auth=1 requires >= 37 bytes, got {len(data)}")
        print("Account Type  : Buffer (tag=1)")
        if has_auth == 1:
            auth = data[5:37]
            print(f"Buffer Auth   : {b58encode(auth)} | {key_tag(auth)}")
        else:
            print("Buffer Auth   : None (IMMUTABLE)")
        if len(data) >= 41:
            elf = data[37:]
            print(f"ELF Bytes     : {len(elf):,} (SHA-256: {hashlib.sha256(elf).hexdigest()})")
            print(f"ELF Magic     : {elf[:4]!r}")
            prims = detect_elf_crypto(elf)
            print(f"Runtime Crypto: {', '.join(prims) if prims else 'None detected'}")
    elif tag == 2:
        if len(data) < 36:
            sys.exit(f"Truncated Program (tag=2) account: expected >= 36 bytes, got {len(data)}")
        pd = data[4:36]
        print("Account Type  : Program (tag=2)")
        print(f"ProgramData   : {b58encode(pd)} | {key_tag(pd)}")
    elif tag == 3:
        if len(data) < 13:
            sys.exit(f"Truncated ProgramData (tag=3) account: expected >= 13 bytes, got {len(data)}")
        slot, has_auth = struct.unpack_from("<QB", data, 4)
        if has_auth not in (0, 1):
            sys.exit(f"Invalid ProgramData authority Option tag: {has_auth} (expected 0 or 1)")
        if has_auth == 1 and len(data) < 45:
            sys.exit(f"Truncated ProgramData authority pubkey: has_auth=1 requires >= 45 bytes, got {len(data)}")
        print("Account Type  : ProgramData (tag=3)")
        print(f"Last Deploy   : slot {slot:,}")
        if has_auth == 1:
            auth = data[13:45]
            print(f"Upgrade Auth  : {b58encode(auth)} | {key_tag(auth)}")
        else:
            print("Upgrade Auth  : None (IMMUTABLE)")
        if len(data) >= 49:
            elf = data[45:]
            print(f"ELF Bytes     : {len(elf):,} (SHA-256: {hashlib.sha256(elf).hexdigest()})")
            print(f"ELF Magic     : {elf[:4]!r}")
            prims = detect_elf_crypto(elf)
            print(f"Runtime Crypto: {', '.join(prims) if prims else 'None detected'}")
    else:
        print(f"Unknown/Other state tag={tag}")
    return data


def cmd_pump_global(args) -> bytes:
    data = load_raw(args.raw, args.fmt)
    if len(data) < 113:
        sys.exit(f"Expected >= 113 bytes for Pump.fun Global PDA, got {len(data)}")
    disc = data[:8]
    exp_disc = anchor_disc("Global")
    init_raw = data[8]
    if init_raw not in (0, 1):
        sys.exit(f"Non-canonical initialized bool: {init_raw} (expected 0 or 1)")

    print(f"=== Pump.fun Global PDA ({len(data)} bytes) ===")
    print_artifact_header(data, args.slot)
    print(f"Discriminator : {disc.hex()} ({'OK' if disc == exp_disc else 'MISMATCH!'})")

    authority = data[9:41]
    fee_recip = data[41:73]
    iv_tok, iv_sol, ir_tok, tot_sup, fee_bps = struct.unpack_from("<QQQQQ", data, 73)

    print(f"initialized   : {bool(init_raw)} (raw={init_raw})")
    print(f"authority     : {b58encode(authority)} | {key_tag(authority)}")
    print(f"fee_recipient : {b58encode(fee_recip)} | {key_tag(fee_recip)}")
    print(f"fee_bps       : {fee_bps} ({fee_bps / 100:.2f}%)")
    print(f"init_v_sol    : {iv_sol / 1e9:.2f} SOL | init_v_tok={iv_tok:,} | init_r_tok={ir_tok:,} | tot_sup={tot_sup:,}")
    if len(data) >= 145:
        withdraw_auth = data[113:145]
        print(f"withdraw_auth : {b58encode(withdraw_auth)} | {key_tag(withdraw_auth)}")
    if len(data) >= 418:
        set_creator = data[386:418]
        print(f"set_creator   : {b58encode(set_creator)} | {key_tag(set_creator)}")
    if len(data) >= 450:
        admin_set_creator = data[418:450]
        print(f"adm_set_creat : {b58encode(admin_set_creator)} | {key_tag(admin_set_creator)}")
    if len(data) >= 1086:
        holder_reward = data[1054:1086]
        print(f"holder_reward : {b58encode(holder_reward)} | {key_tag(holder_reward)}")
    return data


def add_raw_args(p: argparse.ArgumentParser, with_trailing: bool = False) -> None:
    p.add_argument("raw", help="Base64/Hex string, @file.txt, or '-' for stdin")
    p.add_argument("--fmt", choices=["auto", "b64", "hex"], default="auto")
    p.add_argument("--slot", type=int, default=None, help="Optional Solana slot to pin in output & metadata")
    p.add_argument("--out-meta", default=None, help="Write reproducible audit JSON metadata to this path")
    if with_trailing:
        p.add_argument(
            "--full-trailing",
            action="store_true",
            help="Print complete trailing realloc hex instead of 64-byte preview",
        )


def main():
    ap = argparse.ArgumentParser(description="Offline Solana crypto/account decoder")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_curve = sub.add_parser("curve", help="Check if Base58 pubkeys are on Ed25519 curve")
    p_curve.add_argument("addresses", nargs="+")
    p_curve.set_defaults(func=cmd_curve)

    p_pda = sub.add_parser("pda", help="Offline findProgramAddress (seeds: str:, pk:, u8:, u32:, hex:)")
    p_pda.add_argument("program_id")
    p_pda.add_argument("seeds", nargs="+")
    p_pda.set_defaults(func=cmd_pda)

    for name, fn, help_txt, with_trailing in [
        ("spl-ms", cmd_spl_ms, "Decode 355-byte SPL / Token-2022 Multisig", False),
        ("squads-v4", cmd_squads_v4, "Decode Squads v4 Multisig (Orca, Kamino, Pump.fun, Raydium)", True),
        ("token-2022", cmd_token_2022, "Decode SPL / Token-2022 Mint header + TLV extensions & HNDL ElGamal keys", False),
        ("spl-gov", cmd_spl_gov, "Decode SPL Governance (Realms) account header", False),
        ("lz-oft", cmd_lz_oft, "Decode LayerZero v2 OFTStore cross-chain adapter PDA", False),
        ("bpf", cmd_bpf, "Decode BPFLoaderUpgradeable Program / ProgramData / Buffer + ELF syscalls", False),
        ("pump-global", cmd_pump_global, "Decode Pump.fun Global PDA internal authorities", False),
    ]:
        p = sub.add_parser(name, help=help_txt)
        add_raw_args(p, with_trailing=with_trailing)
        p.set_defaults(func=fn)

    p_sq3 = sub.add_parser("squads-v3", help="Decode Squads v3 or Squads Mesh (SMPLVC8...) Ms account")
    add_raw_args(p_sq3, with_trailing=True)
    p_sq3.add_argument(
        "--program-id",
        default=SQUADS_V3_ID,
        help=f"Squads v3/Mesh program ID (default: {SQUADS_V3_ID})",
    )
    p_sq3.add_argument(
        "--mesh",
        action="store_true",
        help=f"Decode as Squads Mesh / Pyth Mesh ({SQUADS_MESH_ID}, includes external_authority)",
    )
    p_sq3.add_argument(
        "--legacy",
        action="store_true",
        help=f"Alias for --mesh ({SQUADS_MESH_ID})",
    )
    p_sq3.set_defaults(func=cmd_squads_v3)

    p_coral = sub.add_parser("coral-ms", help="Decode Coral / Serum Anchor Multisig (e.g. Marinade)")
    add_raw_args(p_coral, with_trailing=True)
    p_coral.add_argument(
        "--program-id",
        default=CORAL_MS_ID,
        help=f"Coral Multisig program ID (default: {CORAL_MS_ID})",
    )
    p_coral.add_argument(
        "--multisig-addr",
        default=None,
        help="Optional Base58 address of this multisig account to derive its Signer PDA offline",
    )
    p_coral.set_defaults(func=cmd_coral_ms)

    args = ap.parse_args()
    out_meta = getattr(args, "out_meta", None)
    try:
        if out_meta:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                raw_bytes = args.func(args)
            rendered = buf.getvalue()
            sys.stdout.write(rendered)
            meta = {
                "command": args.cmd,
                "sha256": hashlib.sha256(raw_bytes).hexdigest() if raw_bytes is not None else None,
                "byte_length": len(raw_bytes) if raw_bytes is not None else None,
                "slot": getattr(args, "slot", None),
                "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "output": rendered,
            }
            with open(out_meta, "w", encoding="utf-8") as mf:
                json.dump(meta, mf, indent=2)
        else:
            args.func(args)
    except ValueError as exc:
        sys.exit(f"Error: {exc}")


if __name__ == "__main__":
    main()

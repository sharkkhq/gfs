#!/usr/bin/env python3
"""Ruby Storage Shim Conformance & Manifest Verification Suite (`shim_verify.py`).

Validates:
  1. Strict schema, static magic matching, least-privilege resource caps, and `noexec`
     enforcement for all `.shim/shim.toml` bundles under `user/gfs/shim/examples/`
     (plus negative tests proving invalid/insecure manifests are rejected).
  2. Full Lua 5.5 / Kahlua conformance testing of `user/gfs/shim/shim.lua` and
     `user/gfs/shim/examples/tar.shim/main.lua` against real generated POSIX ustar,
     GNU LongName, and PAX `.tar` archives — including path-escape torture (`../evil`,
     `/etc/passwd`), symlink handling, truncated long-name listing +
     `READ_DIRECTORY_ENTRY_NAME`, registered slabs, monotonic `DERIVE_ROOT` confinement,
     capability-tier honesty, corrupt-archive rejection, and Tier-1 mutator + 128-bit
     `forbidden_ascii_mask` verification.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SHIM_DIR = REPO_ROOT / "user" / "gfs" / "shim"
EXAMPLES_DIR = SHIM_DIR / "examples"

VALID_RUNTIMES = {"kahlua", "native"}
VALID_SOURCE_KINDS = {"file", "block_volume", "device"}
VALID_RIGHTS = {"read", "write", "inspect", "enumerate", "flush"}
UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
HEX_BYTE_RE = re.compile(r"^0[xX][0-9A-Fa-f]{2}$")
HEX_WORD_RE = re.compile(r"^0[xX][0-9A-Fa-f]{4}$")
SIZE_RE = re.compile(r"^(\d+)([KMG]?)$")
FORMAT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
IDENTIFIER_RE = re.compile(r"^[a-z0-9]+(\.[a-z0-9_-]+)+$")

MAX_SHIM_MEMORY_BYTES = 256 * 1024 * 1024  # 256 MiB ceiling for sandboxed shims
MAX_SHIM_DMA_BYTES = 64 * 1024 * 1024      # 64 MiB DMA ceiling


def parse_size_bytes(spec: Any, field_name: str, errors: list[str]) -> int | None:
    if not isinstance(spec, str):
        errors.append(f"{field_name}: must be a size string like '16M' or '0'")
        return None
    match = SIZE_RE.match(spec)
    if not match:
        errors.append(f"{field_name}: invalid size literal {spec!r}")
        return None
    value = int(match.group(1))
    suffix = match.group(2)
    mult = {"": 1, "K": 1024, "M": 1024 * 1024, "G": 1024 * 1024 * 1024}[suffix]
    return value * mult


def validate_manifest_data(data: dict[str, Any], bundle_dir: Path | None = None) -> list[str]:
    """Validate a parsed `shim.toml` dictionary against Ruby's zero-trust shim schema."""
    errors: list[str] = []

    shim_sec = data.get("shim")
    match_sec = data.get("match")
    sandbox_sec = data.get("sandbox")

    if not isinstance(shim_sec, dict):
        errors.append("missing required [shim] table")
        return errors
    if not isinstance(match_sec, dict):
        errors.append("missing required [match] table")
        return errors
    if not isinstance(sandbox_sec, dict):
        errors.append("missing required [sandbox] table")
        return errors

    # ---- [shim] validation ----
    for req_str in ("name", "identifier", "summary", "format_name", "runtime", "entry", "source_kind"):
        val = shim_sec.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"[shim].{req_str}: must be a non-empty string")

    identifier = shim_sec.get("identifier", "")
    if isinstance(identifier, str) and not IDENTIFIER_RE.match(identifier):
        errors.append(f"[shim].identifier: invalid reverse-domain identifier {identifier!r}")

    format_name = shim_sec.get("format_name", "")
    if isinstance(format_name, str) and not FORMAT_NAME_RE.match(format_name):
        errors.append(f"[shim].format_name: invalid format name {format_name!r}")

    runtime = shim_sec.get("runtime")
    if runtime not in VALID_RUNTIMES:
        errors.append(f"[shim].runtime: must be one of {sorted(VALID_RUNTIMES)}, got {runtime!r}")

    entry = shim_sec.get("entry", "")
    if runtime == "kahlua" and isinstance(entry, str) and not entry.endswith(".lua"):
        errors.append(f"[shim].entry: kahlua shim entry must end with '.lua', got {entry!r}")
    if runtime == "native" and isinstance(entry, str) and not entry.endswith(".exe"):
        errors.append(f"[shim].entry: native shim entry must end with '.exe', got {entry!r}")
    if bundle_dir is not None and runtime == "kahlua" and isinstance(entry, str):
        if not (bundle_dir / entry).is_file():
            errors.append(f"[shim].entry: kahlua entry file {entry!r} does not exist in {bundle_dir}")

    proto_ver = shim_sec.get("protocol_version")
    if not isinstance(proto_ver, int) or isinstance(proto_ver, bool) or proto_ver != 1:
        errors.append(f"[shim].protocol_version: must be integer 1, got {proto_ver!r}")

    profile_tier = shim_sec.get("profile_tier")
    if not isinstance(profile_tier, int) or isinstance(profile_tier, bool) or profile_tier not in (0, 1, 2, 3):
        errors.append(f"[shim].profile_tier: must be integer 0..3, got {profile_tier!r}")

    source_kind = shim_sec.get("source_kind")
    if source_kind not in VALID_SOURCE_KINDS:
        errors.append(f"[shim].source_kind: must be one of {sorted(VALID_SOURCE_KINDS)}, got {source_kind!r}")

    # ---- [match] static probe validation ----
    magic_rules = match_sec.get("magic", [])
    if magic_rules is not None:
        if not isinstance(magic_rules, list):
            errors.append("[match].magic: must be an array of tables ([[match.magic]])")
        else:
            for idx, rule in enumerate(magic_rules):
                if not isinstance(rule, dict):
                    errors.append(f"[[match.magic]][{idx}]: must be a table")
                    continue
                offset = rule.get("offset")
                if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
                    errors.append(f"[[match.magic]][{idx}].offset: must be integer >= 0")
                has_hex = "hex" in rule
                has_ascii = "ascii" in rule
                if has_hex == has_ascii:
                    errors.append(f"[[match.magic]][{idx}]: must specify exactly one of 'hex' or 'ascii'")
                elif has_hex:
                    hv = rule["hex"]
                    if not isinstance(hv, str) or len(hv) == 0 or len(hv) % 2 != 0:
                        errors.append(f"[[match.magic]][{idx}].hex: must be non-empty even-length hex string")
                    else:
                        try:
                            bytes.fromhex(hv)
                        except ValueError:
                            errors.append(f"[[match.magic]][{idx}].hex: invalid hex literal {hv!r}")
                elif has_ascii:
                    av = rule["ascii"]
                    if not isinstance(av, str) or len(av) == 0:
                        errors.append(f"[[match.magic]][{idx}].ascii: must be non-empty ASCII string")
                    else:
                        try:
                            av.encode("ascii")
                        except UnicodeEncodeError:
                            errors.append(f"[[match.magic]][{idx}].ascii: contains non-ASCII bytes")

    if source_kind == "block_volume":
        gpt_guids = match_sec.get("gpt_type_guids", [])
        mbr_types = match_sec.get("mbr_partition_types", [])
        if not gpt_guids and not mbr_types:
            errors.append("block_volume shim must declare gpt_type_guids and/or mbr_partition_types")
        for guid in gpt_guids:
            if not isinstance(guid, str) or not UUID_RE.match(guid):
                errors.append(f"[match].gpt_type_guids: invalid GUID {guid!r}")
        for mtype in mbr_types:
            if not isinstance(mtype, str) or not HEX_BYTE_RE.match(mtype):
                errors.append(f"[match].mbr_partition_types: invalid MBR type {mtype!r}")
        if not magic_rules:
            errors.append("block_volume shim must declare at least one static [[match.magic]] rule before spawning parser")

    elif source_kind == "file":
        exts = match_sec.get("file_extensions", [])
        if not exts and not magic_rules:
            errors.append("file shim must declare file_extensions and/or [[match.magic]]")
        for ext in exts:
            if not isinstance(ext, str) or not ext.startswith(".") or len(ext) < 2:
                errors.append(f"[match].file_extensions: invalid extension {ext!r}")

    elif source_kind == "device":
        virtio_type = match_sec.get("virtio_device_type")
        pci_vendor = match_sec.get("pci_vendor_id")
        pci_devs = match_sec.get("pci_device_ids", [])
        if virtio_type is None and not pci_devs:
            errors.append("device shim must declare virtio_device_type and/or pci_device_ids")
        if virtio_type is not None and (not isinstance(virtio_type, int) or isinstance(virtio_type, bool) or virtio_type <= 0):
            errors.append(f"[match].virtio_device_type: must be positive integer, got {virtio_type!r}")
        if pci_vendor is not None and (not isinstance(pci_vendor, str) or not HEX_WORD_RE.match(pci_vendor)):
            errors.append(f"[match].pci_vendor_id: invalid 16-bit hex vendor ID {pci_vendor!r}")
        for dev_id in pci_devs:
            if not isinstance(dev_id, str) or not HEX_WORD_RE.match(dev_id):
                errors.append(f"[match].pci_device_ids: invalid 16-bit hex device ID {dev_id!r}")

    # ---- [sandbox] least-privilege resource & rights validation ----
    mem_bytes = parse_size_bytes(sandbox_sec.get("memory"), "[sandbox].memory", errors)
    if mem_bytes is not None:
        if mem_bytes <= 0 or mem_bytes > MAX_SHIM_MEMORY_BYTES:
            errors.append(f"[sandbox].memory: {mem_bytes} bytes outside allowed range (1..{MAX_SHIM_MEMORY_BYTES})")

    dma_bytes = parse_size_bytes(sandbox_sec.get("dma"), "[sandbox].dma", errors)
    if dma_bytes is not None:
        if dma_bytes < 0 or dma_bytes > MAX_SHIM_DMA_BYTES:
            errors.append(f"[sandbox].dma: {dma_bytes} bytes outside allowed range (0..{MAX_SHIM_DMA_BYTES})")
        if source_kind == "file" and dma_bytes != 0:
            errors.append("[sandbox].dma: file-backed archive shim must set dma = '0'")

    timeout_ms = sandbox_sec.get("probe_timeout_ms")
    if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) or not (1 <= timeout_ms <= 5000):
        errors.append(f"[sandbox].probe_timeout_ms: must be integer in 1..5000, got {timeout_ms!r}")

    noexec = sandbox_sec.get("noexec")
    if not isinstance(noexec, bool):
        errors.append("[sandbox].noexec: must be boolean")
    elif source_kind in ("block_volume", "file") and not noexec:
        errors.append(f"[sandbox].noexec: {source_kind} shim MUST enforce noexec = true (strip RIGHT_EXEC)")

    rights = sandbox_sec.get("default_rights")
    if not isinstance(rights, list) or len(rights) == 0:
        errors.append("[sandbox].default_rights: must be a non-empty list of right names")
    else:
        for r in rights:
            if r == "exec":
                errors.append("[sandbox].default_rights: shims must never request ambient 'exec' right")
            elif r not in VALID_RIGHTS:
                errors.append(f"[sandbox].default_rights: unknown right {r!r}")
        if profile_tier == 0 and "write" in rights:
            errors.append("[sandbox].default_rights: Tier-0 read-only shim must not request 'write'")

    return errors


def verify_all_example_manifests() -> None:
    bundles = sorted(p for p in EXAMPLES_DIR.iterdir() if p.is_dir() and p.name.endswith(".shim"))
    expected = {"fat32.shim", "tar.shim", "virtiofs.shim"}
    found = {b.name for b in bundles}
    missing = expected - found
    if missing:
        raise AssertionError(f"Missing required reference shim bundles: {sorted(missing)}")

    for bundle in bundles:
        manifest_path = bundle / "shim.toml"
        if not manifest_path.is_file():
            raise AssertionError(f"Missing shim.toml in {bundle}")
        with manifest_path.open("rb") as fp:
            parsed = tomllib.load(fp)
        errors = validate_manifest_data(parsed, bundle_dir=bundle)
        if errors:
            raise AssertionError(f"Manifest validation failed for {manifest_path}:\n  - " + "\n  - ".join(errors))

        # Extra cross-checks for fat32.shim required static magic rules
        if bundle.name == "fat32.shim":
            magics = parsed["match"]["magic"]
            has_55aa = any(m.get("offset") == 510 and m.get("hex", "").upper() == "55AA" for m in magics)
            has_fat32 = any(m.get("offset") == 82 and m.get("ascii") == "FAT32   " for m in magics)
            if not (has_55aa and has_fat32):
                raise AssertionError("fat32.shim must declare static magic offset 510=55AA and offset 82='FAT32   '")
            if parsed["sandbox"]["memory"] != "16M" or parsed["sandbox"]["dma"] != "4M":
                raise AssertionError("fat32.shim must declare memory='16M' and dma='4M'")

    # Negative self-checks proving the manifest validator actually catches security violations!
    with (EXAMPLES_DIR / "fat32.shim" / "shim.toml").open("rb") as fp:
        base_fat32 = tomllib.load(fp)

    bad_noexec = tomllib.loads((EXAMPLES_DIR / "fat32.shim" / "shim.toml").read_text().replace("noexec = true", "noexec = false"))
    assert validate_manifest_data(bad_noexec), "Validator failed to reject block_volume shim with noexec = false"

    bad_magic = {**base_fat32, "match": {**base_fat32["match"], "magic": []}}
    assert validate_manifest_data(bad_magic), "Validator failed to reject block_volume shim with empty static magic"

    bad_exec = {**base_fat32, "sandbox": {**base_fat32["sandbox"], "default_rights": ["read", "exec"]}}
    assert validate_manifest_data(bad_exec), "Validator failed to reject default_rights containing 'exec'"

    bad_mem = {**base_fat32, "sandbox": {**base_fat32["sandbox"], "memory": "4G"}}
    assert validate_manifest_data(bad_mem), "Validator failed to reject excessive memory='4G'"

    print(f"[SHIM VERIFY] PASS: Validated {len(bundles)} .shim/shim.toml manifests ({', '.join(sorted(found))}) + 4 negative security checks")


def make_ustar_header(
    name: bytes,
    size: int = 0,
    typeflag: bytes = b"0",
    linkname: bytes = b"",
    mtime: int = 1700000000,
    prefix: bytes = b"",
    corrupt_checksum: bool = False,
) -> bytes:
    """Build a raw 512-byte POSIX ustar header (allows crafting path-escape torture entries)."""
    buf = bytearray(512)
    buf[0 : len(name)] = name[:100]
    buf[100:108] = b"0000644\0"
    buf[108:116] = b"0000000\0"
    buf[116:124] = b"0000000\0"
    buf[124:136] = f"{size:011o}\0".encode("ascii")
    buf[136:148] = f"{mtime:011o}\0".encode("ascii")
    buf[148:156] = b"        "
    buf[156:157] = typeflag
    buf[157 : 157 + len(linkname)] = linkname[:100]
    buf[257:263] = b"ustar\0"
    buf[263:265] = b"00"
    buf[345 : 345 + len(prefix)] = prefix[:155]
    chksum = sum(buf)
    if corrupt_checksum:
        chksum ^= 0x55
    buf[148:156] = f"{chksum:06o}\0 ".encode("ascii")
    return bytes(buf)


def pad_512(data: bytes) -> bytes:
    rem = len(data) % 512
    return data if rem == 0 else data + b"\0" * (512 - rem)


def build_tar_member(
    name: bytes,
    payload: bytes = b"",
    typeflag: bytes = b"0",
    linkname: bytes = b"",
    prefix: bytes = b"",
    corrupt_checksum: bool = False,
) -> bytes:
    hdr = make_ustar_header(
        name=name,
        size=len(payload),
        typeflag=typeflag,
        linkname=linkname,
        prefix=prefix,
        corrupt_checksum=corrupt_checksum,
    )
    return hdr + pad_512(payload)


def build_gnu_longname_member(long_path: bytes, payload: bytes) -> bytes:
    name_payload = long_path + b"\0"
    out = build_tar_member(b"././@LongLink", payload=name_payload, typeflag=b"L")
    out += build_tar_member(long_path[:99], payload=payload, typeflag=b"0")
    return out


def build_pax_longname_member(long_path: bytes, payload: bytes) -> bytes:
    # PAX record format: "<len> path=<value>\n"
    suffix = b" path=" + long_path + b"\n"
    rec_len = len(suffix) + len(str(len(suffix)))
    while len(str(rec_len)) + len(suffix) != rec_len:
        rec_len = len(str(rec_len)) + len(suffix)
    pax_record = f"{rec_len}".encode("ascii") + suffix
    out = build_tar_member(b"PaxHeaders.0/long", payload=pax_record, typeflag=b"x")
    out += build_tar_member(b"pax_fallback.txt", payload=payload, typeflag=b"0")
    return out


def build_conformance_archives(tmp_dir: Path) -> tuple[Path, Path, str, str]:
    gnu_long_name = "long_gnu_" + ("a" * 160) + ".txt"
    pax_long_name = "long_pax_" + ("b" * 220) + ".txt"
    all_256_bytes = bytes(range(256))

    archive = bytearray()
    # Benign root dot entry (common in real `tar -cf archive.tar .`)
    archive += build_tar_member(b"./", typeflag=b"5")
    # Normal files & nested directory tree
    archive += build_tar_member(b"hello.txt", payload=b"Hello from Ruby ustar shim!\n")
    archive += build_tar_member(b"docs/", typeflag=b"5")
    archive += build_tar_member(b"docs/guide/", typeflag=b"5")
    archive += build_tar_member(b"docs/guide/intro.txt", payload=b"Ruby OS zero-VFS storage protocol v1")
    archive += build_tar_member(b"binary.bin", payload=all_256_bytes)
    archive += build_tar_member(b"empty.bin", payload=b"")
    # Symbolic links
    archive += build_tar_member(b"latest", typeflag=b"2", linkname=b"docs/guide/intro.txt")
    archive += build_tar_member(b"docs/back_link", typeflag=b"2", linkname=b"../hello.txt")
    # Arbitrary-length names (GNU LongName > 150B and PAX > 220B)
    archive += build_gnu_longname_member(gnu_long_name.encode("utf-8"), b"GNU-LONG-PAYLOAD")
    archive += build_pax_longname_member(pax_long_name.encode("utf-8"), b"PAX-LONG-PAYLOAD")
    # Path-escape torture entries (all 4 MUST be rejected safely!)
    archive += build_tar_member(b"../evil_escape.txt", payload=b"ESCAPED!")
    archive += build_tar_member(b"docs/../../etc/shadow", payload=b"ESCAPED!")
    archive += build_tar_member(b"/etc/passwd", payload=b"ESCAPED!")
    archive += build_tar_member(b"sub/./../../escape2.txt", payload=b"ESCAPED!")
    # Two 512-byte zero EOF blocks
    archive += b"\0" * 1024

    good_tar = tmp_dir / "conformance_torture.tar"
    good_tar.write_bytes(bytes(archive))

    corrupt_tar = tmp_dir / "corrupt_checksum.tar"
    corrupt_bytes = build_tar_member(b"bad.txt", payload=b"corrupt", corrupt_checksum=True) + (b"\0" * 1024)
    corrupt_tar.write_bytes(corrupt_bytes)

    return good_tar, corrupt_tar, gnu_long_name, pax_long_name


def find_lua_binary() -> str:
    for candidate in ("lua5.5", "lua", "lua5.4"):
        found = shutil.which(candidate)
        if found:
            return found
    raise RuntimeError("No Lua 5.4/5.5 interpreter found on PATH to verify shim.lua and tar.shim")


def verify_lua_shims() -> None:
    lua_bin = find_lua_binary()
    os.makedirs("/tmp/opencode", exist_ok=True)
    with tempfile.TemporaryDirectory(dir="/tmp/opencode", prefix="shim_verify_") as tmp:
        tmp_dir = Path(tmp)
        good_tar, corrupt_tar, gnu_long_name, pax_long_name = build_conformance_archives(tmp_dir)

        harness = tmp_dir / "run_conformance.lua"
        harness.write_text(
            f"""
package.path = "{SHIM_DIR.as_posix()}/?.lua;" .. package.path
local shim = require("shim")
local tar_shim = dofile("{EXAMPLES_DIR.as_posix()}/tar.shim/main.lua")

local function read_file(path)
    local f = assert(io.open(path, "rb"))
    local data = f:read("a")
    f:close()
    return data
end

local good_bytes = read_file("{good_tar.as_posix()}")
local corrupt_bytes = read_file("{corrupt_tar.as_posix()}")
local gnu_long_name = "{gnu_long_name}"
local pax_long_name = "{pax_long_name}"

-- 1. Mount conformance + torture archive
local session, mount_status = tar_shim:mount(good_bytes)
assert(session ~= nil and mount_status == shim.STATUS_OK, "tar_shim mount failed")
assert(session.driver_state.rejected_unsafe_entries == 4,
    "Expected 4 rejected path-escape entries, got " .. tostring(session.driver_state.rejected_unsafe_entries))

-- 2. VolumeInfo honesty check
local vol_rep = session:dispatch({{
    request_id = 1,
    operation = shim.OPERATION_GET_VOLUME_INFO,
}})
assert(vol_rep.status == shim.STATUS_OK)
assert(vol_rep.magic == "GSTOR001")
assert((vol_rep.flags & shim.MESSAGE_FLAG_REPLY) ~= 0)
assert(vol_rep.payload.protocol_version == 1)
assert(vol_rep.payload.profile_tier == 0)
assert(vol_rep.payload.format_name == "tar")
assert((vol_rep.payload.capabilities & shim.CAPABILITY_SYMBOLIC_LINKS_READ) ~= 0)
assert((vol_rep.payload.capabilities & shim.CAPABILITY_WRITABLE) == 0)
assert((vol_rep.payload.capabilities & shim.CAPABILITY_DURABLE_FLUSH) == 0)

-- 3. Path-escape torture on live OPEN_CHILD requests
for _, bad_name in ipairs({{"..", ".", "", "docs/guide", "bad\\0name", "/etc/passwd"}}) do
    local r = session:dispatch({{
        request_id = 2,
        object_id = 0,
        operation = shim.OPERATION_OPEN_CHILD,
        name = bad_name,
    }})
    assert(r.status == shim.STATUS_INVALID, "Expected STATUS_INVALID for bad name: " .. bad_name)
end
-- Ensure rejected archive members were never materialized in root or docs
assert(session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "evil_escape.txt" }}).status == shim.STATUS_NOT_FOUND)
assert(session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "etc" }}).status == shim.STATUS_NOT_FOUND)
assert(session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "sub" }}).status == shim.STATUS_NOT_FOUND)

-- 4. Nested directory traversal & reads (full, partial, past-EOF, binary 256B, empty)
local docs_rep = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "docs" }})
assert(docs_rep.status == shim.STATUS_OK)
local docs_id = docs_rep.payload.object_id

local guide_rep = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = docs_id, name = "guide" }})
assert(guide_rep.status == shim.STATUS_OK)
local guide_id = guide_rep.payload.object_id

local intro_rep = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = guide_id, name = "intro.txt" }})
assert(intro_rep.status == shim.STATUS_OK)
local intro_id = intro_rep.payload.object_id

local full_read = session:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = intro_id, file_offset = 0, byte_count = 1024 }})
assert(full_read.status == shim.STATUS_OK)
assert(full_read.payload.data == "Ruby OS zero-VFS storage protocol v1")
assert(full_read.payload.end_of_file == true)

local slice_read = session:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = intro_id, file_offset = 8, byte_count = 8 }})
assert(slice_read.status == shim.STATUS_OK and slice_read.payload.data == "zero-VFS" and slice_read.payload.end_of_file == false)

local eof_read = session:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = intro_id, file_offset = 9999, byte_count = 16 }})
assert(eof_read.status == shim.STATUS_OK and eof_read.payload.data == "" and eof_read.payload.end_of_file == true)

local bin_open = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "binary.bin" }})
assert(bin_open.status == shim.STATUS_OK)
local bin_read = session:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = bin_open.payload.object_id, file_offset = 0, byte_count = 256 }})
assert(bin_read.status == shim.STATUS_OK and #bin_read.payload.data == 256)
for i = 0, 255 do
    assert(string.byte(bin_read.payload.data, i + 1) == i, "binary byte mismatch at " .. i)
end

local empty_open = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "empty.bin" }})
assert(empty_open.status == shim.STATUS_OK)
local empty_read = session:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = empty_open.payload.object_id, file_offset = 0, byte_count = 64 }})
assert(empty_read.status == shim.STATUS_OK and empty_read.payload.data == "" and empty_read.payload.end_of_file == true)

-- 5. Symbolic link handling (OBJECT_KIND_LINK + READ_SYMBOLIC_LINK)
local link_open = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "latest" }})
assert(link_open.status == shim.STATUS_OK)
local link_info = session:dispatch({{ operation = shim.OPERATION_GET_OBJECT_INFO, object_id = link_open.payload.object_id }})
assert(link_info.status == shim.STATUS_OK and link_info.payload.kind == shim.OBJECT_KIND_LINK)
local link_read = session:dispatch({{ operation = shim.OPERATION_READ_SYMBOLIC_LINK, object_id = link_open.payload.object_id }})
assert(link_read.status == shim.STATUS_OK and link_read.payload.target == "docs/guide/intro.txt")

-- 6. Arbitrary-length filenames (GNU LongName > 150B & PAX > 220B) + truncated listing + READ_DIRECTORY_ENTRY_NAME
local gnu_open = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = gnu_long_name }})
assert(gnu_open.status == shim.STATUS_OK)
local gnu_read = session:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = gnu_open.payload.object_id, file_offset = 0, byte_count = 64 }})
assert(gnu_read.payload.data == "GNU-LONG-PAYLOAD")

local pax_open = session:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = pax_long_name }})
assert(pax_open.status == shim.STATUS_OK)
local pax_read = session:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = pax_open.payload.object_id, file_offset = 0, byte_count = 64 }})
assert(pax_read.payload.data == "PAX-LONG-PAYLOAD")

local list_trunc = session:dispatch({{
    operation = shim.OPERATION_LIST_DIRECTORY,
    object_id = 0,
    max_inline_name_bytes = 32,
}})
assert(list_trunc.status == shim.STATUS_OK)
local saw_gnu_trunc, saw_pax_trunc = false, false
for _, e in ipairs(list_trunc.payload.entries) do
    if e.object_id == gnu_open.payload.object_id then
        assert((e.flags & shim.LIST_ENTRY_FLAG_NAME_TRUNCATED) ~= 0)
        assert(e.name_bytes == #gnu_long_name and e.inline_name_bytes == 32)
        local fetch = session:dispatch({{
            operation = shim.OPERATION_READ_DIRECTORY_ENTRY_NAME,
            object_id = 0,
            entry_cookie = e.entry_cookie,
            byte_offset = 0,
            byte_count = 1024,
        }})
        assert(fetch.status == shim.STATUS_OK and fetch.payload.name == gnu_long_name)
        saw_gnu_trunc = true
    elseif e.object_id == pax_open.payload.object_id then
        assert((e.flags & shim.LIST_ENTRY_FLAG_NAME_TRUNCATED) ~= 0)
        assert(e.name_bytes == #pax_long_name and e.inline_name_bytes == 32)
        local part1 = session:dispatch({{
            operation = shim.OPERATION_READ_DIRECTORY_ENTRY_NAME,
            object_id = 0,
            entry_cookie = e.entry_cookie,
            byte_offset = 0,
            byte_count = 100,
        }})
        local part2 = session:dispatch({{
            operation = shim.OPERATION_READ_DIRECTORY_ENTRY_NAME,
            object_id = 0,
            entry_cookie = e.entry_cookie,
            byte_offset = 100,
            byte_count = 500,
        }})
        assert(part1.status == shim.STATUS_OK and part2.status == shim.STATUS_OK)
        assert((part1.payload.name .. part2.payload.name) == pax_long_name)
        saw_pax_trunc = true
    end
end
assert(saw_gnu_trunc and saw_pax_trunc, "Did not observe truncated long names in directory listing")

-- 7. Registered slab path for NameSpan & READ_BYTES
local slab_reg = session:dispatch({{
    operation = shim.OPERATION_REGISTER_SLAB,
    capacity = 512,
    initial_data = pax_long_name,
}})
assert(slab_reg.status == shim.STATUS_OK)
local slab_id = slab_reg.payload.slab_id
local slab_open = session:dispatch({{
    operation = shim.OPERATION_OPEN_CHILD,
    object_id = 0,
    name = {{ slab_id = slab_id, slab_offset = 0, byte_count = #pax_long_name }},
}})
assert(slab_open.status == shim.STATUS_OK and slab_open.payload.object_id == pax_open.payload.object_id)
local slab_read = session:dispatch({{
    operation = shim.OPERATION_READ_BYTES,
    object_id = pax_open.payload.object_id,
    file_offset = 0,
    byte_count = 16,
    slab_id = slab_id,
    slab_offset = 256,
}})
assert(slab_read.status == shim.STATUS_OK and string.sub(session.slabs[slab_id].data, 257, 272) == "PAX-LONG-PAYLOAD")
assert(session:dispatch({{ operation = shim.OPERATION_UNREGISTER_SLAB, slab_id = slab_id }}).status == shim.STATUS_OK)

-- 8. Monotonic DERIVE_ROOT confinement & rights attenuation
local derived_rep = session:dispatch({{
    operation = shim.OPERATION_DERIVE_ROOT,
    object_id = docs_id,
    rights_mask = shim.RIGHT_READ | shim.RIGHT_INSPECT,
}})
assert(derived_rep.status == shim.STATUS_OK)
local confined = derived_rep.payload.session
-- Cannot enumerate or unmount (rights stripped)
assert(confined:dispatch({{ operation = shim.OPERATION_LIST_DIRECTORY, object_id = 0 }}).status == shim.STATUS_ACCESS_DENIED)
assert(confined:dispatch({{ operation = shim.OPERATION_UNMOUNT, object_id = 0 }}).status == shim.STATUS_ACCESS_DENIED)
-- Cannot escape upward to parent root (object_id=1) or sibling hello.txt
assert(confined:dispatch({{ operation = shim.OPERATION_GET_OBJECT_INFO, object_id = 1 }}).status == shim.STATUS_NOT_FOUND)
assert(confined:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "hello.txt" }}).status == shim.STATUS_NOT_FOUND)
-- Can open children beneath docs/ and read intro.txt
local c_guide = confined:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = 0, name = "guide" }})
assert(c_guide.status == shim.STATUS_OK)
local c_intro = confined:dispatch({{ operation = shim.OPERATION_OPEN_CHILD, object_id = c_guide.payload.object_id, name = "intro.txt" }})
assert(c_intro.status == shim.STATUS_OK)
local c_read = confined:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = c_intro.payload.object_id, file_offset = 0, byte_count = 7 }})
assert(c_read.status == shim.STATUS_OK and c_read.payload.data == "Ruby OS")
-- Attempting to amplify rights in nested DERIVE_ROOT stays monotonically bounded
local nested_derive = confined:dispatch({{
    operation = shim.OPERATION_DERIVE_ROOT,
    object_id = 0,
    rights_mask = shim.RIGHT_READ | shim.RIGHT_WRITE | shim.RIGHT_ENUMERATE | shim.RIGHT_EXEC,
}})
assert(nested_derive.status == shim.STATUS_OK)
assert(nested_derive.payload.active_rights == shim.RIGHT_READ)

-- 9. Capability-tier honesty: Tier 1/2/3 mutators deterministically return STATUS_UNSUPPORTED
for _, unsupported_op in ipairs({{
    shim.OPERATION_WRITE_BYTES,
    shim.OPERATION_SET_FILE_SIZE,
    shim.OPERATION_CREATE_OBJECT,
    shim.OPERATION_DELETE_CHILD,
    shim.OPERATION_RENAME_CHILD,
    shim.OPERATION_SET_OBJECT_INFO,
    shim.OPERATION_FLUSH,
    shim.OPERATION_TRANSACTION_BEGIN,
    shim.OPERATION_CLONE_RANGE,
    shim.OPERATION_SNAPSHOT_CONTROL,
}}) do
    local urep = session:dispatch({{ operation = unsupported_op, object_id = 0 }})
    assert(urep.status == shim.STATUS_UNSUPPORTED,
        "Expected STATUS_UNSUPPORTED for op " .. tostring(unsupported_op) .. ", got " .. tostring(urep.status))
end

-- 10. Corrupt ustar checksum archive MUST be rejected on mount with STATUS_IO_ERROR
local bad_session, bad_status = tar_shim:mount(corrupt_bytes)
assert(bad_session == nil and bad_status == shim.STATUS_IO_ERROR, "Corrupt archive should fail with STATUS_IO_ERROR")

-- 11. Unmount lifecycle
assert(session:dispatch({{ operation = shim.OPERATION_UNMOUNT, object_id = 0 }}).status == shim.STATUS_OK)
assert(session:dispatch({{ operation = shim.OPERATION_GET_VOLUME_INFO, object_id = 0 }}).status == shim.STATUS_IO_ERROR)

-- 12. Tier-1 Mutable Shim + 128-bit forbidden_ascii_mask (`\\` ASCII 92 & `|` ASCII 124)
local mem_shim = shim.define({{
    mount = function()
        local st = {{
            next_id = 2,
            nodes = {{
                [1] = {{ object_id = 1, parent_object_id = 0, kind = shim.OBJECT_KIND_DIRECTORY, children = {{}} }},
            }},
            flushed = 0,
        }}
        return st, {{
            format_name = "memfs",
            capabilities = shim.CAPABILITY_WRITABLE | shim.CAPABILITY_DURABLE_FLUSH,
            forbidden_ascii_mask = shim.build_forbidden_ascii_mask("\\\\|:<>"),
        }}, 1
    end,
    get_object_info = function(st, id)
        local n = st.nodes[id]
        if not n then return nil, shim.STATUS_NOT_FOUND end
        return {{ object_id = n.object_id, parent_object_id = n.parent_object_id, kind = n.kind, size_bytes = #(n.data or "") }}
    end,
    list_directory = function(st, dir_id)
        local d = st.nodes[dir_id]
        if not d or d.kind ~= shim.OBJECT_KIND_DIRECTORY then return nil, shim.STATUS_NOT_FOUND end
        local out = {{}}
        for k, cid in pairs(d.children) do
            out[#out + 1] = {{ object_id = cid, entry_cookie = cid, name = k, kind = st.nodes[cid].kind }}
        end
        return out, {{ primary = 0, secondary = 0 }}
    end,
    open_child = function(st, dir_id, name)
        local d = st.nodes[dir_id]
        if not d or not d.children[name] then return nil, shim.STATUS_NOT_FOUND end
        return d.children[name]
    end,
    read_bytes = function(st, id, off, count)
        local n = st.nodes[id]
        if not n then return nil, shim.STATUS_NOT_FOUND end
        local d = n.data or ""
        if off >= #d then return "", true end
        local s = string.sub(d, off + 1, math.min(#d, off + count))
        return s, (off + #s) >= #d
    end,
    write_bytes = function(st, id, off, data)
        local n = st.nodes[id]
        if not n then return nil, shim.STATUS_NOT_FOUND end
        local cur = n.data or ""
        if off > #cur then cur = cur .. string.rep("\\0", off - #cur) end
        n.data = string.sub(cur, 1, off) .. data .. string.sub(cur, off + #data + 1)
        return #data, #n.data, 2
    end,
    set_file_size = function(st, id, new_size)
        local n = st.nodes[id]
        if not n then return nil, shim.STATUS_NOT_FOUND end
        local cur = n.data or ""
        if new_size < #cur then
            n.data = string.sub(cur, 1, new_size)
        elseif new_size > #cur then
            n.data = cur .. string.rep("\\0", new_size - #cur)
        end
        return #n.data, 3
    end,
    create_object = function(st, dir_id, name, kind)
        local d = st.nodes[dir_id]
        if not d then return nil, shim.STATUS_NOT_FOUND end
        if d.children[name] then return nil, shim.STATUS_EXISTS end
        local id = st.next_id
        st.next_id = id + 1
        st.nodes[id] = {{ object_id = id, parent_object_id = dir_id, kind = kind, data = "", children = (kind == shim.OBJECT_KIND_DIRECTORY) and {{}} or nil }}
        d.children[name] = id
        return id
    end,
    delete_child = function(st, dir_id, name)
        local d = st.nodes[dir_id]
        if not d or not d.children[name] then return shim.STATUS_NOT_FOUND end
        d.children[name] = nil
        return shim.STATUS_OK
    end,
    rename_child = function(st, src_dir, src_name, dst_dir, dst_name)
        local sd, dd = st.nodes[src_dir], st.nodes[dst_dir]
        if not sd or not dd or not sd.children[src_name] then return shim.STATUS_NOT_FOUND end
        dd.children[dst_name] = sd.children[src_name]
        sd.children[src_name] = nil
        return shim.STATUS_OK
    end,
    flush = function(st)
        st.flushed = st.flushed + 1
        return shim.STATUS_OK
    end,
    unmount = function() return shim.STATUS_OK end,
}})

local ms, mst = mem_shim:mount(nil)
assert(ms ~= nil and mst == shim.STATUS_OK)
assert(ms.volume_info.profile_tier == 1)
-- 128-bit forbidden_ascii_mask rejects '\\' (92) and '|' (124) on CREATE_OBJECT!
assert(ms:dispatch({{ operation = shim.OPERATION_CREATE_OBJECT, object_id = 0, name = "bad\\\\slash" }}).status == shim.STATUS_INVALID)
assert(ms:dispatch({{ operation = shim.OPERATION_CREATE_OBJECT, object_id = 0, name = "bad|pipe" }}).status == shim.STATUS_INVALID)
local cr = ms:dispatch({{ operation = shim.OPERATION_CREATE_OBJECT, object_id = 0, name = "report.txt", kind = shim.OBJECT_KIND_FILE }})
assert(cr.status == shim.STATUS_OK)
local fid = cr.payload.object_id
assert(ms:dispatch({{ operation = shim.OPERATION_WRITE_BYTES, object_id = fid, file_offset = 0, data = "Ruby OS Tier-1" }}).status == shim.STATUS_OK)
assert(ms:dispatch({{ operation = shim.OPERATION_SET_FILE_SIZE, object_id = fid, size_bytes = 7 }}).status == shim.STATUS_OK)
assert(ms:dispatch({{ operation = shim.OPERATION_READ_BYTES, object_id = fid, file_offset = 0, byte_count = 32 }}).payload.data == "Ruby OS")
assert(ms:dispatch({{ operation = shim.OPERATION_RENAME_CHILD, object_id = 0, destination_directory_id = 0, source_name = "report.txt", destination_name = "final.txt" }}).status == shim.STATUS_OK)
assert(ms:dispatch({{ operation = shim.OPERATION_FLUSH, object_id = 0 }}).status == shim.STATUS_OK)
assert(ms.driver_state.flushed == 1)
assert(ms:dispatch({{ operation = shim.OPERATION_DELETE_CHILD, object_id = 0, name = "final.txt" }}).status == shim.STATUS_OK)

print("[SHIM VERIFY] PASS: Lua 5.5 conformance passed (tar.shim ustar/GNU/PAX, 4 path-escape tortures, symlinks, long-name truncation, slabs, DERIVE_ROOT confinement, Tier-0/1 capability honesty, 128-bit mask, corrupt checksum)")
""",
            encoding="utf-8",
        )

        proc = subprocess.run([lua_bin, str(harness)], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise AssertionError(
                f"Lua conformance suite failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        print(proc.stdout.strip())


def main() -> int:
    verify_all_example_manifests()
    verify_lua_shims()
    print("[SHIM VERIFY] ALL CONFORMANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

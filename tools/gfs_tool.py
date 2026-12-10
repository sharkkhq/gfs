#!/usr/bin/env python3
"""GFS v1 portable reference formatter, packer, reader, inspector, and Merkle verifier.

Zero external dependencies — Python 3 standard library only.
Matches user/gfs/core/format.hydro and user/gfs/docs/gfs-v1-format.md byte-for-byte.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import os
import secrets
import stat
import struct
import sys
import time
import uuid
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union


# ============================================================================
# 1. Authoritative GFS v1 Constants (matching user/gfs/core/format.hydro)
# ============================================================================

FORMAT_VERSION_1 = 1
INVALID_OBJECT_ID = 0
ROOT_DIRECTORY_ID = 1
ROOT_SUBVOLUME_ID = 1
TIMESTAMP_UNKNOWN = -(1 << 63)

SUPERBLOCK_MAGIC = b"GEODEFS1"
TREE_PAGE_MAGIC = b"GFSPAGE1"
INTENT_LOG_MAGIC = b"GFSLOG01"

TREE_ID_SUBVOLUMES = 0xFFFF_FFFF_FFFF_FF01
TREE_ID_FREE_BY_ADDRESS = 0xFFFF_FFFF_FFFF_FF02
TREE_ID_FREE_BY_SIZE = 0xFFFF_FFFF_FFFF_FF03
TREE_ID_SHARED_REFERENCES = 0xFFFF_FFFF_FFFF_FF04
TREE_ID_KEY_TABLE = 0xFFFF_FFFF_FFFF_FF05
TREE_ID_DEADLIST_BASE = 0x8000_0000_0000_0000

POINTER_FLAG_METADATA = 1 << 0
POINTER_FLAG_SHARED = 1 << 1
POINTER_FLAG_ENCRYPTED = 1 << 2

CHECKSUM_NONE = 0
CHECKSUM_BLAKE3_256 = 1
CHECKSUM_XXH3_128 = 2
CHECKSUM_AEAD_TAG = 3

COMPRESSION_NONE = 0
COMPRESSION_LZ4 = 1
COMPRESSION_ZSTD = 2

CIPHER_NONE = 0
CIPHER_XCHACHA20_POLY1305 = 1
CIPHER_AES_256_GCM = 2

RECORD_OBJECT = 1
RECORD_INLINE_DATA = 2
RECORD_EXTENT = 3
RECORD_DIRECTORY_ENTRY = 4
RECORD_ATTRIBUTE = 5
RECORD_SUBVOLUME = 16
RECORD_FREE_BY_ADDRESS = 17
RECORD_FREE_BY_SIZE = 18
RECORD_SHARED_REFERENCE = 19
RECORD_KEY_ENTRY = 20
RECORD_DEADLIST = 21

OBJECT_KIND_DIRECTORY = 1
OBJECT_KIND_FILE = 2

VOLUME_FLAG_READ_ONLY = 1 << 0
VOLUME_FLAG_CLEAN_UNMOUNT = 1 << 1
VOLUME_FLAG_HAS_INTENT_LOG = 1 << 2

OBJECT_FLAG_IMMUTABLE = 1 << 0
OBJECT_FLAG_INLINE_DATA = 1 << 1
OBJECT_FLAG_COMPRESS_LZ4 = 1 << 2
OBJECT_FLAG_COMPRESS_ZSTD = 1 << 3
OBJECT_FLAG_ENCRYPTED = 1 << 4
OBJECT_FLAG_FAST_CHECKSUM = 1 << 5

ENTRY_FLAG_EXTERNAL_NAME = 1 << 0
ENTRY_FLAG_ENCRYPTED_NAME = 1 << 1

ATTRIBUTE_FLAG_EXTERNAL_NAME = 1 << 0
ATTRIBUTE_FLAG_EXTERNAL_VALUE = 1 << 1
ATTRIBUTE_FLAG_ENCRYPTED = 1 << 2

INTENT_LOG_FLAG_CONTINUATION = 1 << 0
INTENT_LOG_FLAG_COMMIT = 1 << 1

SUBVOLUME_FLAG_READ_ONLY = 1 << 0
SUBVOLUME_FLAG_SNAPSHOT = 1 << 1
SUBVOLUME_FLAG_ENCRYPTED = 1 << 2

DEFAULT_BLOCK_BYTES = 4096
DEFAULT_METADATA_PAGE_BYTES = 16384
MAX_EXTENT_BYTES = 1024 * 1024  # 1 MiB checksummed extent granularity
SUPERBLOCK_RING_SLOTS = 4
SUPERBLOCK_DIGEST_OFFSET = 0x3E0

VOLUME_LABEL_ATTRIBUTE = b"volume.label"


# ============================================================================
# 2. Struct Codecs & Compile-Time Size Proofs
# ============================================================================

BLOCK_POINTER_STRUCT = struct.Struct("<5QHBBI32s")
EXTENT_RECORD_STRUCT = struct.Struct("<80s3Q")
SUPERBLOCK_STRUCT = struct.Struct("<8s2I2Q2I3Q16s8Q2BHIQ80s80s80s80s80s432s32s")
TREE_KEY_STRUCT = struct.Struct("<2QIBBH")
TREE_PAGE_HEADER_STRUCT = struct.Struct("<8s4Q4I2BHI")
INTERNAL_ENTRY_STRUCT = struct.Struct("<24s80s")
LEAF_SLOT_STRUCT = struct.Struct("<24s4I")
DIRECTORY_STATISTICS_STRUCT = struct.Struct("<6Qq")
OBJECT_RECORD_STRUCT = struct.Struct("<3Q2q5Q2HIQ")
DIRECTORY_RECORD_STRUCT = struct.Struct("<96s56s")
DIRECTORY_ENTRY_RECORD_STRUCT = struct.Struct("<2Q2HI")
ATTRIBUTE_RECORD_STRUCT = struct.Struct("<2Q2HI")
SUBVOLUME_RECORD_STRUCT = struct.Struct("<8Q2I80s80s")
SHARED_REFERENCE_RECORD_STRUCT = struct.Struct("<2Q")
KEY_ENTRY_RECORD_STRUCT = struct.Struct("<Q2BHI32s32s16s")
INTENT_LOG_HEADER_STRUCT = struct.Struct("<8s6Q2I32s")
U64_STRUCT = struct.Struct("<Q")

assert BLOCK_POINTER_STRUCT.size == 80
assert EXTENT_RECORD_STRUCT.size == 104
assert SUPERBLOCK_STRUCT.size == 1024
assert TREE_KEY_STRUCT.size == 24
assert TREE_PAGE_HEADER_STRUCT.size == 64
assert INTERNAL_ENTRY_STRUCT.size == 104
assert LEAF_SLOT_STRUCT.size == 40
assert DIRECTORY_STATISTICS_STRUCT.size == 56
assert OBJECT_RECORD_STRUCT.size == 96
assert DIRECTORY_RECORD_STRUCT.size == 152
assert DIRECTORY_ENTRY_RECORD_STRUCT.size == 24
assert ATTRIBUTE_RECORD_STRUCT.size == 24
assert SUBVOLUME_RECORD_STRUCT.size == 232
assert SHARED_REFERENCE_RECORD_STRUCT.size == 16
assert KEY_ENTRY_RECORD_STRUCT.size == 96
assert INTENT_LOG_HEADER_STRUCT.size == 96


# ============================================================================
# 3. Official BLAKE3-256 Implementation (Standard + Official KEYED_HASH Mode)
# ============================================================================

_BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

_BLAKE3_CHUNK_START = 1 << 0
_BLAKE3_CHUNK_END = 1 << 1
_BLAKE3_PARENT = 1 << 2
_BLAKE3_ROOT = 1 << 3
_BLAKE3_KEYED_HASH = 1 << 4

_BLAKE3_BLOCK_LEN = 64
_BLAKE3_CHUNK_LEN = 1024
_BLOCK_WORDS_STRUCT = struct.Struct("<16I")
_EIGHT_WORDS_STRUCT = struct.Struct("<8I")
_MASK32 = 0xFFFF_FFFF


def _blake3_compress(
    chaining_value: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> Tuple[int, ...]:
    """Official BLAKE3 7-round compression function returning 16 u32 words."""
    v0, v1, v2, v3, v4, v5, v6, v7 = chaining_value
    v8 = 0x6A09E667
    v9 = 0xBB67AE85
    v10 = 0x3C6EF372
    v11 = 0xA54FF53A
    v12 = counter & _MASK32
    v13 = (counter >> 32) & _MASK32
    v14 = block_len & _MASK32
    v15 = flags & _MASK32

    m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 = block_words
    mask = _MASK32

    for round_index in range(7):
        # Column step 0: (0, 4, 8, 12, m0, m1)
        v0 = (v0 + v4 + m0) & mask
        t = v12 ^ v0
        v12 = ((t >> 16) | (t << 16)) & mask
        v8 = (v8 + v12) & mask
        t = v4 ^ v8
        v4 = ((t >> 12) | (t << 20)) & mask
        v0 = (v0 + v4 + m1) & mask
        t = v12 ^ v0
        v12 = ((t >> 8) | (t << 24)) & mask
        v8 = (v8 + v12) & mask
        t = v4 ^ v8
        v4 = ((t >> 7) | (t << 25)) & mask

        # Column step 1: (1, 5, 9, 13, m2, m3)
        v1 = (v1 + v5 + m2) & mask
        t = v13 ^ v1
        v13 = ((t >> 16) | (t << 16)) & mask
        v9 = (v9 + v13) & mask
        t = v5 ^ v9
        v5 = ((t >> 12) | (t << 20)) & mask
        v1 = (v1 + v5 + m3) & mask
        t = v13 ^ v1
        v13 = ((t >> 8) | (t << 24)) & mask
        v9 = (v9 + v13) & mask
        t = v5 ^ v9
        v5 = ((t >> 7) | (t << 25)) & mask

        # Column step 2: (2, 6, 10, 14, m4, m5)
        v2 = (v2 + v6 + m4) & mask
        t = v14 ^ v2
        v14 = ((t >> 16) | (t << 16)) & mask
        v10 = (v10 + v14) & mask
        t = v6 ^ v10
        v6 = ((t >> 12) | (t << 20)) & mask
        v2 = (v2 + v6 + m5) & mask
        t = v14 ^ v2
        v14 = ((t >> 8) | (t << 24)) & mask
        v10 = (v10 + v14) & mask
        t = v6 ^ v10
        v6 = ((t >> 7) | (t << 25)) & mask

        # Column step 3: (3, 7, 11, 15, m6, m7)
        v3 = (v3 + v7 + m6) & mask
        t = v15 ^ v3
        v15 = ((t >> 16) | (t << 16)) & mask
        v11 = (v11 + v15) & mask
        t = v7 ^ v11
        v7 = ((t >> 12) | (t << 20)) & mask
        v3 = (v3 + v7 + m7) & mask
        t = v15 ^ v3
        v15 = ((t >> 8) | (t << 24)) & mask
        v11 = (v11 + v15) & mask
        t = v7 ^ v11
        v7 = ((t >> 7) | (t << 25)) & mask

        # Diagonal step 0: (0, 5, 10, 15, m8, m9)
        v0 = (v0 + v5 + m8) & mask
        t = v15 ^ v0
        v15 = ((t >> 16) | (t << 16)) & mask
        v10 = (v10 + v15) & mask
        t = v5 ^ v10
        v5 = ((t >> 12) | (t << 20)) & mask
        v0 = (v0 + v5 + m9) & mask
        t = v15 ^ v0
        v15 = ((t >> 8) | (t << 24)) & mask
        v10 = (v10 + v15) & mask
        t = v5 ^ v10
        v5 = ((t >> 7) | (t << 25)) & mask

        # Diagonal step 1: (1, 6, 11, 12, m10, m11)
        v1 = (v1 + v6 + m10) & mask
        t = v12 ^ v1
        v12 = ((t >> 16) | (t << 16)) & mask
        v11 = (v11 + v12) & mask
        t = v6 ^ v11
        v6 = ((t >> 12) | (t << 20)) & mask
        v1 = (v1 + v6 + m11) & mask
        t = v12 ^ v1
        v12 = ((t >> 8) | (t << 24)) & mask
        v11 = (v11 + v12) & mask
        t = v6 ^ v11
        v6 = ((t >> 7) | (t << 25)) & mask

        # Diagonal step 2: (2, 7, 8, 13, m12, m13)
        v2 = (v2 + v7 + m12) & mask
        t = v13 ^ v2
        v13 = ((t >> 16) | (t << 16)) & mask
        v8 = (v8 + v13) & mask
        t = v7 ^ v8
        v7 = ((t >> 12) | (t << 20)) & mask
        v2 = (v2 + v7 + m13) & mask
        t = v13 ^ v2
        v13 = ((t >> 8) | (t << 24)) & mask
        v8 = (v8 + v13) & mask
        t = v7 ^ v8
        v7 = ((t >> 7) | (t << 25)) & mask

        # Diagonal step 3: (3, 4, 9, 14, m14, m15)
        v3 = (v3 + v4 + m14) & mask
        t = v14 ^ v3
        v14 = ((t >> 16) | (t << 16)) & mask
        v9 = (v9 + v14) & mask
        t = v4 ^ v9
        v4 = ((t >> 12) | (t << 20)) & mask
        v3 = (v3 + v4 + m15) & mask
        t = v14 ^ v3
        v14 = ((t >> 8) | (t << 24)) & mask
        v9 = (v9 + v14) & mask
        t = v4 ^ v9
        v4 = ((t >> 7) | (t << 25)) & mask

        if round_index != 6:
            # Official BLAKE3 message permutation
            m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 = (
                m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8
            )

    c0, c1, c2, c3, c4, c5, c6, c7 = chaining_value
    return (
        v0 ^ v8,
        v1 ^ v9,
        v2 ^ v10,
        v3 ^ v11,
        v4 ^ v12,
        v5 ^ v13,
        v6 ^ v14,
        v7 ^ v15,
        v8 ^ c0,
        v9 ^ c1,
        v10 ^ c2,
        v11 ^ c3,
        v12 ^ c4,
        v13 ^ c5,
        v14 ^ c6,
        v15 ^ c7,
    )


def _blake3_eval(data: bytes | bytearray | memoryview, key_words: Tuple[int, ...], domain_flags: int, output_length: int = 32) -> bytes:
    """Compute official BLAKE3 Merkle-tree digest (standard or keyed mode)."""
    view = memoryview(data)
    total_length = len(view)
    unpack_block = _BLOCK_WORDS_STRUCT.unpack_from

    # Stack of subtree chaining values (each is a tuple of 8 u32 words)
    cv_stack: List[Tuple[int, ...]] = []
    chunk_counter = 0
    offset = 0

    # Process all full 1024-byte chunks that are strictly followed by at least 1 byte
    while total_length - offset > _BLAKE3_CHUNK_LEN:
        cv = key_words
        for block_index in range(16):
            block_flags = domain_flags
            if block_index == 0:
                block_flags |= _BLAKE3_CHUNK_START
            elif block_index == 15:
                block_flags |= _BLAKE3_CHUNK_END
            words = unpack_block(view, offset + block_index * _BLAKE3_BLOCK_LEN)
            cv = _blake3_compress(cv, words, chunk_counter, _BLAKE3_BLOCK_LEN, block_flags)[:8]
        offset += _BLAKE3_CHUNK_LEN
        chunk_counter += 1
        total_chunks = chunk_counter
        while (total_chunks & 1) == 0:
            left_cv = cv_stack.pop()
            parent_words = left_cv + cv
            cv = _blake3_compress(key_words, parent_words, 0, _BLAKE3_BLOCK_LEN, domain_flags | _BLAKE3_PARENT)[:8]
            total_chunks >>= 1
        cv_stack.append(cv)

    # Final chunk (0 .. 1024 bytes)
    remaining = total_length - offset
    cv = key_words
    blocks_compressed = 0
    while remaining > _BLAKE3_BLOCK_LEN:
        block_flags = domain_flags | (_BLAKE3_CHUNK_START if blocks_compressed == 0 else 0)
        words = unpack_block(view, offset)
        cv = _blake3_compress(cv, words, chunk_counter, _BLAKE3_BLOCK_LEN, block_flags)[:8]
        offset += _BLAKE3_BLOCK_LEN
        remaining -= _BLAKE3_BLOCK_LEN
        blocks_compressed += 1

    # Final block of final chunk (0 .. 64 bytes, zero-padded to 64 bytes)
    padded_tail = bytearray(_BLAKE3_BLOCK_LEN)
    if remaining > 0:
        padded_tail[:remaining] = view[offset:total_length]
    root_words = unpack_block(padded_tail, 0)
    root_cv = cv
    root_len = remaining
    root_flags = domain_flags | _BLAKE3_CHUNK_END | (_BLAKE3_CHUNK_START if blocks_compressed == 0 else 0)

    if cv_stack:
        # Multi-chunk input: finalize last chunk then merge upward through cv_stack
        right_cv = _blake3_compress(root_cv, root_words, chunk_counter, root_len, root_flags)[:8]
        while len(cv_stack) > 1:
            left_cv = cv_stack.pop()
            right_cv = _blake3_compress(
                key_words, left_cv + right_cv, 0, _BLAKE3_BLOCK_LEN, domain_flags | _BLAKE3_PARENT
            )[:8]
        left_cv = cv_stack.pop()
        root_cv = key_words
        root_words = left_cv + right_cv
        root_len = _BLAKE3_BLOCK_LEN
        root_flags = domain_flags | _BLAKE3_PARENT

    # Root XOF output extraction
    output = bytearray()
    xof_counter = 0
    while len(output) < output_length:
        out_words = _blake3_compress(root_cv, root_words, xof_counter, root_len, root_flags | _BLAKE3_ROOT)
        block_bytes = _BLOCK_WORDS_STRUCT.pack(*out_words)
        needed = output_length - len(output)
        output.extend(block_bytes[:needed])
        xof_counter += 1
    return bytes(output)


def blake3_hash(data: bytes | bytearray | memoryview, output_length: int = 32) -> bytes:
    """Official BLAKE3-256 (or arbitrary XOF length) cryptographic hash."""
    return _blake3_eval(data, _BLAKE3_IV, 0, output_length)


def blake3_keyed_hash(key: bytes, data: bytes | bytearray | memoryview, output_length: int = 32) -> bytes:
    """Official BLAKE3 keyed hash mode (FLAGS = KEYED_HASH = 16)."""
    if len(key) != 32:
        raise ValueError(f"BLAKE3 key must be exactly 32 bytes, got {len(key)}")
    key_words = _EIGHT_WORDS_STRUCT.unpack(key)
    return _blake3_eval(data, key_words, _BLAKE3_KEYED_HASH, output_length)


def compute_key_hash(salt: int, raw_bytes: bytes) -> int:
    """GFS v1 directory/attribute key hash: first 8 LE bytes of keyed BLAKE3(salt||salt||salt||salt, bytes)."""
    key = struct.pack("<4Q", salt, salt, salt, salt)
    digest = blake3_keyed_hash(key, raw_bytes, 32)
    return U64_STRUCT.unpack_from(digest, 0)[0]


# ============================================================================
# 4. Utility Helpers
# ============================================================================

def is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def align_up_8(value: int) -> int:
    return (value + 7) & ~7


def align_down_8(value: int) -> int:
    return value & ~7


def bytes_to_blocks(byte_count: int, block_bytes: int) -> int:
    if byte_count == 0:
        return 0
    return (byte_count + block_bytes - 1) // block_bytes


def reserved_prefix_blocks(block_bytes: int, metadata_page_bytes: int) -> int:
    return max(SUPERBLOCK_RING_SLOTS, metadata_page_bytes // block_bytes)


def validate_entry_name(name: bytes) -> None:
    if len(name) == 0:
        raise ValueError("Entry name must not be empty")
    if b"/" in name or b"\x00" in name:
        raise ValueError("Entry name must not contain '/' or NUL")
    if name in (b".", b".."):
        raise ValueError("Entry name must not be '.' or '..'")
    try:
        name.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Entry name must be valid UTF-8: {exc}") from exc


def parse_byte_size(text: str) -> int:
    """Parse byte sizes like '64M', '64MiB', '1G', '4096K', or raw integers."""
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty size value")
    suffix_table = [
        ("tib", 1 << 40),
        ("gib", 1 << 30),
        ("mib", 1 << 20),
        ("kib", 1 << 10),
        ("tb", 1 << 40),
        ("gb", 1 << 30),
        ("mb", 1 << 20),
        ("kb", 1 << 10),
        ("t", 1 << 40),
        ("g", 1 << 30),
        ("m", 1 << 20),
        ("k", 1 << 10),
        ("b", 1),
    ]
    lower = cleaned.lower()
    for suffix, multiplier in suffix_table:
        if lower.endswith(suffix):
            number_text = cleaned[: len(cleaned) - len(suffix)].strip()
            if not number_text:
                raise ValueError(f"Invalid size: {text!r}")
            value = int(number_text, 0)
            if value < 0:
                raise ValueError(f"Size must be non-negative: {text!r}")
            return value * multiplier
    value = int(cleaned, 0)
    if value < 0:
        raise ValueError(f"Size must be non-negative: {text!r}")
    return value


def format_human_bytes(byte_count: int) -> str:
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    value = float(byte_count)
    unit = units[0]
    for candidate in units:
        unit = candidate
        if value < 1024.0 or candidate == units[-1]:
            break
        value /= 1024.0
    if unit == "B":
        return f"{byte_count} B"
    return f"{value:.2f} {unit} ({byte_count} B)"


def split_volume_path(path: str) -> List[bytes]:
    """Normalize a volume path like '/a/b/c' into a list of validated UTF-8 path components."""
    if not path or path == "/":
        return []
    parts: List[bytes] = []
    for segment in path.split("/"):
        if segment == "":
            continue
        encoded = segment.encode("utf-8")
        validate_entry_name(encoded)
        parts.append(encoded)
    return parts


# ============================================================================
# 5. On-Disk Record Structures
# ============================================================================

@dataclass(frozen=True)
class BlockPointer:
    block_address: int = 0
    birth_generation: int = 0
    logical_bytes: int = 0
    stored_bytes: int = 0
    key_slot: int = 0
    flags: int = 0
    checksum_kind: int = CHECKSUM_NONE
    compression_kind: int = COMPRESSION_NONE
    reserved: int = 0
    digest: bytes = b"\x00" * 32

    def is_empty(self) -> bool:
        return self.block_address == 0

    def pack(self) -> bytes:
        return BLOCK_POINTER_STRUCT.pack(
            self.block_address,
            self.birth_generation,
            self.logical_bytes,
            self.stored_bytes,
            self.key_slot,
            self.flags,
            self.checksum_kind,
            self.compression_kind,
            self.reserved,
            self.digest,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "BlockPointer":
        return cls(*BLOCK_POINTER_STRUCT.unpack_from(raw, offset))


ZERO_BLOCK_POINTER = BlockPointer()


@dataclass(frozen=True)
class ExtentRecord:
    pointer: BlockPointer
    slice_offset_bytes: int
    slice_length_bytes: int
    reference_generation: int

    def pack(self) -> bytes:
        return EXTENT_RECORD_STRUCT.pack(
            self.pointer.pack(),
            self.slice_offset_bytes,
            self.slice_length_bytes,
            self.reference_generation,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "ExtentRecord":
        ptr_bytes, slice_off, slice_len, ref_gen = EXTENT_RECORD_STRUCT.unpack_from(raw, offset)
        return cls(BlockPointer.unpack(ptr_bytes), slice_off, slice_len, ref_gen)


@dataclass(frozen=True)
class TreeKey:
    primary_key: int
    record_kind: int
    secondary_key: int = 0
    collision_sequence: int = 0
    flags: int = 0
    reserved: int = 0

    def sort_tuple(self) -> Tuple[int, int, int, int]:
        return (self.primary_key, self.record_kind, self.secondary_key, self.collision_sequence)

    def pack(self) -> bytes:
        return TREE_KEY_STRUCT.pack(
            self.primary_key,
            self.secondary_key,
            self.collision_sequence,
            self.record_kind,
            self.flags,
            self.reserved,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "TreeKey":
        primary, secondary, collision, kind, flags, reserved = TREE_KEY_STRUCT.unpack_from(raw, offset)
        return cls(
            primary_key=primary,
            record_kind=kind,
            secondary_key=secondary,
            collision_sequence=collision,
            flags=flags,
            reserved=reserved,
        )


@dataclass(frozen=True)
class TreePageHeader:
    magic: bytes
    generation: int
    self_block_address: int
    tree_identifier: int
    key_slot: int
    entry_count: int
    free_start_offset: int
    free_end_offset: int
    reclaimable_free_bytes: int
    level: int
    page_flags: int = 0
    reserved0: int = 0
    reserved1: int = 0

    def pack(self) -> bytes:
        return TREE_PAGE_HEADER_STRUCT.pack(
            self.magic,
            self.generation,
            self.self_block_address,
            self.tree_identifier,
            self.key_slot,
            self.entry_count,
            self.free_start_offset,
            self.free_end_offset,
            self.reclaimable_free_bytes,
            self.level,
            self.page_flags,
            self.reserved0,
            self.reserved1,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "TreePageHeader":
        return cls(*TREE_PAGE_HEADER_STRUCT.unpack_from(raw, offset))


@dataclass(frozen=True)
class InternalEntry:
    minimum_key: TreeKey
    child: BlockPointer

    def pack(self) -> bytes:
        return INTERNAL_ENTRY_STRUCT.pack(self.minimum_key.pack(), self.child.pack())

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "InternalEntry":
        key_bytes, ptr_bytes = INTERNAL_ENTRY_STRUCT.unpack_from(raw, offset)
        return cls(TreeKey.unpack(key_bytes), BlockPointer.unpack(ptr_bytes))


@dataclass(frozen=True)
class LeafSlot:
    key: TreeKey
    value_offset: int
    value_bytes: int
    value_flags: int = 0
    reserved: int = 0

    def pack(self) -> bytes:
        return LEAF_SLOT_STRUCT.pack(
            self.key.pack(),
            self.value_offset,
            self.value_bytes,
            self.value_flags,
            self.reserved,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "LeafSlot":
        key_bytes, val_off, val_len, val_flags, reserved = LEAF_SLOT_STRUCT.unpack_from(raw, offset)
        return cls(TreeKey.unpack(key_bytes), val_off, val_len, val_flags, reserved)


@dataclass(frozen=True)
class DirectoryStatistics:
    direct_child_count: int = 0
    descendant_files: int = 0
    descendant_directories: int = 0
    logical_bytes: int = 0
    physical_bytes: int = 0
    subtree_quota_bytes: int = 0
    latest_modified_nanoseconds: int = TIMESTAMP_UNKNOWN

    def pack(self) -> bytes:
        return DIRECTORY_STATISTICS_STRUCT.pack(
            self.direct_child_count,
            self.descendant_files,
            self.descendant_directories,
            self.logical_bytes,
            self.physical_bytes,
            self.subtree_quota_bytes,
            self.latest_modified_nanoseconds,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "DirectoryStatistics":
        return cls(*DIRECTORY_STATISTICS_STRUCT.unpack_from(raw, offset))


@dataclass(frozen=True)
class ObjectRecord:
    parent_object_id: int
    size_bytes: int
    allocated_bytes: int
    created_nanoseconds: int
    modified_nanoseconds: int
    created_generation: int
    modified_generation: int
    key_slot: int
    content_version: int
    attribute_count: int
    kind: int
    flags: int
    reserved: int = 0
    reserved_tail: int = 0

    def pack(self) -> bytes:
        return OBJECT_RECORD_STRUCT.pack(
            self.parent_object_id,
            self.size_bytes,
            self.allocated_bytes,
            self.created_nanoseconds,
            self.modified_nanoseconds,
            self.created_generation,
            self.modified_generation,
            self.key_slot,
            self.content_version,
            self.attribute_count,
            self.kind,
            self.flags,
            self.reserved,
            self.reserved_tail,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "ObjectRecord":
        return cls(*OBJECT_RECORD_STRUCT.unpack_from(raw, offset))


@dataclass(frozen=True)
class DirectoryRecord:
    object: ObjectRecord
    statistics: DirectoryStatistics

    def pack(self) -> bytes:
        return DIRECTORY_RECORD_STRUCT.pack(self.object.pack(), self.statistics.pack())

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "DirectoryRecord":
        obj_bytes, stats_bytes = DIRECTORY_RECORD_STRUCT.unpack_from(raw, offset)
        return cls(ObjectRecord.unpack(obj_bytes), DirectoryStatistics.unpack(stats_bytes))


@dataclass(frozen=True)
class DirectoryEntryRecord:
    child_object_id: int
    name_bytes: int
    child_kind: int
    flags: int = 0
    reserved: int = 0

    def pack(self) -> bytes:
        return DIRECTORY_ENTRY_RECORD_STRUCT.pack(
            self.child_object_id,
            self.name_bytes,
            self.child_kind,
            self.flags,
            self.reserved,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "DirectoryEntryRecord":
        return cls(*DIRECTORY_ENTRY_RECORD_STRUCT.unpack_from(raw, offset))


@dataclass(frozen=True)
class AttributeRecord:
    name_bytes: int
    value_bytes: int
    flags: int = 0
    reserved0: int = 0
    reserved1: int = 0

    def pack(self) -> bytes:
        return ATTRIBUTE_RECORD_STRUCT.pack(
            self.name_bytes,
            self.value_bytes,
            self.flags,
            self.reserved0,
            self.reserved1,
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "AttributeRecord":
        return cls(*ATTRIBUTE_RECORD_STRUCT.unpack_from(raw, offset))


@dataclass(frozen=True)
class SubvolumeRecord:
    subvolume_id: int
    parent_snapshot_id: int
    snapshot_generation: int
    previous_snapshot_generation: int
    next_object_id: int
    default_key_slot: int
    quota_bytes: int
    used_bytes: int
    flags: int
    reserved: int
    root_tree: BlockPointer
    deadlist_tree: BlockPointer

    def pack(self) -> bytes:
        return SUBVOLUME_RECORD_STRUCT.pack(
            self.subvolume_id,
            self.parent_snapshot_id,
            self.snapshot_generation,
            self.previous_snapshot_generation,
            self.next_object_id,
            self.default_key_slot,
            self.quota_bytes,
            self.used_bytes,
            self.flags,
            self.reserved,
            self.root_tree.pack(),
            self.deadlist_tree.pack(),
        )

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "SubvolumeRecord":
        fields = SUBVOLUME_RECORD_STRUCT.unpack_from(raw, offset)
        return cls(
            subvolume_id=fields[0],
            parent_snapshot_id=fields[1],
            snapshot_generation=fields[2],
            previous_snapshot_generation=fields[3],
            next_object_id=fields[4],
            default_key_slot=fields[5],
            quota_bytes=fields[6],
            used_bytes=fields[7],
            flags=fields[8],
            reserved=fields[9],
            root_tree=BlockPointer.unpack(fields[10]),
            deadlist_tree=BlockPointer.unpack(fields[11]),
        )


@dataclass(frozen=True)
class Superblock:
    magic: bytes
    format_version: int
    flags: int
    generation: int
    slot_block_address: int
    block_bytes: int
    metadata_page_bytes: int
    total_blocks: int
    free_blocks: int
    next_subvolume_id: int
    volume_identifier: bytes
    directory_hash_salt: int
    intent_log_start_block: int
    intent_log_block_count: int
    intent_log_head_block: int
    intent_log_committed_sequence: int
    compatible_features: int
    incompatible_features: int
    read_only_compatible_features: int
    default_checksum_kind: int
    default_compression_kind: int
    reserved_header0: int
    reserved_header1: int
    backup_block_address: int
    subvolume_tree: BlockPointer
    free_by_address_tree: BlockPointer
    free_by_size_tree: BlockPointer
    shared_reference_tree: BlockPointer
    key_table_tree: BlockPointer
    reserved_tail: bytes = b"\x00" * 432
    superblock_digest: bytes = b"\x00" * 32

    def pack_with_digest(self) -> bytes:
        raw_unsigned = SUPERBLOCK_STRUCT.pack(
            self.magic,
            self.format_version,
            self.flags,
            self.generation,
            self.slot_block_address,
            self.block_bytes,
            self.metadata_page_bytes,
            self.total_blocks,
            self.free_blocks,
            self.next_subvolume_id,
            self.volume_identifier,
            self.directory_hash_salt,
            self.intent_log_start_block,
            self.intent_log_block_count,
            self.intent_log_head_block,
            self.intent_log_committed_sequence,
            self.compatible_features,
            self.incompatible_features,
            self.read_only_compatible_features,
            self.default_checksum_kind,
            self.default_compression_kind,
            self.reserved_header0,
            self.reserved_header1,
            self.backup_block_address,
            self.subvolume_tree.pack(),
            self.free_by_address_tree.pack(),
            self.free_by_size_tree.pack(),
            self.shared_reference_tree.pack(),
            self.key_table_tree.pack(),
            self.reserved_tail,
            b"\x00" * 32,
        )
        digest = blake3_hash(raw_unsigned[:SUPERBLOCK_DIGEST_OFFSET])
        return raw_unsigned[:SUPERBLOCK_DIGEST_OFFSET] + digest

    @classmethod
    def unpack(cls, raw: bytes, offset: int = 0) -> "Superblock":
        fields = SUPERBLOCK_STRUCT.unpack_from(raw, offset)
        return cls(
            magic=fields[0],
            format_version=fields[1],
            flags=fields[2],
            generation=fields[3],
            slot_block_address=fields[4],
            block_bytes=fields[5],
            metadata_page_bytes=fields[6],
            total_blocks=fields[7],
            free_blocks=fields[8],
            next_subvolume_id=fields[9],
            volume_identifier=fields[10],
            directory_hash_salt=fields[11],
            intent_log_start_block=fields[12],
            intent_log_block_count=fields[13],
            intent_log_head_block=fields[14],
            intent_log_committed_sequence=fields[15],
            compatible_features=fields[16],
            incompatible_features=fields[17],
            read_only_compatible_features=fields[18],
            default_checksum_kind=fields[19],
            default_compression_kind=fields[20],
            reserved_header0=fields[21],
            reserved_header1=fields[22],
            backup_block_address=fields[23],
            subvolume_tree=BlockPointer.unpack(fields[24]),
            free_by_address_tree=BlockPointer.unpack(fields[25]),
            free_by_size_tree=BlockPointer.unpack(fields[26]),
            shared_reference_tree=BlockPointer.unpack(fields[27]),
            key_table_tree=BlockPointer.unpack(fields[28]),
            reserved_tail=fields[29],
            superblock_digest=fields[30],
        )

    def without_slot_identity(self) -> Tuple[object, ...]:
        """Tuple of all fields that must match identically between primary and backup superblocks."""
        return (
            self.magic,
            self.format_version,
            self.flags,
            self.generation,
            self.block_bytes,
            self.metadata_page_bytes,
            self.total_blocks,
            self.free_blocks,
            self.next_subvolume_id,
            self.volume_identifier,
            self.directory_hash_salt,
            self.intent_log_start_block,
            self.intent_log_block_count,
            self.intent_log_head_block,
            self.intent_log_committed_sequence,
            self.compatible_features,
            self.incompatible_features,
            self.read_only_compatible_features,
            self.default_checksum_kind,
            self.default_compression_kind,
            self.reserved_header0,
            self.reserved_header1,
            self.backup_block_address,
            self.subvolume_tree,
            self.free_by_address_tree,
            self.free_by_size_tree,
            self.shared_reference_tree,
            self.key_table_tree,
            self.reserved_tail,
        )


def validate_superblock_bytes(
    raw_block: bytes,
    expected_slot: int,
    *,
    is_backup: bool,
    volume_bytes: int,
) -> Tuple[Optional[Superblock], Optional[str]]:
    """Validate a 1024-byte superblock slice according to GFS v1 §2."""
    if len(raw_block) < SUPERBLOCK_STRUCT.size:
        return None, "truncated superblock"
    sb_bytes = raw_block[: SUPERBLOCK_STRUCT.size]
    sb = Superblock.unpack(sb_bytes)
    if sb.magic != SUPERBLOCK_MAGIC:
        return None, f"invalid magic {sb.magic!r}"
    if sb.format_version != FORMAT_VERSION_1:
        return None, f"unsupported format_version {sb.format_version}"
    if sb.generation < 1:
        return None, f"invalid generation {sb.generation}"
    if not is_power_of_two(sb.block_bytes) or sb.block_bytes < 4096:
        return None, f"invalid block_bytes {sb.block_bytes}"
    if not is_power_of_two(sb.metadata_page_bytes) or sb.metadata_page_bytes < sb.block_bytes:
        return None, f"invalid metadata_page_bytes {sb.metadata_page_bytes}"
    if sb.total_blocks == 0 or sb.total_blocks * sb.block_bytes > volume_bytes:
        return None, f"total_blocks {sb.total_blocks} exceeds volume size {volume_bytes}"
    if sb.backup_block_address != sb.total_blocks - 1:
        return None, f"backup_block_address {sb.backup_block_address} != {sb.total_blocks - 1}"
    if is_backup:
        if sb.slot_block_address != sb.total_blocks - 1:
            return None, f"backup slot_block_address {sb.slot_block_address} != {sb.total_blocks - 1}"
    else:
        if (sb.generation & 3) != expected_slot:
            return None, f"generation {sb.generation} does not match primary slot {expected_slot}"
        if sb.slot_block_address != expected_slot:
            return None, f"slot_block_address {sb.slot_block_address} != {expected_slot}"
    expected_digest = blake3_hash(sb_bytes[:SUPERBLOCK_DIGEST_OFFSET])
    if sb.superblock_digest != expected_digest:
        return None, "superblock BLAKE3-256 digest mismatch"
    return sb, None


# ============================================================================
# 6. Merkle CoW B+Tree Builder & Image Writer
# ============================================================================

class OutOfSpaceError(RuntimeError):
    """Raised when a target volume image does not have enough blocks."""


class VolumeCorruptError(RuntimeError):
    """Raised when on-disk Merkle integrity or structural invariants fail."""


# ============================================================================
# 6a. Pure-Python Standard LZ4 Block Decompressor (Zero Dependencies)
# ============================================================================

def lz4_decompress_block(
    data: bytes | bytearray | memoryview,
    max_output_bytes: Optional[int] = None,
) -> bytes:
    """Decompress a standard raw LZ4 block (matching std/compress/lz4.asm).

    Strictly validates all length extensions, literal slices, 16-bit LE match offsets,
    overlapping RLE copies, and output size bounds, raising VolumeCorruptError on
    any truncated or malformed stream.
    """
    if max_output_bytes is not None and max_output_bytes < 0:
        raise ValueError(f"max_output_bytes must be non-negative, got {max_output_bytes}")
    view = memoryview(data).cast("B")
    src_len = len(view)
    if src_len == 0:
        return b""

    out = bytearray()
    ip = 0
    while ip < src_len:
        token = view[ip]
        ip += 1

        # 1. Decode literal length: high nibble + 255-byte extension loop
        lit_len = token >> 4
        if lit_len == 15:
            while True:
                if ip >= src_len:
                    raise VolumeCorruptError("Truncated LZ4 literal length extension")
                ext = view[ip]
                ip += 1
                lit_len += ext
                if ext != 255:
                    break

        # 2. Copy literal bytes with strict input/output bounds checking
        if ip + lit_len > src_len:
            raise VolumeCorruptError("Truncated LZ4 literal payload")
        if max_output_bytes is not None and len(out) + lit_len > max_output_bytes:
            raise VolumeCorruptError("LZ4 literal copy exceeds expected output size")
        if lit_len > 0:
            out.extend(view[ip : ip + lit_len])
            ip += lit_len

        # 3. End of block: final sequence has literals only and no match offset
        if ip == src_len:
            break

        # 4. Read 16-bit little-endian match offset (1..len(out))
        if ip + 2 > src_len:
            raise VolumeCorruptError("Truncated LZ4 match offset")
        offset = view[ip] | (view[ip + 1] << 8)
        ip += 2
        if offset == 0:
            raise VolumeCorruptError("Invalid LZ4 match offset 0")
        if offset > len(out):
            raise VolumeCorruptError(
                f"LZ4 match offset {offset} exceeds decompressed output length {len(out)}"
            )

        # 5. Decode match length: low nibble + 255-byte extension loop + 4
        match_len = token & 0x0F
        if match_len == 15:
            while True:
                if ip >= src_len:
                    raise VolumeCorruptError("Truncated LZ4 match length extension")
                ext = view[ip]
                ip += 1
                match_len += ext
                if ext != 255:
                    break
        match_len += 4

        # 6. Copy match bytes with strict output bounds checking
        if max_output_bytes is not None and len(out) + match_len > max_output_bytes:
            raise VolumeCorruptError("LZ4 match copy exceeds expected output size")

        match_pos = len(out) - offset
        if offset >= match_len:
            out.extend(out[match_pos : match_pos + match_len])
        else:
            # Overlapping RLE / short-period match: copy strictly byte-by-byte
            for _ in range(match_len):
                out.append(out[match_pos])
                match_pos += 1

    return bytes(out)


class ImageWriter:
    """Two-ended block allocator writing metadata pages upward from R and extents downward from N-1.

    Guarantees:
    - Every metadata page is naturally aligned to metadata_page_bytes.
    - Data extents pack tightly below the backup superblock with zero gaps.
    - Exactly one contiguous free extent [meta_cursor .. data_cursor) remains in the middle.
    """

    def __init__(
        self,
        image_path: Union[str, os.PathLike[str]],
        total_blocks: int,
        block_bytes: int,
        metadata_page_bytes: int,
    ) -> None:
        if not is_power_of_two(block_bytes) or block_bytes < 4096:
            raise ValueError(f"block_bytes must be a power of two >= 4096, got {block_bytes}")
        if not is_power_of_two(metadata_page_bytes) or metadata_page_bytes < block_bytes:
            raise ValueError(
                f"metadata_page_bytes must be a power of two >= block_bytes ({block_bytes}), got {metadata_page_bytes}"
            )
        self.image_path = os.fspath(image_path)
        self.total_blocks = total_blocks
        self.block_bytes = block_bytes
        self.metadata_page_bytes = metadata_page_bytes
        self.page_blocks = metadata_page_bytes // block_bytes
        self.prefix_blocks = reserved_prefix_blocks(block_bytes, metadata_page_bytes)
        if total_blocks <= self.prefix_blocks + 1:
            raise OutOfSpaceError(
                f"Volume too small: {total_blocks} blocks (minimum > {self.prefix_blocks + 1} blocks)"
            )
        self.meta_cursor = self.prefix_blocks
        self.data_cursor = total_blocks - 1  # Block total_blocks - 1 reserved for backup superblock
        self._file = open(self.image_path, "wb+")
        self._file.truncate(total_blocks * block_bytes)

    def close(self) -> None:
        if not self._file.closed:
            self._file.flush()
            self._file.close()

    def __enter__(self) -> "ImageWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def write_at_block(self, block_address: int, data: bytes) -> None:
        self._file.seek(block_address * self.block_bytes)
        self._file.write(data)

    def allocate_metadata_page(self) -> int:
        if self.meta_cursor + self.page_blocks > self.data_cursor:
            raise OutOfSpaceError("Insufficient volume space for metadata B+Tree page")
        address = self.meta_cursor
        self.meta_cursor += self.page_blocks
        return address

    def write_data_extent(
        self,
        payload: bytes,
        generation: int,
        flags: int = 0,
        *,
        compression_kind: int = COMPRESSION_NONE,
        logical_bytes: Optional[int] = None,
    ) -> Tuple[BlockPointer, int]:
        """Allocate and write a checksummed data extent, returning (BlockPointer, block_count)."""
        stored_len = len(payload)
        block_count = bytes_to_blocks(stored_len, self.block_bytes)
        if block_count == 0:
            return ZERO_BLOCK_POINTER, 0
        if compression_kind == COMPRESSION_NONE:
            if logical_bytes is not None and logical_bytes != stored_len:
                raise ValueError(
                    f"Uncompressed extent logical_bytes ({logical_bytes}) != payload length ({stored_len})"
                )
            resolved_logical_bytes = stored_len
        else:
            if logical_bytes is None or logical_bytes <= 0:
                raise ValueError("Compressed extent requires positive logical_bytes")
            resolved_logical_bytes = logical_bytes
        if self.data_cursor - block_count < self.meta_cursor:
            raise OutOfSpaceError("Insufficient volume space for data extent")
        self.data_cursor -= block_count
        address = self.data_cursor
        padded_bytes = block_count * self.block_bytes
        self.write_at_block(address, payload)
        if padded_bytes > stored_len:
            self._file.write(b"\x00" * (padded_bytes - stored_len))
        pointer = BlockPointer(
            block_address=address,
            birth_generation=generation,
            logical_bytes=resolved_logical_bytes,
            stored_bytes=stored_len,
            key_slot=0,
            flags=flags,
            checksum_kind=CHECKSUM_BLAKE3_256,
            compression_kind=compression_kind,
            reserved=0,
            digest=blake3_hash(payload),
        )
        return pointer, block_count

    def build_btree(
        self,
        tree_identifier: int,
        generation: int,
        items: Sequence[Tuple[TreeKey, bytes]],
    ) -> Tuple[BlockPointer, int]:
        """Build a multi-level Merkle CoW B+Tree from (TreeKey, value) items.

        Returns (root_block_pointer, allocated_blocks).
        """
        if not items:
            return ZERO_BLOCK_POINTER, 0

        sorted_items = sorted(items, key=lambda pair: pair[0].sort_tuple())
        for index in range(1, len(sorted_items)):
            if sorted_items[index - 1][0].sort_tuple() >= sorted_items[index][0].sort_tuple():
                raise ValueError(f"Duplicate or unsorted TreeKey in tree {tree_identifier:#x}")

        page_bytes = self.metadata_page_bytes
        max_leaf_payload = page_bytes - TREE_PAGE_HEADER_STRUCT.size
        allocated_blocks = 0

        # Step 1: Partition items into leaf pages (level 0)
        leaf_groups: List[List[Tuple[TreeKey, bytes]]] = []
        current_group: List[Tuple[TreeKey, bytes]] = []
        used_bytes = 0
        for key, value in sorted_items:
            item_cost = LEAF_SLOT_STRUCT.size + align_up_8(len(value))
            if item_cost > max_leaf_payload:
                raise ValueError(
                    f"Single leaf record ({item_cost} B) exceeds page capacity ({max_leaf_payload} B)"
                )
            if current_group and used_bytes + item_cost > max_leaf_payload:
                leaf_groups.append(current_group)
                current_group = []
                used_bytes = 0
            current_group.append((key, value))
            used_bytes += item_cost
        if current_group:
            leaf_groups.append(current_group)

        # Emit all leaf pages
        current_level_nodes: List[Tuple[TreeKey, BlockPointer]] = []
        for group in leaf_groups:
            address = self.allocate_metadata_page()
            allocated_blocks += self.page_blocks
            page = bytearray(page_bytes)
            slot_offset = TREE_PAGE_HEADER_STRUCT.size
            value_cursor = page_bytes
            for key, value in group:
                vlen = len(value)
                if vlen > 0:
                    value_offset = align_down_8(value_cursor - vlen)
                    page[value_offset : value_offset + vlen] = value
                    value_cursor = value_offset
                else:
                    value_offset = value_cursor
                slot = LeafSlot(key=key, value_offset=value_offset, value_bytes=vlen)
                page[slot_offset : slot_offset + LEAF_SLOT_STRUCT.size] = slot.pack()
                slot_offset += LEAF_SLOT_STRUCT.size

            assert slot_offset <= value_cursor
            header = TreePageHeader(
                magic=TREE_PAGE_MAGIC,
                generation=generation,
                self_block_address=address,
                tree_identifier=tree_identifier,
                key_slot=0,
                entry_count=len(group),
                free_start_offset=slot_offset,
                free_end_offset=value_cursor,
                reclaimable_free_bytes=value_cursor - slot_offset,
                level=0,
            )
            page[0 : TREE_PAGE_HEADER_STRUCT.size] = header.pack()
            page_raw = bytes(page)
            self.write_at_block(address, page_raw)
            pointer = BlockPointer(
                block_address=address,
                birth_generation=generation,
                logical_bytes=page_bytes,
                stored_bytes=page_bytes,
                key_slot=0,
                flags=POINTER_FLAG_METADATA,
                checksum_kind=CHECKSUM_BLAKE3_256,
                compression_kind=COMPRESSION_NONE,
                reserved=0,
                digest=blake3_hash(page_raw),
            )
            current_level_nodes.append((group[0][0], pointer))

        # Step 2: Build internal index levels (level 1, 2, 3, ...) until a single root remains
        max_fanout = (page_bytes - TREE_PAGE_HEADER_STRUCT.size) // INTERNAL_ENTRY_STRUCT.size
        if max_fanout < 2:
            raise ValueError(f"Metadata page size {page_bytes} too small for internal B+Tree nodes")

        level = 1
        while len(current_level_nodes) > 1:
            internal_groups: List[List[Tuple[TreeKey, BlockPointer]]] = []
            for start in range(0, len(current_level_nodes), max_fanout):
                internal_groups.append(current_level_nodes[start : start + max_fanout])
            # Rebalance last two groups if the final internal page would have only 1 child
            if len(internal_groups) >= 2 and len(internal_groups[-1]) == 1:
                combined = internal_groups[-2] + internal_groups[-1]
                midpoint = len(combined) // 2
                internal_groups[-2] = combined[:midpoint]
                internal_groups[-1] = combined[midpoint:]

            next_level_nodes: List[Tuple[TreeKey, BlockPointer]] = []
            for group in internal_groups:
                address = self.allocate_metadata_page()
                allocated_blocks += self.page_blocks
                page = bytearray(page_bytes)
                entry_offset = TREE_PAGE_HEADER_STRUCT.size
                for min_key, child_ptr in group:
                    entry = InternalEntry(minimum_key=min_key, child=child_ptr)
                    page[entry_offset : entry_offset + INTERNAL_ENTRY_STRUCT.size] = entry.pack()
                    entry_offset += INTERNAL_ENTRY_STRUCT.size
                header = TreePageHeader(
                    magic=TREE_PAGE_MAGIC,
                    generation=generation,
                    self_block_address=address,
                    tree_identifier=tree_identifier,
                    key_slot=0,
                    entry_count=len(group),
                    free_start_offset=entry_offset,
                    free_end_offset=page_bytes,
                    reclaimable_free_bytes=page_bytes - entry_offset,
                    level=level,
                )
                page[0 : TREE_PAGE_HEADER_STRUCT.size] = header.pack()
                page_raw = bytes(page)
                self.write_at_block(address, page_raw)
                pointer = BlockPointer(
                    block_address=address,
                    birth_generation=generation,
                    logical_bytes=page_bytes,
                    stored_bytes=page_bytes,
                    key_slot=0,
                    flags=POINTER_FLAG_METADATA,
                    checksum_kind=CHECKSUM_BLAKE3_256,
                    compression_kind=COMPRESSION_NONE,
                    reserved=0,
                    digest=blake3_hash(page_raw),
                )
                next_level_nodes.append((group[0][0], pointer))
            current_level_nodes = next_level_nodes
            level += 1

        return current_level_nodes[0][1], allocated_blocks


# ============================================================================
# 7. High-Level Volume Builder (Supports Format, Pack & Programmatic Trees)
# ============================================================================

@dataclass
class _PendingObject:
    object_id: int
    parent_object_id: int
    kind: int
    created_nanoseconds: int
    modified_nanoseconds: int
    flags: int = 0
    inline_or_data: Optional[bytes] = None
    source_host_path: Optional[str] = None
    size_bytes: int = 0
    children: Dict[bytes, int] = field(default_factory=dict)
    attributes: Dict[bytes, bytes] = field(default_factory=dict)


class VolumeBuilder:
    """In-memory staging builder that commits a complete GFS v1 image cleanly."""

    def __init__(
        self,
        *,
        block_bytes: int = DEFAULT_BLOCK_BYTES,
        metadata_page_bytes: int = DEFAULT_METADATA_PAGE_BYTES,
        label: Optional[str] = None,
        volume_identifier: Optional[bytes] = None,
        directory_hash_salt: Optional[int] = None,
        now_nanoseconds: Optional[int] = None,
    ) -> None:
        if not is_power_of_two(block_bytes) or block_bytes < 4096:
            raise ValueError(f"block_bytes must be a power of two >= 4096, got {block_bytes}")
        if not is_power_of_two(metadata_page_bytes) or metadata_page_bytes < block_bytes:
            raise ValueError(
                f"metadata_page_bytes must be a power of two >= block_bytes ({block_bytes}), got {metadata_page_bytes}"
            )
        self.block_bytes = block_bytes
        self.metadata_page_bytes = metadata_page_bytes
        self.inline_limit = metadata_page_bytes // 4
        self.volume_identifier = volume_identifier if volume_identifier is not None else uuid.uuid4().bytes
        if len(self.volume_identifier) != 16:
            raise ValueError("volume_identifier must be 16 bytes")
        if directory_hash_salt is None:
            salt = secrets.randbits(64)
            directory_hash_salt = salt if salt != 0 else 0x4746_5331_5341_4C54
        self.directory_hash_salt = directory_hash_salt
        timestamp = time.time_ns() if now_nanoseconds is None else now_nanoseconds

        self.objects: Dict[int, _PendingObject] = {
            ROOT_DIRECTORY_ID: _PendingObject(
                object_id=ROOT_DIRECTORY_ID,
                parent_object_id=ROOT_DIRECTORY_ID,
                kind=OBJECT_KIND_DIRECTORY,
                created_nanoseconds=timestamp,
                modified_nanoseconds=timestamp,
            )
        }
        self.next_object_id = ROOT_DIRECTORY_ID + 1
        if label is not None:
            self.set_volume_label(label)

    def set_volume_label(self, label: str) -> None:
        self.set_attribute(ROOT_DIRECTORY_ID, VOLUME_LABEL_ATTRIBUTE, label.encode("utf-8"))

    def set_attribute(self, object_id: int, name: bytes, value: bytes) -> None:
        if not name:
            raise ValueError("Attribute name must not be empty")
        self.objects[object_id].attributes[name] = value

    def create_directory(
        self,
        parent_object_id: int,
        name: bytes,
        *,
        flags: int = 0,
        created_nanoseconds: Optional[int] = None,
        modified_nanoseconds: Optional[int] = None,
    ) -> int:
        validate_entry_name(name)
        parent = self.objects[parent_object_id]
        if parent.kind != OBJECT_KIND_DIRECTORY:
            raise ValueError(f"Parent object {parent_object_id} is not a directory")
        if name in parent.children:
            raise ValueError(f"Duplicate directory entry {name!r} in directory {parent_object_id}")
        now_ns = time.time_ns()
        created = now_ns if created_nanoseconds is None else created_nanoseconds
        modified = created if modified_nanoseconds is None else modified_nanoseconds
        object_id = self.next_object_id
        self.next_object_id += 1
        self.objects[object_id] = _PendingObject(
            object_id=object_id,
            parent_object_id=parent_object_id,
            kind=OBJECT_KIND_DIRECTORY,
            created_nanoseconds=created,
            modified_nanoseconds=modified,
            flags=flags,
        )
        parent.children[name] = object_id
        return object_id

    def create_file(
        self,
        parent_object_id: int,
        name: bytes,
        data: bytes = b"",
        *,
        source_host_path: Optional[str] = None,
        size_bytes: Optional[int] = None,
        flags: int = 0,
        created_nanoseconds: Optional[int] = None,
        modified_nanoseconds: Optional[int] = None,
    ) -> int:
        validate_entry_name(name)
        parent = self.objects[parent_object_id]
        if parent.kind != OBJECT_KIND_DIRECTORY:
            raise ValueError(f"Parent object {parent_object_id} is not a directory")
        if name in parent.children:
            raise ValueError(f"Duplicate directory entry {name!r} in directory {parent_object_id}")
        now_ns = time.time_ns()
        created = now_ns if created_nanoseconds is None else created_nanoseconds
        modified = created if modified_nanoseconds is None else modified_nanoseconds
        object_id = self.next_object_id
        self.next_object_id += 1
        if source_host_path is not None:
            actual_size = os.path.getsize(source_host_path) if size_bytes is None else size_bytes
            self.objects[object_id] = _PendingObject(
                object_id=object_id,
                parent_object_id=parent_object_id,
                kind=OBJECT_KIND_FILE,
                created_nanoseconds=created,
                modified_nanoseconds=modified,
                flags=flags,
                inline_or_data=None,
                source_host_path=source_host_path,
                size_bytes=actual_size,
            )
        else:
            raw_bytes = bytes(data)
            self.objects[object_id] = _PendingObject(
                object_id=object_id,
                parent_object_id=parent_object_id,
                kind=OBJECT_KIND_FILE,
                created_nanoseconds=created,
                modified_nanoseconds=modified,
                flags=flags,
                inline_or_data=raw_bytes,
                source_host_path=None,
                size_bytes=len(raw_bytes),
            )
        parent.children[name] = object_id
        return object_id

    def resolve_path(self, path: str) -> int:
        """Resolve a staged volume path to its object_id."""
        segments = split_volume_path(path)
        current_id = ROOT_DIRECTORY_ID
        for segment in segments:
            current_obj = self.objects[current_id]
            if current_obj.kind != OBJECT_KIND_DIRECTORY:
                raise NotADirectoryError(f"Path component is not a directory in {path!r}")
            child_id = current_obj.children.get(segment)
            if child_id is None:
                raise FileNotFoundError(f"Staged volume path not found: {path!r}")
            current_id = child_id
        return current_id

    def _ensure_directory_segments(
        self,
        segments: Sequence[bytes],
        *,
        created_nanoseconds: Optional[int] = None,
        modified_nanoseconds: Optional[int] = None,
    ) -> int:
        current_id = ROOT_DIRECTORY_ID
        for segment in segments:
            current_obj = self.objects[current_id]
            existing_id = current_obj.children.get(segment)
            if existing_id is not None:
                existing_obj = self.objects[existing_id]
                if existing_obj.kind != OBJECT_KIND_DIRECTORY:
                    raise ValueError(
                        f"Cannot create directory {segment.decode('utf-8')!r}: collides with existing file"
                    )
                current_id = existing_id
            else:
                current_id = self.create_directory(
                    current_id,
                    segment,
                    created_nanoseconds=created_nanoseconds,
                    modified_nanoseconds=modified_nanoseconds,
                )
        return current_id

    def ensure_directory(
        self,
        path: str,
        *,
        flags: int = 0,
        created_nanoseconds: Optional[int] = None,
        modified_nanoseconds: Optional[int] = None,
    ) -> int:
        """Create a directory path (and any missing parents) idempotently, returning its object_id."""
        segments = split_volume_path(path)
        if not segments:
            raise ValueError(f"Directory path must not be empty or root: {path!r}")
        dir_id = self._ensure_directory_segments(
            segments,
            created_nanoseconds=created_nanoseconds,
            modified_nanoseconds=modified_nanoseconds,
        )
        if flags:
            self.objects[dir_id].flags |= flags
        return dir_id

    def seed_file(
        self,
        volume_path: str,
        data: Optional[Union[bytes, bytearray]] = None,
        *,
        source_host_path: Optional[Union[str, os.PathLike[str]]] = None,
        flags: int = 0,
        immutable: bool = False,
        created_nanoseconds: Optional[int] = None,
        modified_nanoseconds: Optional[int] = None,
    ) -> int:
        """Stage a file at volume_path (auto-creating missing parent directories)."""
        segments = split_volume_path(volume_path)
        if not segments:
            raise ValueError(f"Invalid volume file path: {volume_path!r}")
        if source_host_path is not None and data is not None:
            raise ValueError("Provide either data or source_host_path, not both")

        parent_id = self._ensure_directory_segments(segments[:-1])
        obj_flags = flags | (OBJECT_FLAG_IMMUTABLE if immutable else 0)
        if source_host_path is not None:
            host_path = os.fspath(source_host_path)
            host_stat = os.stat(host_path)
            if not stat.S_ISREG(host_stat.st_mode):
                raise ValueError(f"Seed source is not a regular file: {host_path}")
            created = host_stat.st_mtime_ns if created_nanoseconds is None else created_nanoseconds
            modified = host_stat.st_mtime_ns if modified_nanoseconds is None else modified_nanoseconds
            return self.create_file(
                parent_id,
                segments[-1],
                source_host_path=host_path,
                size_bytes=host_stat.st_size,
                flags=obj_flags,
                created_nanoseconds=created,
                modified_nanoseconds=modified,
            )

        payload = b"" if data is None else bytes(data)
        return self.create_file(
            parent_id,
            segments[-1],
            payload,
            flags=obj_flags,
            created_nanoseconds=created_nanoseconds,
            modified_nanoseconds=modified_nanoseconds,
        )

    def seed_directory(
        self,
        dst_rel_path: str,
        src_dir: Union[str, os.PathLike[str]],
        immutable: bool = False,
    ) -> int:
        """Recursively stage host directory src_dir into dst_rel_path (skipping '.git')."""
        src_dir_str = os.fspath(src_dir)
        if not os.path.exists(src_dir_str):
            raise FileNotFoundError(f"Seed source directory does not exist: {src_dir_str}")
        if not os.path.isdir(src_dir_str):
            raise NotADirectoryError(f"Seed source is not a directory: {src_dir_str}")

        segments = split_volume_path(dst_rel_path)
        if not segments:
            raise ValueError(f"Directory path must not be empty or root: {dst_rel_path!r}")

        src_stat = os.stat(src_dir_str)
        obj_flags = OBJECT_FLAG_IMMUTABLE if immutable else 0
        parent_id = self._ensure_directory_segments(segments[:-1])
        dst_name = segments[-1]
        parent_obj = self.objects[parent_id]
        existing_id = parent_obj.children.get(dst_name)
        if existing_id is not None:
            existing_obj = self.objects[existing_id]
            if existing_obj.kind != OBJECT_KIND_DIRECTORY:
                raise ValueError(
                    f"Cannot seed directory into {dst_rel_path!r}: collides with existing file"
                )
            dst_dir_id = existing_id
            if obj_flags:
                existing_obj.flags |= obj_flags
        else:
            dst_dir_id = self.create_directory(
                parent_id,
                dst_name,
                flags=obj_flags,
                created_nanoseconds=src_stat.st_mtime_ns,
                modified_nanoseconds=src_stat.st_mtime_ns,
            )

        stack: List[Tuple[str, int]] = [(src_dir_str, dst_dir_id)]
        while stack:
            current_path, current_dir_id = stack.pop()
            with os.scandir(current_path) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
            for entry in entries:
                if entry.name == ".git":
                    continue
                entry_stat = entry.stat(follow_symlinks=False)
                name_bytes = entry.name.encode("utf-8")
                if entry.is_dir(follow_symlinks=False):
                    current_obj = self.objects[current_dir_id]
                    existing_child_id = current_obj.children.get(name_bytes)
                    if existing_child_id is not None:
                        existing_child = self.objects[existing_child_id]
                        if existing_child.kind != OBJECT_KIND_DIRECTORY:
                            raise ValueError(
                                f"Cannot create directory {entry.name!r}: collides with existing file"
                            )
                        child_id = existing_child_id
                        if obj_flags:
                            existing_child.flags |= obj_flags
                    else:
                        child_id = self.create_directory(
                            current_dir_id,
                            name_bytes,
                            flags=obj_flags,
                            created_nanoseconds=entry_stat.st_mtime_ns,
                            modified_nanoseconds=entry_stat.st_mtime_ns,
                        )
                    stack.append((entry.path, child_id))
                elif entry.is_file(follow_symlinks=False):
                    self.create_file(
                        current_dir_id,
                        name_bytes,
                        source_host_path=entry.path,
                        size_bytes=entry_stat.st_size,
                        flags=obj_flags,
                        created_nanoseconds=entry_stat.st_mtime_ns,
                        modified_nanoseconds=entry_stat.st_mtime_ns,
                    )
                else:
                    raise ValueError(f"Unsupported non-regular filesystem entry: {entry.path}")
        return dst_dir_id

    def set_immutable(self, path: str, *, require_directory: bool = False) -> int:
        """Mark a staged file or directory at path with OBJECT_FLAG_IMMUTABLE."""
        object_id = self.resolve_path(path)
        obj = self.objects[object_id]
        if require_directory and obj.kind != OBJECT_KIND_DIRECTORY:
            raise NotADirectoryError(f"Immutable directory path is not a directory: {path!r}")
        obj.flags |= OBJECT_FLAG_IMMUTABLE
        return object_id

    def pack_host_directory(self, source_dir: Union[str, os.PathLike[str]]) -> None:
        """Iteratively stage all regular files and subdirectories from source_dir into root."""
        source_dir_str = os.fspath(source_dir)
        if not os.path.isdir(source_dir_str):
            raise FileNotFoundError(f"Source directory does not exist: {source_dir_str}")
        root_stat = os.stat(source_dir_str)
        root_obj = self.objects[ROOT_DIRECTORY_ID]
        root_obj.created_nanoseconds = root_stat.st_mtime_ns
        root_obj.modified_nanoseconds = root_stat.st_mtime_ns

        stack: List[Tuple[str, int]] = [(source_dir_str, ROOT_DIRECTORY_ID)]
        while stack:
            current_path, current_dir_id = stack.pop()
            with os.scandir(current_path) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
            for entry in entries:
                entry_stat = entry.stat(follow_symlinks=False)
                name_bytes = entry.name.encode("utf-8")
                if entry.is_dir(follow_symlinks=False):
                    child_id = self.create_directory(
                        current_dir_id,
                        name_bytes,
                        created_nanoseconds=entry_stat.st_mtime_ns,
                        modified_nanoseconds=entry_stat.st_mtime_ns,
                    )
                    stack.append((entry.path, child_id))
                elif entry.is_file(follow_symlinks=False):
                    self.create_file(
                        current_dir_id,
                        name_bytes,
                        source_host_path=entry.path,
                        size_bytes=entry_stat.st_size,
                        created_nanoseconds=entry_stat.st_mtime_ns,
                        modified_nanoseconds=entry_stat.st_mtime_ns,
                    )
                else:
                    raise ValueError(f"Unsupported non-regular filesystem entry: {entry.path}")

    def estimate_minimum_bytes(self) -> int:
        """Estimate comfortable volume image byte size with headroom when --size is omitted."""
        data_blocks = 0
        leaf_bytes = 0
        for obj in self.objects.values():
            leaf_bytes += LEAF_SLOT_STRUCT.size + align_up_8(DIRECTORY_RECORD_STRUCT.size)
            if obj.kind == OBJECT_KIND_FILE:
                if obj.size_bytes <= self.inline_limit:
                    if obj.size_bytes > 0:
                        leaf_bytes += LEAF_SLOT_STRUCT.size + align_up_8(obj.size_bytes)
                else:
                    remaining = obj.size_bytes
                    while remaining > 0:
                        chunk = min(remaining, MAX_EXTENT_BYTES)
                        data_blocks += bytes_to_blocks(chunk, self.block_bytes)
                        leaf_bytes += LEAF_SLOT_STRUCT.size + align_up_8(EXTENT_RECORD_STRUCT.size)
                        remaining -= chunk
            for name in obj.children:
                if len(name) <= self.inline_limit:
                    leaf_bytes += LEAF_SLOT_STRUCT.size + align_up_8(DIRECTORY_ENTRY_RECORD_STRUCT.size + len(name))
                else:
                    data_blocks += bytes_to_blocks(len(name), self.block_bytes)
                    leaf_bytes += LEAF_SLOT_STRUCT.size + align_up_8(
                        DIRECTORY_ENTRY_RECORD_STRUCT.size + BLOCK_POINTER_STRUCT.size
                    )
            for attr_name, attr_val in obj.attributes.items():
                if len(attr_name) > self.inline_limit:
                    data_blocks += bytes_to_blocks(len(attr_name), self.block_bytes)
                if len(attr_val) > self.inline_limit:
                    data_blocks += bytes_to_blocks(len(attr_val), self.block_bytes)
                leaf_bytes += LEAF_SLOT_STRUCT.size + align_up_8(
                    ATTRIBUTE_RECORD_STRUCT.size
                    + (BLOCK_POINTER_STRUCT.size if len(attr_name) > self.inline_limit else len(attr_name))
                    + (BLOCK_POINTER_STRUCT.size if len(attr_val) > self.inline_limit else len(attr_val))
                )

        usable_per_page = self.metadata_page_bytes - TREE_PAGE_HEADER_STRUCT.size
        estimated_leaf_pages = max(1, (leaf_bytes + usable_per_page - 1) // usable_per_page)
        estimated_tree_pages = estimated_leaf_pages * 2 + 16
        page_blocks = self.metadata_page_bytes // self.block_bytes
        prefix = reserved_prefix_blocks(self.block_bytes, self.metadata_page_bytes)
        min_blocks = prefix + 1 + data_blocks + estimated_tree_pages * page_blocks
        # Add generous free space headroom (at least 64 blocks or +25%)
        total_blocks = min_blocks + max(64, min_blocks // 4)
        # Round up to multiple of page_blocks
        if total_blocks % page_blocks != 0:
            total_blocks += page_blocks - (total_blocks % page_blocks)
        return total_blocks * self.block_bytes

    def write_image(
        self,
        image_path: Union[str, os.PathLike[str]],
        size_bytes: Optional[int] = None,
    ) -> Superblock:
        """Write the complete GFS v1 volume image to disk and return the committed primary Superblock."""
        if size_bytes is None:
            size_bytes = self.estimate_minimum_bytes()
        if size_bytes % self.block_bytes != 0:
            raise ValueError(
                f"Volume size ({size_bytes} B) must be an exact multiple of block_bytes ({self.block_bytes} B)"
            )
        total_blocks = size_bytes // self.block_bytes
        generation = 1

        with ImageWriter(image_path, total_blocks, self.block_bytes, self.metadata_page_bytes) as writer:
            records: List[Tuple[TreeKey, bytes]] = []
            subvolume_data_blocks = 0
            allocated_bytes_by_object: Dict[int, int] = {}
            object_flags_by_object: Dict[int, int] = {}

            # 1. Stage file payloads (inline or multi-extent <= 1 MiB)
            for object_id, obj in self.objects.items():
                if obj.kind != OBJECT_KIND_FILE:
                    allocated_bytes_by_object[object_id] = 0
                    object_flags_by_object[object_id] = obj.flags
                    continue

                if obj.size_bytes <= self.inline_limit:
                    object_flags_by_object[object_id] = obj.flags | OBJECT_FLAG_INLINE_DATA
                    allocated_bytes_by_object[object_id] = obj.size_bytes
                    if obj.size_bytes > 0:
                        if obj.source_host_path is not None:
                            with open(obj.source_host_path, "rb") as src:
                                payload = src.read()
                        else:
                            payload = obj.inline_or_data if obj.inline_or_data is not None else b""
                        assert len(payload) == obj.size_bytes
                        records.append((TreeKey(object_id, RECORD_INLINE_DATA, 0, 0), payload))
                else:
                    object_flags_by_object[object_id] = obj.flags & ~OBJECT_FLAG_INLINE_DATA
                    file_allocated_bytes = 0
                    file_offset = 0
                    if obj.source_host_path is not None:
                        with open(obj.source_host_path, "rb") as src:
                            while file_offset < obj.size_bytes:
                                chunk = src.read(min(MAX_EXTENT_BYTES, obj.size_bytes - file_offset))
                                if not chunk:
                                    break
                                ptr, blocks = writer.write_data_extent(chunk, generation)
                                subvolume_data_blocks += blocks
                                file_allocated_bytes += blocks * self.block_bytes
                                extent_rec = ExtentRecord(
                                    pointer=ptr,
                                    slice_offset_bytes=0,
                                    slice_length_bytes=len(chunk),
                                    reference_generation=generation,
                                )
                                records.append((TreeKey(object_id, RECORD_EXTENT, file_offset, 0), extent_rec.pack()))
                                file_offset += len(chunk)
                    else:
                        full_data = obj.inline_or_data if obj.inline_or_data is not None else b""
                        while file_offset < obj.size_bytes:
                            chunk = full_data[file_offset : file_offset + MAX_EXTENT_BYTES]
                            ptr, blocks = writer.write_data_extent(chunk, generation)
                            subvolume_data_blocks += blocks
                            file_allocated_bytes += blocks * self.block_bytes
                            extent_rec = ExtentRecord(
                                pointer=ptr,
                                slice_offset_bytes=0,
                                slice_length_bytes=len(chunk),
                                reference_generation=generation,
                            )
                            records.append((TreeKey(object_id, RECORD_EXTENT, file_offset, 0), extent_rec.pack()))
                            file_offset += len(chunk)
                    if file_offset != obj.size_bytes:
                        raise IOError(f"Short read while staging file object {object_id}")
                    allocated_bytes_by_object[object_id] = file_allocated_bytes

            # 2. Compute exact recursive DirectoryStatistics iteratively (post-order BFS reversal)
            order: List[int] = []
            bfs_queue: List[int] = [ROOT_DIRECTORY_ID]
            queue_index = 0
            while queue_index < len(bfs_queue):
                current_id = bfs_queue[queue_index]
                queue_index += 1
                order.append(current_id)
                current_obj = self.objects[current_id]
                if current_obj.kind == OBJECT_KIND_DIRECTORY:
                    for child_id in current_obj.children.values():
                        bfs_queue.append(child_id)

            stats_by_dir: Dict[int, DirectoryStatistics] = {}
            for object_id in reversed(order):
                obj = self.objects[object_id]
                if obj.kind != OBJECT_KIND_DIRECTORY:
                    continue
                direct_children = len(obj.children)
                desc_files = 0
                desc_dirs = 0
                total_logical = 0
                total_physical = 0
                latest_mod = obj.modified_nanoseconds
                for child_id in obj.children.values():
                    child = self.objects[child_id]
                    if child.kind == OBJECT_KIND_FILE:
                        desc_files += 1
                        total_logical += child.size_bytes
                        total_physical += allocated_bytes_by_object[child_id]
                        if child.modified_nanoseconds > latest_mod:
                            latest_mod = child.modified_nanoseconds
                    else:
                        child_stats = stats_by_dir[child_id]
                        desc_dirs += 1 + child_stats.descendant_directories
                        desc_files += child_stats.descendant_files
                        total_logical += child_stats.logical_bytes
                        total_physical += child_stats.physical_bytes
                        if child_stats.latest_modified_nanoseconds > latest_mod:
                            latest_mod = child_stats.latest_modified_nanoseconds
                stats_by_dir[object_id] = DirectoryStatistics(
                    direct_child_count=direct_children,
                    descendant_files=desc_files,
                    descendant_directories=desc_dirs,
                    logical_bytes=total_logical,
                    physical_bytes=total_physical,
                    subtree_quota_bytes=0,
                    latest_modified_nanoseconds=latest_mod,
                )

            # 3. Emit ObjectRecord / DirectoryRecord, DirectoryEntryRecord, and AttributeRecord
            for object_id, obj in self.objects.items():
                obj_rec = ObjectRecord(
                    parent_object_id=obj.parent_object_id,
                    size_bytes=obj.size_bytes if obj.kind == OBJECT_KIND_FILE else 0,
                    allocated_bytes=allocated_bytes_by_object[object_id],
                    created_nanoseconds=obj.created_nanoseconds,
                    modified_nanoseconds=obj.modified_nanoseconds,
                    created_generation=generation,
                    modified_generation=generation,
                    key_slot=0,
                    content_version=1,
                    attribute_count=len(obj.attributes),
                    kind=obj.kind,
                    flags=object_flags_by_object[object_id],
                )
                if obj.kind == OBJECT_KIND_DIRECTORY:
                    dir_rec = DirectoryRecord(object=obj_rec, statistics=stats_by_dir[object_id])
                    records.append((TreeKey(object_id, RECORD_OBJECT, 0, 0), dir_rec.pack()))

                    # Directory entries with deterministic collision sequence per hash
                    used_sequences: Dict[int, int] = {}
                    for child_name in sorted(obj.children.keys()):
                        child_id = obj.children[child_name]
                        child_obj = self.objects[child_id]
                        name_hash = compute_key_hash(self.directory_hash_salt, child_name)
                        seq = used_sequences.get(name_hash, 0)
                        used_sequences[name_hash] = seq + 1
                        if len(child_name) <= self.inline_limit:
                            entry_header = DirectoryEntryRecord(
                                child_object_id=child_id,
                                name_bytes=len(child_name),
                                child_kind=child_obj.kind,
                                flags=0,
                            )
                            payload = entry_header.pack() + child_name
                        else:
                            name_ptr, blocks = writer.write_data_extent(child_name, generation)
                            subvolume_data_blocks += blocks
                            entry_header = DirectoryEntryRecord(
                                child_object_id=child_id,
                                name_bytes=len(child_name),
                                child_kind=child_obj.kind,
                                flags=ENTRY_FLAG_EXTERNAL_NAME,
                            )
                            payload = entry_header.pack() + name_ptr.pack()
                        records.append((TreeKey(object_id, RECORD_DIRECTORY_ENTRY, name_hash, seq), payload))
                else:
                    records.append((TreeKey(object_id, RECORD_OBJECT, 0, 0), obj_rec.pack()))

                # Extended attributes
                attr_sequences: Dict[int, int] = {}
                for attr_name in sorted(obj.attributes.keys()):
                    attr_value = obj.attributes[attr_name]
                    attr_hash = compute_key_hash(self.directory_hash_salt, attr_name)
                    seq = attr_sequences.get(attr_hash, 0)
                    attr_sequences[attr_hash] = seq + 1

                    external_name = len(attr_name) > self.inline_limit
                    external_value = len(attr_value) > self.inline_limit
                    if not external_name and not external_value:
                        if ATTRIBUTE_RECORD_STRUCT.size + len(attr_name) + len(attr_value) > self.metadata_page_bytes // 2:
                            if len(attr_value) >= len(attr_name):
                                external_value = True
                            else:
                                external_name = True

                    attr_flags = 0
                    payload_parts: List[bytes] = []
                    inline_parts: List[bytes] = []
                    if external_name:
                        attr_flags |= ATTRIBUTE_FLAG_EXTERNAL_NAME
                        ptr, blocks = writer.write_data_extent(attr_name, generation)
                        subvolume_data_blocks += blocks
                        payload_parts.append(ptr.pack())
                    else:
                        inline_parts.append(attr_name)

                    if external_value:
                        attr_flags |= ATTRIBUTE_FLAG_EXTERNAL_VALUE
                        ptr, blocks = writer.write_data_extent(attr_value, generation)
                        subvolume_data_blocks += blocks
                        payload_parts.append(ptr.pack())
                    else:
                        inline_parts.append(attr_value)

                    attr_header = AttributeRecord(
                        name_bytes=len(attr_name),
                        value_bytes=len(attr_value),
                        flags=attr_flags,
                    )
                    full_payload = attr_header.pack() + b"".join(payload_parts) + b"".join(inline_parts)
                    records.append((TreeKey(object_id, RECORD_ATTRIBUTE, attr_hash, seq), full_payload))

            # 4. Build root subvolume Object B+Tree (tree_identifier = ROOT_SUBVOLUME_ID = 1)
            root_tree_ptr, root_tree_blocks = writer.build_btree(ROOT_SUBVOLUME_ID, generation, records)

            # 5. Build SubvolumeTree (tree_identifier = TREE_ID_SUBVOLUMES)
            subvolume_used_bytes = (subvolume_data_blocks + root_tree_blocks) * self.block_bytes
            root_subvol = SubvolumeRecord(
                subvolume_id=ROOT_SUBVOLUME_ID,
                parent_snapshot_id=0,
                snapshot_generation=0,
                previous_snapshot_generation=0,
                next_object_id=self.next_object_id,
                default_key_slot=0,
                quota_bytes=0,
                used_bytes=subvolume_used_bytes,
                flags=0,
                reserved=0,
                root_tree=root_tree_ptr,
                deadlist_tree=ZERO_BLOCK_POINTER,
            )
            subvol_items = [(TreeKey(ROOT_SUBVOLUME_ID, RECORD_SUBVOLUME, 0, 0), root_subvol.pack())]
            subvolume_tree_ptr, _subvol_blocks = writer.build_btree(TREE_ID_SUBVOLUMES, generation, subvol_items)

            # 6. Build FreeByAddressTree and FreeBySizeTree for exact remaining blocks [meta_cursor .. data_cursor)
            remaining_blocks = writer.data_cursor - writer.meta_cursor
            if remaining_blocks == 0:
                free_by_address_ptr = ZERO_BLOCK_POINTER
                free_by_size_ptr = ZERO_BLOCK_POINTER
                free_block_count = 0
            elif remaining_blocks > 2 * writer.page_blocks:
                free_start = writer.meta_cursor + 2 * writer.page_blocks
                free_block_count = writer.data_cursor - free_start
                free_by_address_items = [
                    (TreeKey(free_start, RECORD_FREE_BY_ADDRESS, 0, 0), U64_STRUCT.pack(free_block_count))
                ]
                free_by_size_items = [
                    (TreeKey(free_block_count, RECORD_FREE_BY_SIZE, free_start, 0), b"")
                ]
                free_by_address_ptr, fba_blocks = writer.build_btree(
                    TREE_ID_FREE_BY_ADDRESS, generation, free_by_address_items
                )
                free_by_size_ptr, fbs_blocks = writer.build_btree(
                    TREE_ID_FREE_BY_SIZE, generation, free_by_size_items
                )
                assert fba_blocks == writer.page_blocks and fbs_blocks == writer.page_blocks
                assert writer.meta_cursor == free_start
            else:
                raise OutOfSpaceError(
                    f"Insufficient space for free-space B+Trees ({remaining_blocks} blocks left, "
                    f"need 0 or > {2 * writer.page_blocks} blocks)"
                )

            # 7. Write Primary Superblock (Slot generation & 3 = Slot 1) and Backup Superblock (total_blocks - 1)
            primary_slot = generation & 3
            backup_block = total_blocks - 1
            primary_sb = Superblock(
                magic=SUPERBLOCK_MAGIC,
                format_version=FORMAT_VERSION_1,
                flags=VOLUME_FLAG_CLEAN_UNMOUNT,
                generation=generation,
                slot_block_address=primary_slot,
                block_bytes=self.block_bytes,
                metadata_page_bytes=self.metadata_page_bytes,
                total_blocks=total_blocks,
                free_blocks=free_block_count,
                next_subvolume_id=ROOT_SUBVOLUME_ID + 1,
                volume_identifier=self.volume_identifier,
                directory_hash_salt=self.directory_hash_salt,
                intent_log_start_block=0,
                intent_log_block_count=0,
                intent_log_head_block=0,
                intent_log_committed_sequence=0,
                compatible_features=0,
                incompatible_features=0,
                read_only_compatible_features=0,
                default_checksum_kind=CHECKSUM_BLAKE3_256,
                default_compression_kind=COMPRESSION_NONE,
                reserved_header0=0,
                reserved_header1=0,
                backup_block_address=backup_block,
                subvolume_tree=subvolume_tree_ptr,
                free_by_address_tree=free_by_address_ptr,
                free_by_size_tree=free_by_size_ptr,
                shared_reference_tree=ZERO_BLOCK_POINTER,
                key_table_tree=ZERO_BLOCK_POINTER,
            )
            primary_raw = primary_sb.pack_with_digest()
            writer.write_at_block(primary_slot, primary_raw + b"\x00" * (self.block_bytes - len(primary_raw)))

            backup_sb = Superblock(
                **{
                    **primary_sb.__dict__,
                    "slot_block_address": backup_block,
                }
            )
            backup_raw = backup_sb.pack_with_digest()
            writer.write_at_block(backup_block, backup_raw + b"\x00" * (self.block_bytes - len(backup_raw)))
            return Superblock.unpack(primary_raw)


def _stage_seed_entries(
    builder: VolumeBuilder,
    entries: Sequence[Tuple[str, Union[bytes, bytearray, str, os.PathLike[str]]]],
    *,
    immutable: bool,
) -> None:
    for volume_path, payload_or_path in entries:
        if isinstance(payload_or_path, (bytes, bytearray)):
            builder.seed_file(volume_path, data=payload_or_path, immutable=immutable)
        else:
            builder.seed_file(volume_path, source_host_path=payload_or_path, immutable=immutable)


def build_gfs_image(
    image_path: Union[str, os.PathLike[str]],
    *,
    size_bytes: Optional[int] = None,
    total_blocks: Optional[int] = None,
    block_bytes: int = DEFAULT_BLOCK_BYTES,
    metadata_page_bytes: int = DEFAULT_METADATA_PAGE_BYTES,
    label: Optional[str] = None,
    source_dir: Optional[Union[str, os.PathLike[str]]] = None,
    mkdir_paths: Sequence[str] = (),
    seeds: Sequence[Tuple[str, Union[bytes, bytearray, str, os.PathLike[str]]]] = (),
    readonly_seeds: Sequence[Tuple[str, Union[bytes, bytearray, str, os.PathLike[str]]]] = (),
    seed_dirs: Sequence[Tuple[str, Union[str, os.PathLike[str]]]] = (),
    seed_dirs_ro: Sequence[Tuple[str, Union[str, os.PathLike[str]]]] = (),
    immutable_paths: Iterable[str] = (),
    immutable_dirs: Iterable[str] = (),
) -> Superblock:
    """Build and write a complete GFS v1 disk image from host directories, directories, and seeded files."""
    if total_blocks is not None:
        if total_blocks <= 0:
            raise ValueError(f"total_blocks must be positive, got {total_blocks}")
        blocks_size_bytes = total_blocks * block_bytes
        if size_bytes is not None and size_bytes != blocks_size_bytes:
            raise ValueError(
                f"Conflicting size_bytes ({size_bytes}) and total_blocks ({total_blocks} * {block_bytes})"
            )
        resolved_size_bytes: Optional[int] = blocks_size_bytes
    else:
        resolved_size_bytes = size_bytes

    builder = VolumeBuilder(
        block_bytes=block_bytes,
        metadata_page_bytes=metadata_page_bytes,
        label=label,
    )
    if source_dir is not None:
        builder.pack_host_directory(source_dir)
    for rel_dir in mkdir_paths:
        builder.ensure_directory(rel_dir)
    for dst_rel_path, host_dir in seed_dirs:
        builder.seed_directory(dst_rel_path, host_dir, immutable=False)
    for dst_rel_path, host_dir in seed_dirs_ro:
        builder.seed_directory(dst_rel_path, host_dir, immutable=True)
    _stage_seed_entries(builder, seeds, immutable=False)
    _stage_seed_entries(builder, readonly_seeds, immutable=True)
    for rel_path in immutable_paths:
        builder.set_immutable(rel_path)
    for rel_dir in immutable_dirs:
        builder.set_immutable(rel_dir, require_directory=True)

    output_path = os.fspath(image_path)
    parent_dir = os.path.dirname(output_path)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    return builder.write_image(output_path, size_bytes=resolved_size_bytes)


# ============================================================================
# 8. Volume Reader, Superblock Discovery & B+Tree Navigation
# ============================================================================

@dataclass
class DiscoveryResult:
    active_superblock: Superblock
    active_source: str  # e.g. "primary slot 1" or "backup block 1023"
    used_fallback: bool
    valid_primary_slots: Dict[int, Superblock]
    corrupt_primary_slots: Dict[int, str]
    backup_superblock: Optional[Superblock]
    backup_error: Optional[str]


def discover_superblocks(image_file, volume_bytes: int) -> DiscoveryResult:
    """Discover and validate primary superblock ring (Slots 0..3) and Backup Superblock per §2."""
    if volume_bytes < 4096:
        raise VolumeCorruptError(f"Image too small ({volume_bytes} bytes)")

    def read_range(byte_offset: int, length: int) -> bytes:
        if byte_offset < 0 or byte_offset + length > volume_bytes:
            return b""
        image_file.seek(byte_offset)
        return image_file.read(length)

    # Probe candidate block_bytes starting with Slot 0, falling back to 4096 << k (k = 0..16)
    candidate_block_sizes: List[int] = []
    slot0_raw = read_range(0, SUPERBLOCK_STRUCT.size)
    slot0_sb, _ = validate_superblock_bytes(slot0_raw, 0, is_backup=False, volume_bytes=volume_bytes)
    if slot0_sb is not None:
        candidate_block_sizes.append(slot0_sb.block_bytes)
    else:
        for shift in range(17):
            candidate = 4096 << shift
            if candidate > volume_bytes:
                break
            candidate_block_sizes.append(candidate)

    best_sb: Optional[Superblock] = None
    best_source = ""
    best_is_backup = False
    chosen_block_bytes: Optional[int] = None

    for block_bytes in candidate_block_sizes:
        # Check primary slots 0..3
        for slot in range(SUPERBLOCK_RING_SLOTS):
            raw = read_range(slot * block_bytes, SUPERBLOCK_STRUCT.size)
            sb, _ = validate_superblock_bytes(raw, slot, is_backup=False, volume_bytes=volume_bytes)
            if sb is not None and sb.block_bytes == block_bytes:
                if best_sb is None or sb.generation > best_sb.generation or (
                    sb.generation == best_sb.generation and best_is_backup
                ):
                    best_sb = sb
                    best_source = f"primary slot {slot}"
                    best_is_backup = False
                    chosen_block_bytes = block_bytes
        # Check backup superblock at end of volume
        backup_offset = volume_bytes - block_bytes
        raw_backup = read_range(backup_offset, SUPERBLOCK_STRUCT.size)
        sb_backup, _ = validate_superblock_bytes(
            raw_backup, (volume_bytes // block_bytes) - 1, is_backup=True, volume_bytes=volume_bytes
        )
        if sb_backup is not None and sb_backup.block_bytes == block_bytes:
            if best_sb is None or sb_backup.generation > best_sb.generation:
                best_sb = sb_backup
                best_source = f"backup block {sb_backup.backup_block_address}"
                best_is_backup = True
                chosen_block_bytes = block_bytes

    if best_sb is None or chosen_block_bytes is None:
        raise VolumeCorruptError("No valid GFS v1 superblock found in primary ring or backup slot")

    # Feature compatibility checks (§2 step 3)
    if best_sb.incompatible_features != 0:
        raise VolumeCorruptError(
            f"Unsupported incompatible_features mask: {best_sb.incompatible_features:#x}"
        )

    # Audit every slot at the discovered block_bytes geometry
    valid_primary: Dict[int, Superblock] = {}
    corrupt_primary: Dict[int, str] = {}
    for slot in range(SUPERBLOCK_RING_SLOTS):
        raw_block = read_range(slot * chosen_block_bytes, chosen_block_bytes)
        if not raw_block:
            corrupt_primary[slot] = "unreadable slot"
            continue
        if all(b == 0 for b in raw_block[: SUPERBLOCK_STRUCT.size]):
            continue
        sb, err = validate_superblock_bytes(raw_block, slot, is_backup=False, volume_bytes=volume_bytes)
        if sb is not None:
            valid_primary[slot] = sb
        else:
            corrupt_primary[slot] = err or "invalid superblock"

    backup_raw = read_range(best_sb.backup_block_address * chosen_block_bytes, chosen_block_bytes)
    backup_sb, backup_err = validate_superblock_bytes(
        backup_raw, best_sb.backup_block_address, is_backup=True, volume_bytes=volume_bytes
    )

    expected_primary_slot = best_sb.generation & 3
    used_fallback = best_is_backup or (expected_primary_slot not in valid_primary)
    return DiscoveryResult(
        active_superblock=best_sb,
        active_source=best_source,
        used_fallback=used_fallback,
        valid_primary_slots=valid_primary,
        corrupt_primary_slots=corrupt_primary,
        backup_superblock=backup_sb,
        backup_error=backup_err,
    )


class VolumeReader:
    """Verified read-only GFS v1 volume reader with iterative B+Tree & path navigation."""

    def __init__(self, image_path: Union[str, os.PathLike[str]]) -> None:
        self.image_path = os.fspath(image_path)
        self._file = open(self.image_path, "rb")
        self._verified_page_cache: Dict[Tuple[int, int, bytes], Tuple[TreePageHeader, bytes]] = {}
        try:
            self.volume_bytes = os.fstat(self._file.fileno()).st_size
            self.discovery = discover_superblocks(self._file, self.volume_bytes)
            self.superblock = self.discovery.active_superblock
            self.block_bytes = self.superblock.block_bytes
            self.metadata_page_bytes = self.superblock.metadata_page_bytes
            self.page_blocks = self.metadata_page_bytes // self.block_bytes
            self.root_subvolume = self._load_root_subvolume()
        except Exception:
            self._file.close()
            raise

    def close(self) -> None:
        if not self._file.closed:
            self._file.close()

    def __enter__(self) -> "VolumeReader":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def read_blocks(self, block_address: int, block_count: int) -> bytes:
        if block_count == 0:
            return b""
        if block_address < 0 or block_address + block_count > self.superblock.total_blocks:
            raise VolumeCorruptError(
                f"Block read [{block_address}..{block_address + block_count}) out of range "
                f"(total_blocks={self.superblock.total_blocks})"
            )
        self._file.seek(block_address * self.block_bytes)
        data = self._file.read(block_count * self.block_bytes)
        if len(data) != block_count * self.block_bytes:
            raise VolumeCorruptError("Short read from volume image")
        return data

    def verify_and_read_pointer(self, pointer: BlockPointer, *, is_metadata: bool = False) -> bytes:
        """Read, verify Merkle digest, and decompress (if LZ4) any BlockPointer extent/page."""
        if pointer.is_empty():
            return b""
        if pointer.flags & POINTER_FLAG_ENCRYPTED:
            raise VolumeCorruptError("Encrypted extents are not supported without a key")
        if pointer.stored_bytes == 0 or pointer.logical_bytes == 0:
            raise VolumeCorruptError(
                f"Non-empty pointer at block {pointer.block_address} has zero length "
                f"(logical={pointer.logical_bytes}, stored={pointer.stored_bytes})"
            )
        if is_metadata:
            if not (pointer.flags & POINTER_FLAG_METADATA):
                raise VolumeCorruptError(f"Metadata pointer at block {pointer.block_address} missing METADATA flag")
            if pointer.compression_kind != COMPRESSION_NONE:
                raise VolumeCorruptError(
                    f"Metadata pointer at block {pointer.block_address} has unsupported compression_kind "
                    f"{pointer.compression_kind}"
                )
            if pointer.stored_bytes != self.metadata_page_bytes or pointer.logical_bytes != self.metadata_page_bytes:
                raise VolumeCorruptError(
                    f"Metadata pointer size mismatch at block {pointer.block_address}: "
                    f"logical={pointer.logical_bytes}, stored={pointer.stored_bytes}"
                )
        if pointer.compression_kind not in (COMPRESSION_NONE, COMPRESSION_LZ4):
            raise VolumeCorruptError(f"Unsupported compression_kind {pointer.compression_kind}")
        if pointer.compression_kind == COMPRESSION_NONE and pointer.stored_bytes != pointer.logical_bytes:
            raise VolumeCorruptError(
                f"Uncompressed pointer size mismatch at block {pointer.block_address}: "
                f"logical={pointer.logical_bytes}, stored={pointer.stored_bytes}"
            )
        block_count = bytes_to_blocks(pointer.stored_bytes, self.block_bytes)
        raw = self.read_blocks(pointer.block_address, block_count)
        payload = raw[: pointer.stored_bytes]
        if pointer.checksum_kind == CHECKSUM_BLAKE3_256:
            actual_digest = blake3_hash(payload)
            if actual_digest != pointer.digest:
                raise VolumeCorruptError(
                    f"BLAKE3-256 digest mismatch at block {pointer.block_address} "
                    f"(expected {pointer.digest.hex()}, got {actual_digest.hex()})"
                )
        elif pointer.checksum_kind != CHECKSUM_NONE:
            raise VolumeCorruptError(f"Unsupported checksum_kind {pointer.checksum_kind}")
        if pointer.compression_kind == COMPRESSION_LZ4:
            decompressed = lz4_decompress_block(payload, max_output_bytes=pointer.logical_bytes)
            if len(decompressed) != pointer.logical_bytes:
                raise VolumeCorruptError(
                    f"LZ4 decompressed length mismatch at block {pointer.block_address}: "
                    f"got {len(decompressed)} B, expected {pointer.logical_bytes} B"
                )
            return decompressed
        return payload

    def read_verified_tree_page(
        self,
        pointer: BlockPointer,
        expected_tree_id: int,
        expected_level: Optional[int] = None,
    ) -> Tuple[TreePageHeader, bytes]:
        cache_key = (pointer.block_address, pointer.birth_generation, pointer.digest)
        cached = self._verified_page_cache.get(cache_key)
        if cached is not None:
            header, page_bytes = cached
        else:
            page_bytes = self.verify_and_read_pointer(pointer, is_metadata=True)
            header = TreePageHeader.unpack(page_bytes, 0)
            if header.magic != TREE_PAGE_MAGIC:
                raise VolumeCorruptError(
                    f"Invalid TreePageHeader magic at block {pointer.block_address}: {header.magic!r}"
                )
            if header.generation != pointer.birth_generation:
                raise VolumeCorruptError(
                    f"TreePageHeader generation mismatch at block {pointer.block_address}: "
                    f"page={header.generation}, pointer={pointer.birth_generation}"
                )
            if header.self_block_address != pointer.block_address:
                raise VolumeCorruptError(
                    f"TreePageHeader self_block_address mismatch: page={header.self_block_address}, "
                    f"pointer={pointer.block_address}"
                )
            self._verified_page_cache[cache_key] = (header, page_bytes)

        if header.tree_identifier != expected_tree_id:
            raise VolumeCorruptError(
                f"TreePageHeader tree_identifier mismatch at block {pointer.block_address}: "
                f"page={header.tree_identifier:#x}, expected={expected_tree_id:#x}"
            )
        if expected_level is not None and header.level != expected_level:
            raise VolumeCorruptError(
                f"TreePageHeader level mismatch at block {pointer.block_address}: "
                f"page={header.level}, expected={expected_level}"
            )
        return header, page_bytes

    def btree_lookup(self, root: BlockPointer, tree_id: int, target_key: TreeKey) -> Optional[bytes]:
        """Point lookup in a verified Merkle B+Tree."""
        if root.is_empty():
            return None
        target_tuple = target_key.sort_tuple()
        current_ptr = root
        expected_level: Optional[int] = None
        while True:
            header, page_bytes = self.read_verified_tree_page(current_ptr, tree_id, expected_level)
            if header.level == 0:
                low = 0
                high = header.entry_count - 1
                while low <= high:
                    mid = (low + high) // 2
                    slot = LeafSlot.unpack(page_bytes, TREE_PAGE_HEADER_STRUCT.size + mid * LEAF_SLOT_STRUCT.size)
                    slot_tuple = slot.key.sort_tuple()
                    if slot_tuple == target_tuple:
                        return page_bytes[slot.value_offset : slot.value_offset + slot.value_bytes]
                    if slot_tuple < target_tuple:
                        low = mid + 1
                    else:
                        high = mid - 1
                return None

            # Internal page: binary search for rightmost entry with minimum_key <= target_key
            low = 0
            high = header.entry_count - 1
            chosen = -1
            while low <= high:
                mid = (low + high) // 2
                entry = InternalEntry.unpack(
                    page_bytes, TREE_PAGE_HEADER_STRUCT.size + mid * INTERNAL_ENTRY_STRUCT.size
                )
                if entry.minimum_key.sort_tuple() <= target_tuple:
                    chosen = mid
                    low = mid + 1
                else:
                    high = mid - 1
            if chosen < 0:
                return None
            chosen_entry = InternalEntry.unpack(
                page_bytes, TREE_PAGE_HEADER_STRUCT.size + chosen * INTERNAL_ENTRY_STRUCT.size
            )
            current_ptr = chosen_entry.child
            expected_level = header.level - 1

    def btree_scan_range(
        self,
        root: BlockPointer,
        tree_id: int,
        min_tuple: Tuple[int, int, int, int],
        max_tuple: Tuple[int, int, int, int],
    ) -> List[Tuple[TreeKey, bytes]]:
        """Iterative range scan of all (TreeKey, value) entries with min_tuple <= key <= max_tuple."""
        if root.is_empty():
            return []
        results: List[Tuple[TreeKey, bytes]] = []
        # Stack holds (BlockPointer, expected_level)
        stack: List[Tuple[BlockPointer, Optional[int]]] = [(root, None)]
        while stack:
            pointer, expected_level = stack.pop()
            header, page_bytes = self.read_verified_tree_page(pointer, tree_id, expected_level)
            if header.level == 0:
                for idx in range(header.entry_count):
                    slot = LeafSlot.unpack(page_bytes, TREE_PAGE_HEADER_STRUCT.size + idx * LEAF_SLOT_STRUCT.size)
                    key_tuple = slot.key.sort_tuple()
                    if key_tuple < min_tuple:
                        continue
                    if key_tuple > max_tuple:
                        break
                    results.append((slot.key, page_bytes[slot.value_offset : slot.value_offset + slot.value_bytes]))
            else:
                entries = [
                    InternalEntry.unpack(page_bytes, TREE_PAGE_HEADER_STRUCT.size + idx * INTERNAL_ENTRY_STRUCT.size)
                    for idx in range(header.entry_count)
                ]
                # Push overlapping children in reverse order so leftmost visits first
                for idx in range(len(entries) - 1, -1, -1):
                    child_min = entries[idx].minimum_key.sort_tuple()
                    if child_min > max_tuple:
                        continue
                    if idx + 1 < len(entries) and entries[idx + 1].minimum_key.sort_tuple() <= min_tuple:
                        continue
                    stack.append((entries[idx].child, header.level - 1))
        return results

    def _load_root_subvolume(self) -> SubvolumeRecord:
        raw = self.btree_lookup(
            self.superblock.subvolume_tree,
            TREE_ID_SUBVOLUMES,
            TreeKey(ROOT_SUBVOLUME_ID, RECORD_SUBVOLUME, 0, 0),
        )
        if raw is None or len(raw) != SUBVOLUME_RECORD_STRUCT.size:
            raise VolumeCorruptError("Root subvolume record (subvolume_id=1) missing or truncated")
        return SubvolumeRecord.unpack(raw)

    def get_object_record(self, object_id: int) -> Tuple[ObjectRecord, Optional[DirectoryStatistics]]:
        raw = self.btree_lookup(
            self.root_subvolume.root_tree,
            ROOT_SUBVOLUME_ID,
            TreeKey(object_id, RECORD_OBJECT, 0, 0),
        )
        if raw is None:
            raise FileNotFoundError(f"Object {object_id} not found")
        if len(raw) == DIRECTORY_RECORD_STRUCT.size:
            dir_rec = DirectoryRecord.unpack(raw)
            return dir_rec.object, dir_rec.statistics
        if len(raw) == OBJECT_RECORD_STRUCT.size:
            return ObjectRecord.unpack(raw), None
        raise VolumeCorruptError(f"Unexpected ObjectRecord size {len(raw)} for object {object_id}")

    def decode_directory_entry(self, raw: bytes) -> Tuple[DirectoryEntryRecord, bytes]:
        if len(raw) < DIRECTORY_ENTRY_RECORD_STRUCT.size:
            raise VolumeCorruptError("Truncated DirectoryEntryRecord")
        header = DirectoryEntryRecord.unpack(raw, 0)
        tail = raw[DIRECTORY_ENTRY_RECORD_STRUCT.size :]
        if header.flags & ENTRY_FLAG_EXTERNAL_NAME:
            if len(tail) != BLOCK_POINTER_STRUCT.size:
                raise VolumeCorruptError("Invalid external name BlockPointer length in DirectoryEntryRecord")
            ptr = BlockPointer.unpack(tail, 0)
            name = self.verify_and_read_pointer(ptr)
        else:
            name = tail
        if len(name) != header.name_bytes:
            raise VolumeCorruptError(
                f"Directory entry name length mismatch: header={header.name_bytes}, actual={len(name)}"
            )
        return header, name

    def decode_attribute_record(self, raw: bytes) -> Tuple[AttributeRecord, bytes, bytes]:
        if len(raw) < ATTRIBUTE_RECORD_STRUCT.size:
            raise VolumeCorruptError("Truncated AttributeRecord")
        header = AttributeRecord.unpack(raw, 0)
        cursor = ATTRIBUTE_RECORD_STRUCT.size
        name_ptr: Optional[BlockPointer] = None
        value_ptr: Optional[BlockPointer] = None
        if header.flags & ATTRIBUTE_FLAG_EXTERNAL_NAME:
            name_ptr = BlockPointer.unpack(raw, cursor)
            cursor += BLOCK_POINTER_STRUCT.size
        if header.flags & ATTRIBUTE_FLAG_EXTERNAL_VALUE:
            value_ptr = BlockPointer.unpack(raw, cursor)
            cursor += BLOCK_POINTER_STRUCT.size
        if name_ptr is not None:
            name = self.verify_and_read_pointer(name_ptr)
        else:
            name = raw[cursor : cursor + header.name_bytes]
            cursor += header.name_bytes
        if value_ptr is not None:
            value = self.verify_and_read_pointer(value_ptr)
        else:
            value = raw[cursor : cursor + header.value_bytes]
            cursor += header.value_bytes
        if len(name) != header.name_bytes or len(value) != header.value_bytes or cursor != len(raw):
            raise VolumeCorruptError("AttributeRecord byte length mismatch")
        return header, name, value

    def lookup_child(self, directory_object_id: int, name: bytes) -> Optional[DirectoryEntryRecord]:
        """Collision-safe range scan lookup for a child entry inside directory_object_id."""
        validate_entry_name(name)
        name_hash = compute_key_hash(self.superblock.directory_hash_salt, name)
        matches = self.btree_scan_range(
            self.root_subvolume.root_tree,
            ROOT_SUBVOLUME_ID,
            (directory_object_id, RECORD_DIRECTORY_ENTRY, name_hash, 0),
            (directory_object_id, RECORD_DIRECTORY_ENTRY, name_hash, 0xFFFF_FFFF),
        )
        for _key, raw in matches:
            entry_header, entry_name = self.decode_directory_entry(raw)
            if entry_name == name:
                return entry_header
        return None

    def resolve_path(self, path: str) -> int:
        """Iteratively resolve a volume path to its object_id."""
        segments = split_volume_path(path)
        current_id = ROOT_DIRECTORY_ID
        for segment in segments:
            obj, _ = self.get_object_record(current_id)
            if obj.kind != OBJECT_KIND_DIRECTORY:
                raise NotADirectoryError(f"Path component is not a directory at object {current_id}")
            entry = self.lookup_child(current_id, segment)
            if entry is None:
                raise FileNotFoundError(f"Path not found: {path}")
            current_id = entry.child_object_id
        return current_id

    def list_directory(self, directory_object_id: int) -> List[Tuple[bytes, DirectoryEntryRecord]]:
        rows = self.btree_scan_range(
            self.root_subvolume.root_tree,
            ROOT_SUBVOLUME_ID,
            (directory_object_id, RECORD_DIRECTORY_ENTRY, 0, 0),
            (directory_object_id, RECORD_DIRECTORY_ENTRY, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF),
        )
        entries: List[Tuple[bytes, DirectoryEntryRecord]] = []
        for _key, raw in rows:
            header, name = self.decode_directory_entry(raw)
            entries.append((name, header))
        entries.sort(key=lambda item: item[0])
        return entries

    def list_attributes(self, object_id: int) -> Dict[bytes, bytes]:
        rows = self.btree_scan_range(
            self.root_subvolume.root_tree,
            ROOT_SUBVOLUME_ID,
            (object_id, RECORD_ATTRIBUTE, 0, 0),
            (object_id, RECORD_ATTRIBUTE, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF),
        )
        result: Dict[bytes, bytes] = {}
        for _key, raw in rows:
            _header, name, value = self.decode_attribute_record(raw)
            result[name] = value
        return result

    def get_volume_label(self) -> Optional[str]:
        attrs = self.list_attributes(ROOT_DIRECTORY_ID)
        raw_label = attrs.get(VOLUME_LABEL_ATTRIBUTE)
        if raw_label is None:
            return None
        return raw_label.decode("utf-8", errors="replace")

    def read_file_bytes(self, object_id: int) -> bytes:
        obj, _ = self.get_object_record(object_id)
        if obj.kind != OBJECT_KIND_FILE:
            raise IsADirectoryError(f"Object {object_id} is not a file")
        if obj.size_bytes == 0:
            return b""
        if obj.flags & OBJECT_FLAG_INLINE_DATA:
            inline_data = self.btree_lookup(
                self.root_subvolume.root_tree,
                ROOT_SUBVOLUME_ID,
                TreeKey(object_id, RECORD_INLINE_DATA, 0, 0),
            )
            if inline_data is None or len(inline_data) != obj.size_bytes:
                raise VolumeCorruptError(f"Inline data missing or wrong length for file object {object_id}")
            return inline_data

        extents = self.btree_scan_range(
            self.root_subvolume.root_tree,
            ROOT_SUBVOLUME_ID,
            (object_id, RECORD_EXTENT, 0, 0),
            (object_id, RECORD_EXTENT, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF),
        )
        output = bytearray(obj.size_bytes)
        for key, raw in extents:
            if len(raw) != EXTENT_RECORD_STRUCT.size:
                raise VolumeCorruptError(f"Invalid ExtentRecord size for object {object_id}")
            ext = ExtentRecord.unpack(raw)
            file_offset = key.secondary_key
            if file_offset + ext.slice_length_bytes > obj.size_bytes:
                raise VolumeCorruptError(f"Extent overflows file size for object {object_id}")
            extent_bytes = self.verify_and_read_pointer(ext.pointer)
            if ext.slice_offset_bytes + ext.slice_length_bytes > len(extent_bytes):
                raise VolumeCorruptError(f"Extent slice out of bounds for object {object_id}")
            output[file_offset : file_offset + ext.slice_length_bytes] = extent_bytes[
                ext.slice_offset_bytes : ext.slice_offset_bytes + ext.slice_length_bytes
            ]
        return bytes(output)

    def unpack_to_directory(self, dest_dir: str) -> Tuple[int, int]:
        """Iteratively unpack the entire root subvolume into dest_dir. Returns (dir_count, file_count)."""
        os.makedirs(dest_dir, exist_ok=True)
        dir_count = 0
        file_count = 0
        dir_mtimes: List[Tuple[str, int]] = []
        stack: List[Tuple[int, str]] = [(ROOT_DIRECTORY_ID, dest_dir)]

        while stack:
            current_id, current_path = stack.pop()
            obj, _ = self.get_object_record(current_id)
            if obj.modified_nanoseconds != TIMESTAMP_UNKNOWN:
                dir_mtimes.append((current_path, obj.modified_nanoseconds))
            for name_bytes, entry in self.list_directory(current_id):
                name_str = name_bytes.decode("utf-8")
                target_path = os.path.join(current_path, name_str)
                if entry.child_kind == OBJECT_KIND_DIRECTORY:
                    os.makedirs(target_path, exist_ok=True)
                    dir_count += 1
                    stack.append((entry.child_object_id, target_path))
                elif entry.child_kind == OBJECT_KIND_FILE:
                    child_obj, _ = self.get_object_record(entry.child_object_id)
                    data = self.read_file_bytes(entry.child_object_id)
                    with open(target_path, "wb") as out:
                        out.write(data)
                    if child_obj.modified_nanoseconds != TIMESTAMP_UNKNOWN:
                        os.utime(target_path, ns=(child_obj.modified_nanoseconds, child_obj.modified_nanoseconds))
                    file_count += 1
                else:
                    raise VolumeCorruptError(f"Unknown object kind {entry.child_kind}")

        # Apply directory modification timestamps bottom-up so child writes don't clobber them
        for path_str, mtime_ns in reversed(dir_mtimes):
            os.utime(path_str, ns=(mtime_ns, mtime_ns))
        return dir_count, file_count


# ============================================================================
# 9. Full Merkle Scrub Verifier & Plain-English Inspector
# ============================================================================

@dataclass
class TreeAudit:
    height: int
    page_count: int
    leaf_entry_count: int
    records: List[Tuple[TreeKey, bytes]]
    allocated_ranges: List[Tuple[int, int]]


@dataclass
class VerificationReport:
    ok: bool
    errors: List[str]
    superblock: Optional[Superblock] = None
    active_source: str = ""
    generation: int = 0
    total_blocks: int = 0
    reserved_blocks: int = 0
    allocated_blocks: int = 0
    free_blocks: int = 0
    tree_heights: Dict[str, int] = field(default_factory=dict)
    tree_pages: Dict[str, int] = field(default_factory=dict)
    verified_extents: int = 0
    verified_objects: int = 0

    @property
    def object_count(self) -> int:
        return self.verified_objects

    @property
    def extent_count(self) -> int:
        return self.verified_extents

    def to_dict(self) -> Dict[str, object]:
        return {
            "ok": self.ok,
            "errors": list(self.errors),
            "active_source": self.active_source,
            "generation": self.generation,
            "total_blocks": self.total_blocks,
            "reserved_blocks": self.reserved_blocks,
            "allocated_blocks": self.allocated_blocks,
            "free_blocks": self.free_blocks,
            "object_count": self.verified_objects,
            "extent_count": self.verified_extents,
            "tree_heights": dict(self.tree_heights),
            "tree_pages": dict(self.tree_pages),
        }


VerificationSummary = VerificationReport


def _merge_and_check_ranges(
    ranges: Sequence[Tuple[int, int, str]],
    total_blocks: int,
    errors: List[str],
) -> Tuple[int, int]:
    """Verify zero overlaps and zero gaps across all block intervals covering [0..total_blocks)."""
    sorted_ranges = sorted(ranges, key=lambda item: (item[0], item[1]))
    covered = 0
    cursor = 0
    for start, count, label in sorted_ranges:
        if count <= 0:
            errors.append(f"Zero/negative block count for {label} at block {start}")
            continue
        end = start + count
        if start < 0 or end > total_blocks:
            errors.append(f"Block range [{start}..{end}) for {label} exceeds total_blocks ({total_blocks})")
            continue
        if start < cursor:
            errors.append(f"Overlapping block allocation at block {start} ({label}, previous end={cursor})")
        elif start > cursor:
            errors.append(f"Leaked/unaccounted block gap [{cursor}..{start}) before {label}")
        if end > cursor:
            covered += end - max(start, cursor)
            cursor = end
    if cursor < total_blocks:
        errors.append(f"Leaked/unaccounted block gap [{cursor}..{total_blocks}) at end of volume")
    return covered, cursor


def _audit_btree(
    reader: VolumeReader,
    root: BlockPointer,
    tree_id: int,
    tree_name: str,
    errors: List[str],
) -> TreeAudit:
    """Iteratively audit every page, header, digest, key order, alignment, and bound in a B+Tree."""
    if root.is_empty():
        return TreeAudit(height=0, page_count=0, leaf_entry_count=0, records=[], allocated_ranges=[])

    records: List[Tuple[TreeKey, bytes]] = []
    allocated_ranges: List[Tuple[int, int]] = []
    page_count = 0
    root_level: Optional[int] = None
    page_bytes = reader.metadata_page_bytes
    page_blocks = reader.page_blocks

    # Stack frames: (pointer, expected_level, lower_bound_inclusive, upper_bound_exclusive, is_root)
    stack: List[
        Tuple[
            BlockPointer,
            Optional[int],
            Optional[Tuple[int, int, int, int]],
            Optional[Tuple[int, int, int, int]],
            bool,
        ]
    ] = [(root, None, None, None, True)]

    while stack:
        ptr, expected_level, lower_bound, upper_bound, is_root = stack.pop()
        try:
            header, raw_page = reader.read_verified_tree_page(ptr, tree_id, expected_level)
        except VolumeCorruptError as exc:
            errors.append(f"{tree_name}: {exc}")
            continue

        page_count += 1
        allocated_ranges.append((ptr.block_address, page_blocks))
        if root_level is None:
            root_level = header.level

        if header.page_flags != 0 or header.reserved0 != 0 or header.reserved1 != 0:
            errors.append(f"{tree_name} page {ptr.block_address}: non-zero reserved/flag header fields")
        if header.entry_count == 0 and not is_root:
            errors.append(f"{tree_name} page {ptr.block_address}: empty non-root page")
        if is_root and header.level > 0 and header.entry_count < 2:
            errors.append(f"{tree_name} root page {ptr.block_address}: internal root has < 2 children")

        if header.level == 0:
            expected_free_start = TREE_PAGE_HEADER_STRUCT.size + header.entry_count * LEAF_SLOT_STRUCT.size
            if header.free_start_offset != expected_free_start:
                errors.append(
                    f"{tree_name} leaf {ptr.block_address}: free_start_offset {header.free_start_offset} != {expected_free_start}"
                )
            if not (header.free_start_offset <= header.free_end_offset <= page_bytes):
                errors.append(
                    f"{tree_name} leaf {ptr.block_address}: invalid free offsets "
                    f"[{header.free_start_offset}..{header.free_end_offset}]"
                )
                continue
            if header.reclaimable_free_bytes < header.free_end_offset - header.free_start_offset:
                errors.append(f"{tree_name} leaf {ptr.block_address}: reclaimable_free_bytes undercounted")

            prev_tuple: Optional[Tuple[int, int, int, int]] = None
            occupied_spans: List[Tuple[int, int]] = []
            for idx in range(header.entry_count):
                slot = LeafSlot.unpack(raw_page, TREE_PAGE_HEADER_STRUCT.size + idx * LEAF_SLOT_STRUCT.size)
                if slot.key.flags != 0 or slot.key.reserved != 0 or slot.reserved != 0:
                    errors.append(f"{tree_name} leaf {ptr.block_address} slot {idx}: non-zero reserved key/slot fields")
                key_tuple = slot.key.sort_tuple()
                if prev_tuple is not None and prev_tuple >= key_tuple:
                    errors.append(f"{tree_name} leaf {ptr.block_address}: keys not strictly ascending at slot {idx}")
                if idx == 0 and lower_bound is not None and key_tuple != lower_bound:
                    errors.append(
                        f"{tree_name} leaf {ptr.block_address}: first key {key_tuple} != parent minimum_key {lower_bound}"
                    )
                if lower_bound is not None and key_tuple < lower_bound:
                    errors.append(f"{tree_name} leaf {ptr.block_address}: key {key_tuple} below lower bound {lower_bound}")
                if upper_bound is not None and key_tuple >= upper_bound:
                    errors.append(f"{tree_name} leaf {ptr.block_address}: key {key_tuple} >= upper bound {upper_bound}")
                prev_tuple = key_tuple

                if (slot.value_offset & 7) != 0:
                    errors.append(
                        f"{tree_name} leaf {ptr.block_address} slot {idx}: value_offset {slot.value_offset} not 8-byte aligned"
                    )
                val_end = slot.value_offset + slot.value_bytes
                if slot.value_offset < header.free_end_offset or val_end > page_bytes:
                    errors.append(
                        f"{tree_name} leaf {ptr.block_address} slot {idx}: value span "
                        f"[{slot.value_offset}..{val_end}) out of bounds"
                    )
                    continue
                if slot.value_bytes > 0:
                    occupied_spans.append((slot.value_offset, val_end))
                records.append((slot.key, raw_page[slot.value_offset:val_end]))

            # Verify zero overlap among leaf values
            occupied_spans.sort()
            for idx in range(1, len(occupied_spans)):
                if occupied_spans[idx - 1][1] > occupied_spans[idx][0]:
                    errors.append(
                        f"{tree_name} leaf {ptr.block_address}: overlapping leaf value spans "
                        f"{occupied_spans[idx - 1]} and {occupied_spans[idx]}"
                    )
        else:
            expected_free_start = TREE_PAGE_HEADER_STRUCT.size + header.entry_count * INTERNAL_ENTRY_STRUCT.size
            if header.free_start_offset != expected_free_start:
                errors.append(
                    f"{tree_name} internal {ptr.block_address}: free_start_offset "
                    f"{header.free_start_offset} != {expected_free_start}"
                )
            if header.free_end_offset != page_bytes:
                errors.append(
                    f"{tree_name} internal {ptr.block_address}: free_end_offset {header.free_end_offset} != {page_bytes}"
                )
            entries: List[InternalEntry] = []
            prev_tuple = None
            for idx in range(header.entry_count):
                entry = InternalEntry.unpack(raw_page, TREE_PAGE_HEADER_STRUCT.size + idx * INTERNAL_ENTRY_STRUCT.size)
                key_tuple = entry.minimum_key.sort_tuple()
                if prev_tuple is not None and prev_tuple >= key_tuple:
                    errors.append(f"{tree_name} internal {ptr.block_address}: minimum_keys not strictly ascending")
                if idx == 0 and lower_bound is not None and key_tuple != lower_bound:
                    errors.append(
                        f"{tree_name} internal {ptr.block_address}: first minimum_key {key_tuple} != parent {lower_bound}"
                    )
                if upper_bound is not None and key_tuple >= upper_bound:
                    errors.append(f"{tree_name} internal {ptr.block_address}: minimum_key {key_tuple} >= upper bound")
                prev_tuple = key_tuple
                entries.append(entry)

            for idx in range(len(entries) - 1, -1, -1):
                child_lower = entries[idx].minimum_key.sort_tuple()
                child_upper = entries[idx + 1].minimum_key.sort_tuple() if idx + 1 < len(entries) else upper_bound
                stack.append((entries[idx].child, header.level - 1, child_lower, child_upper, False))

    return TreeAudit(
        height=0 if root_level is None else root_level,
        page_count=page_count,
        leaf_entry_count=len(records),
        records=records,
        allocated_ranges=allocated_ranges,
    )


def verify_volume(image_path: Union[str, os.PathLike[str]]) -> VerificationSummary:
    """Perform a full Merkle scrub and invariant audit of a GFS v1 volume image."""
    errors: List[str] = []
    try:
        reader = VolumeReader(image_path)
    except Exception as exc:
        return VerificationReport(ok=False, errors=[f"Failed to open volume: {exc}"])

    with reader:
        sb = reader.superblock
        disc = reader.discovery

        # 1. Superblock ring + backup superblock integrity checks
        expected_primary_slot = sb.generation & 3
        if disc.corrupt_primary_slots:
            for slot, reason in sorted(disc.corrupt_primary_slots.items()):
                errors.append(f"Corrupted primary superblock slot {slot}: {reason}")
        if expected_primary_slot not in disc.valid_primary_slots:
            errors.append(
                f"Active primary superblock slot {expected_primary_slot} (generation {sb.generation}) is missing or corrupt"
            )
        else:
            primary_sb = disc.valid_primary_slots[expected_primary_slot]
            if primary_sb.without_slot_identity() != sb.without_slot_identity():
                errors.append("Active primary superblock does not match highest-generation superblock")

        if disc.backup_superblock is None:
            errors.append(f"Backup superblock at block {sb.backup_block_address} is invalid: {disc.backup_error}")
        elif disc.backup_superblock.without_slot_identity() != sb.without_slot_identity():
            errors.append("Backup superblock does not match active superblock")

        # 2. Audit system B+Trees
        all_block_ranges: List[Tuple[int, int, str]] = []
        prefix_blocks = reserved_prefix_blocks(sb.block_bytes, sb.metadata_page_bytes)
        all_block_ranges.append((0, prefix_blocks, "reserved primary superblock prefix"))
        all_block_ranges.append((sb.total_blocks - 1, 1, "backup superblock"))

        tree_heights: Dict[str, int] = {}
        tree_pages: Dict[str, int] = {}
        verified_extents = 0
        verified_objects = 0

        subvol_audit = _audit_btree(reader, sb.subvolume_tree, TREE_ID_SUBVOLUMES, "SubvolumeTree", errors)
        tree_heights["SubvolumeTree"] = subvol_audit.height
        tree_pages["SubvolumeTree"] = subvol_audit.page_count
        for start, count in subvol_audit.allocated_ranges:
            all_block_ranges.append((start, count, "SubvolumeTree page"))

        fba_audit = _audit_btree(reader, sb.free_by_address_tree, TREE_ID_FREE_BY_ADDRESS, "FreeByAddressTree", errors)
        tree_heights["FreeByAddressTree"] = fba_audit.height
        tree_pages["FreeByAddressTree"] = fba_audit.page_count
        for start, count in fba_audit.allocated_ranges:
            all_block_ranges.append((start, count, "FreeByAddressTree page"))

        fbs_audit = _audit_btree(reader, sb.free_by_size_tree, TREE_ID_FREE_BY_SIZE, "FreeBySizeTree", errors)
        tree_heights["FreeBySizeTree"] = fbs_audit.height
        tree_pages["FreeBySizeTree"] = fbs_audit.page_count
        for start, count in fbs_audit.allocated_ranges:
            all_block_ranges.append((start, count, "FreeBySizeTree page"))

        if not sb.shared_reference_tree.is_empty():
            sref_audit = _audit_btree(
                reader, sb.shared_reference_tree, TREE_ID_SHARED_REFERENCES, "SharedReferenceTree", errors
            )
            tree_heights["SharedReferenceTree"] = sref_audit.height
            tree_pages["SharedReferenceTree"] = sref_audit.page_count
            for start, count in sref_audit.allocated_ranges:
                all_block_ranges.append((start, count, "SharedReferenceTree page"))

        if not sb.key_table_tree.is_empty():
            key_audit = _audit_btree(reader, sb.key_table_tree, TREE_ID_KEY_TABLE, "KeyTableTree", errors)
            tree_heights["KeyTableTree"] = key_audit.height
            tree_pages["KeyTableTree"] = key_audit.page_count
            for start, count in key_audit.allocated_ranges:
                all_block_ranges.append((start, count, "KeyTableTree page"))

        # 3. Verify FreeByAddressTree and FreeBySizeTree consistency
        free_by_addr_map: Dict[int, int] = {}
        prev_free_end: Optional[int] = None
        for key, raw in fba_audit.records:
            if key.record_kind != RECORD_FREE_BY_ADDRESS or key.secondary_key != 0 or key.collision_sequence != 0:
                errors.append(f"Unexpected key in FreeByAddressTree: {key}")
                continue
            if len(raw) != 8:
                errors.append(f"Invalid FreeByAddressTree value length {len(raw)}")
                continue
            count = U64_STRUCT.unpack(raw)[0]
            addr = key.primary_key
            if count == 0:
                errors.append(f"Zero-length free extent at block {addr}")
                continue
            if addr < prefix_blocks or addr + count > sb.total_blocks - 1:
                errors.append(f"Free extent [{addr}..{addr + count}) outside allocatable region")
            if prev_free_end is not None and addr <= prev_free_end:
                errors.append(f"Overlapping or uncoalesced free extents ending at {prev_free_end} and starting at {addr}")
            prev_free_end = addr + count
            free_by_addr_map[addr] = count

        free_by_size_map: Dict[int, int] = {}
        for key, raw in fbs_audit.records:
            if key.record_kind != RECORD_FREE_BY_SIZE or key.collision_sequence != 0:
                errors.append(f"Unexpected key in FreeBySizeTree: {key}")
                continue
            if len(raw) != 0:
                errors.append(f"Expected empty value in FreeBySizeTree, got {len(raw)} bytes")
            count = key.primary_key
            addr = key.secondary_key
            free_by_size_map[addr] = count

        if free_by_addr_map != free_by_size_map:
            errors.append("FreeByAddressTree and FreeBySizeTree disagree on free extents")

        free_blocks_sum = sum(free_by_addr_map.values())
        if free_blocks_sum != sb.free_blocks:
            errors.append(f"superblock.free_blocks ({sb.free_blocks}) != FreeByAddressTree sum ({free_blocks_sum})")
        for addr, count in free_by_addr_map.items():
            all_block_ranges.append((addr, count, "free extent"))

        # 4. Audit every Subvolume and its Object B+Tree
        if not subvol_audit.records:
            errors.append("SubvolumeTree contains no subvolumes")

        for key, raw in subvol_audit.records:
            if key.record_kind != RECORD_SUBVOLUME or len(raw) != SUBVOLUME_RECORD_STRUCT.size:
                errors.append(f"Invalid SubvolumeRecord entry for key {key}")
                continue
            subvol = SubvolumeRecord.unpack(raw)
            if subvol.subvolume_id != key.primary_key:
                errors.append(f"SubvolumeRecord ID {subvol.subvolume_id} != key {key.primary_key}")

            obj_tree_name = f"Subvolume[{subvol.subvolume_id}].ObjectTree"
            obj_audit = _audit_btree(reader, subvol.root_tree, subvol.subvolume_id, obj_tree_name, errors)
            tree_heights[obj_tree_name] = obj_audit.height
            tree_pages[obj_tree_name] = obj_audit.page_count

            subvol_blocks = 0
            for start, count in obj_audit.allocated_ranges:
                all_block_ranges.append((start, count, f"{obj_tree_name} page"))
                subvol_blocks += count

            if not subvol.deadlist_tree.is_empty():
                dl_name = f"Subvolume[{subvol.subvolume_id}].DeadlistTree"
                dl_audit = _audit_btree(
                    reader, subvol.deadlist_tree, TREE_ID_DEADLIST_BASE + subvol.subvolume_id, dl_name, errors
                )
                tree_heights[dl_name] = dl_audit.height
                tree_pages[dl_name] = dl_audit.page_count
                for start, count in dl_audit.allocated_ranges:
                    all_block_ranges.append((start, count, f"{dl_name} page"))
                    subvol_blocks += count

            # Parse all records in this subvolume
            objects: Dict[int, ObjectRecord] = {}
            dir_stats: Dict[int, DirectoryStatistics] = {}
            inline_data: Dict[int, bytes] = {}
            file_extents: Dict[int, List[Tuple[int, ExtentRecord]]] = {}
            dir_entries: Dict[int, List[Tuple[bytes, DirectoryEntryRecord]]] = {}
            attr_counts: Dict[int, int] = {}
            attr_names_seen: Dict[int, set] = {}

            for rec_key, rec_raw in obj_audit.records:
                obj_id = rec_key.primary_key
                kind = rec_key.record_kind
                if kind == RECORD_OBJECT:
                    if rec_key.secondary_key != 0 or rec_key.collision_sequence != 0:
                        errors.append(f"Invalid RECORD_OBJECT key {rec_key}")
                    if len(rec_raw) == DIRECTORY_RECORD_STRUCT.size:
                        dir_rec = DirectoryRecord.unpack(rec_raw)
                        if dir_rec.object.kind != OBJECT_KIND_DIRECTORY:
                            errors.append(f"152-byte ObjectRecord {obj_id} does not have OBJECT_KIND_DIRECTORY")
                        objects[obj_id] = dir_rec.object
                        dir_stats[obj_id] = dir_rec.statistics
                    elif len(rec_raw) == OBJECT_RECORD_STRUCT.size:
                        obj_rec = ObjectRecord.unpack(rec_raw)
                        if obj_rec.kind != OBJECT_KIND_FILE:
                            errors.append(f"96-byte ObjectRecord {obj_id} does not have OBJECT_KIND_FILE")
                        objects[obj_id] = obj_rec
                    else:
                        errors.append(f"Invalid ObjectRecord length {len(rec_raw)} for object {obj_id}")
                    verified_objects += 1

                elif kind == RECORD_INLINE_DATA:
                    if rec_key.secondary_key != 0 or rec_key.collision_sequence != 0:
                        errors.append(f"Invalid RECORD_INLINE_DATA key {rec_key}")
                    inline_data[obj_id] = rec_raw

                elif kind == RECORD_EXTENT:
                    if len(rec_raw) != EXTENT_RECORD_STRUCT.size:
                        errors.append(f"Invalid ExtentRecord length {len(rec_raw)} for object {obj_id}")
                        continue
                    ext = ExtentRecord.unpack(rec_raw)
                    file_extents.setdefault(obj_id, []).append((rec_key.secondary_key, ext))
                    try:
                        payload = reader.verify_and_read_pointer(ext.pointer)
                        blocks = bytes_to_blocks(ext.pointer.stored_bytes, sb.block_bytes)
                        raw_blocks = reader.read_blocks(ext.pointer.block_address, blocks)
                        if any(b != 0 for b in raw_blocks[ext.pointer.stored_bytes :]):
                            errors.append(f"Non-zero trailing slack bytes in extent at block {ext.pointer.block_address}")
                        if ext.slice_offset_bytes + ext.slice_length_bytes > len(payload):
                            errors.append(f"Extent slice exceeds logical extent bytes for object {obj_id}")
                        all_block_ranges.append(
                            (ext.pointer.block_address, blocks, f"file {obj_id} data extent")
                        )
                        subvol_blocks += blocks
                        verified_extents += 1
                    except VolumeCorruptError as exc:
                        errors.append(f"File object {obj_id} extent corrupt: {exc}")

                elif kind == RECORD_DIRECTORY_ENTRY:
                    try:
                        entry_header = DirectoryEntryRecord.unpack(rec_raw, 0)
                        tail = rec_raw[DIRECTORY_ENTRY_RECORD_STRUCT.size :]
                        if entry_header.flags & ENTRY_FLAG_EXTERNAL_NAME:
                            if len(tail) != BLOCK_POINTER_STRUCT.size:
                                raise VolumeCorruptError("Invalid external name BlockPointer length")
                            name_ptr = BlockPointer.unpack(tail, 0)
                            name = reader.verify_and_read_pointer(name_ptr)
                            blocks = bytes_to_blocks(name_ptr.stored_bytes, sb.block_bytes)
                            raw_blocks = reader.read_blocks(name_ptr.block_address, blocks)
                            if any(b != 0 for b in raw_blocks[name_ptr.stored_bytes :]):
                                errors.append(
                                    f"Non-zero trailing slack bytes in external name extent at block {name_ptr.block_address}"
                                )
                            all_block_ranges.append(
                                (name_ptr.block_address, blocks, f"dir {obj_id} external filename")
                            )
                            subvol_blocks += blocks
                            verified_extents += 1
                        else:
                            name = tail
                        if len(name) != entry_header.name_bytes:
                            raise VolumeCorruptError("Entry name_bytes mismatch")
                        validate_entry_name(name)
                        expected_hash = compute_key_hash(sb.directory_hash_salt, name)
                        if rec_key.secondary_key != expected_hash:
                            errors.append(
                                f"Dir {obj_id} entry {name!r}: hash mismatch "
                                f"(key={rec_key.secondary_key:#x}, expected={expected_hash:#x})"
                            )
                        dir_entries.setdefault(obj_id, []).append((name, entry_header))
                    except Exception as exc:
                        errors.append(f"Dir {obj_id} entry corrupt: {exc}")

                elif kind == RECORD_ATTRIBUTE:
                    try:
                        attr_header = AttributeRecord.unpack(rec_raw, 0)
                        cursor = ATTRIBUTE_RECORD_STRUCT.size
                        name_ptr = None
                        val_ptr = None
                        if attr_header.flags & ATTRIBUTE_FLAG_EXTERNAL_NAME:
                            name_ptr = BlockPointer.unpack(rec_raw, cursor)
                            cursor += BLOCK_POINTER_STRUCT.size
                        if attr_header.flags & ATTRIBUTE_FLAG_EXTERNAL_VALUE:
                            val_ptr = BlockPointer.unpack(rec_raw, cursor)
                            cursor += BLOCK_POINTER_STRUCT.size
                        if name_ptr is not None:
                            attr_name = reader.verify_and_read_pointer(name_ptr)
                            blocks = bytes_to_blocks(name_ptr.stored_bytes, sb.block_bytes)
                            raw_blocks = reader.read_blocks(name_ptr.block_address, blocks)
                            if any(b != 0 for b in raw_blocks[name_ptr.stored_bytes :]):
                                errors.append(
                                    f"Non-zero trailing slack bytes in external attribute name at block {name_ptr.block_address}"
                                )
                            all_block_ranges.append((name_ptr.block_address, blocks, f"object {obj_id} ext attr name"))
                            subvol_blocks += blocks
                            verified_extents += 1
                        else:
                            attr_name = rec_raw[cursor : cursor + attr_header.name_bytes]
                            cursor += attr_header.name_bytes
                        if val_ptr is not None:
                            attr_val = reader.verify_and_read_pointer(val_ptr)
                            blocks = bytes_to_blocks(val_ptr.stored_bytes, sb.block_bytes)
                            raw_blocks = reader.read_blocks(val_ptr.block_address, blocks)
                            if any(b != 0 for b in raw_blocks[val_ptr.stored_bytes :]):
                                errors.append(
                                    f"Non-zero trailing slack bytes in external attribute value at block {val_ptr.block_address}"
                                )
                            all_block_ranges.append((val_ptr.block_address, blocks, f"object {obj_id} ext attr value"))
                            subvol_blocks += blocks
                            verified_extents += 1
                        else:
                            attr_val = rec_raw[cursor : cursor + attr_header.value_bytes]
                            cursor += attr_header.value_bytes
                        if len(attr_name) != attr_header.name_bytes or len(attr_val) != attr_header.value_bytes or cursor != len(rec_raw):
                            raise VolumeCorruptError("AttributeRecord length mismatch")
                        expected_hash = compute_key_hash(sb.directory_hash_salt, attr_name)
                        if rec_key.secondary_key != expected_hash:
                            errors.append(f"Object {obj_id} attribute {attr_name!r} hash mismatch")
                        seen = attr_names_seen.setdefault(obj_id, set())
                        if attr_name in seen:
                            errors.append(f"Duplicate attribute {attr_name!r} on object {obj_id}")
                        seen.add(attr_name)
                        attr_counts[obj_id] = attr_counts.get(obj_id, 0) + 1
                    except Exception as exc:
                        errors.append(f"Object {obj_id} attribute corrupt: {exc}")
                else:
                    errors.append(f"Unexpected record_kind {kind} in {obj_tree_name}")

            # Verify per-object file data and attribute counts
            for obj_id, obj_rec in objects.items():
                if obj_rec.attribute_count != attr_counts.get(obj_id, 0):
                    errors.append(
                        f"Object {obj_id}: attribute_count={obj_rec.attribute_count} != actual {attr_counts.get(obj_id, 0)}"
                    )
                if obj_rec.kind == OBJECT_KIND_DIRECTORY:
                    if obj_rec.size_bytes != 0:
                        errors.append(f"Directory {obj_id}: size_bytes must be 0, got {obj_rec.size_bytes}")
                elif obj_rec.kind == OBJECT_KIND_FILE:
                    if obj_rec.flags & OBJECT_FLAG_INLINE_DATA:
                        if obj_id in file_extents:
                            errors.append(f"Inline file {obj_id} also has RECORD_EXTENT records")
                        payload = inline_data.get(obj_id, b"")
                        if len(payload) != obj_rec.size_bytes:
                            errors.append(
                                f"Inline file {obj_id}: inline bytes ({len(payload)}) != size_bytes ({obj_rec.size_bytes})"
                            )
                        if obj_rec.allocated_bytes != obj_rec.size_bytes:
                            errors.append(
                                f"Inline file {obj_id}: allocated_bytes ({obj_rec.allocated_bytes}) != size_bytes ({obj_rec.size_bytes})"
                            )
                    else:
                        if obj_id in inline_data:
                            errors.append(f"Extent file {obj_id} also has RECORD_INLINE_DATA")
                        exts = sorted(file_extents.get(obj_id, []), key=lambda pair: pair[0])
                        expected_alloc = 0
                        prev_end = 0
                        for file_offset, ext in exts:
                            if file_offset < prev_end:
                                errors.append(f"File {obj_id}: overlapping extents at offset {file_offset}")
                            if file_offset + ext.slice_length_bytes > obj_rec.size_bytes:
                                errors.append(f"File {obj_id}: extent exceeds size_bytes {obj_rec.size_bytes}")
                            prev_end = file_offset + ext.slice_length_bytes
                            expected_alloc += bytes_to_blocks(ext.pointer.stored_bytes, sb.block_bytes) * sb.block_bytes
                        if obj_rec.allocated_bytes != expected_alloc:
                            errors.append(
                                f"File {obj_id}: allocated_bytes ({obj_rec.allocated_bytes}) != extents ({expected_alloc})"
                            )

            # Verify directory graph iteratively (reachability, no cycles, no orphans, exact DirectoryStatistics)
            if ROOT_DIRECTORY_ID not in objects:
                errors.append(f"Subvolume {subvol.subvolume_id}: missing root directory (object_id=1)")
            else:
                visited: set = set()
                bfs_order: List[int] = []
                queue: List[int] = [ROOT_DIRECTORY_ID]
                q_idx = 0
                visited.add(ROOT_DIRECTORY_ID)
                root_obj = objects[ROOT_DIRECTORY_ID]
                if root_obj.parent_object_id != ROOT_DIRECTORY_ID:
                    errors.append(f"Root directory parent_object_id={root_obj.parent_object_id} != 1")

                while q_idx < len(queue):
                    dir_id = queue[q_idx]
                    q_idx += 1
                    bfs_order.append(dir_id)
                    if objects[dir_id].kind != OBJECT_KIND_DIRECTORY:
                        continue
                    seen_names: set = set()
                    for entry_name, entry in dir_entries.get(dir_id, []):
                        if entry_name in seen_names:
                            errors.append(f"Duplicate filename {entry_name!r} in directory {dir_id}")
                        seen_names.add(entry_name)
                        child_id = entry.child_object_id
                        if child_id not in objects:
                            errors.append(f"Directory {dir_id} references missing object {child_id}")
                            continue
                        child_obj = objects[child_id]
                        if child_obj.parent_object_id != dir_id:
                            errors.append(
                                f"Object {child_id} parent_object_id={child_obj.parent_object_id} != directory {dir_id}"
                            )
                        if child_obj.kind != entry.child_kind:
                            errors.append(f"Directory {dir_id} entry kind mismatch for child {child_id}")
                        if child_id in visited:
                            errors.append(f"Cycle or multi-parent reference detected at object {child_id}")
                            continue
                        visited.add(child_id)
                        queue.append(child_id)

                if len(visited) != len(objects):
                    orphans = sorted(set(objects.keys()) - visited)
                    errors.append(f"Orphaned objects unreachable from root: {orphans[:10]}")

                # Recompute exact DirectoryStatistics bottom-up iteratively
                computed_stats: Dict[int, DirectoryStatistics] = {}
                for obj_id in reversed(bfs_order):
                    obj_rec = objects[obj_id]
                    if obj_rec.kind != OBJECT_KIND_DIRECTORY:
                        continue
                    children = dir_entries.get(obj_id, [])
                    direct_count = len(children)
                    desc_files = 0
                    desc_dirs = 0
                    total_logical = 0
                    total_physical = 0
                    latest_mod = obj_rec.modified_nanoseconds
                    for _name, entry in children:
                        cid = entry.child_object_id
                        if cid not in objects:
                            continue
                        child_obj = objects[cid]
                        if child_obj.kind == OBJECT_KIND_FILE:
                            desc_files += 1
                            total_logical += child_obj.size_bytes
                            total_physical += child_obj.allocated_bytes
                            if child_obj.modified_nanoseconds > latest_mod:
                                latest_mod = child_obj.modified_nanoseconds
                        elif cid in computed_stats:
                            cstats = computed_stats[cid]
                            desc_dirs += 1 + cstats.descendant_directories
                            desc_files += cstats.descendant_files
                            total_logical += cstats.logical_bytes
                            total_physical += cstats.physical_bytes
                            if cstats.latest_modified_nanoseconds > latest_mod:
                                latest_mod = cstats.latest_modified_nanoseconds
                    stored = dir_stats.get(obj_id)
                    expected = DirectoryStatistics(
                        direct_child_count=direct_count,
                        descendant_files=desc_files,
                        descendant_directories=desc_dirs,
                        logical_bytes=total_logical,
                        physical_bytes=total_physical,
                        subtree_quota_bytes=stored.subtree_quota_bytes if stored is not None else 0,
                        latest_modified_nanoseconds=latest_mod,
                    )
                    computed_stats[obj_id] = expected
                    if stored != expected:
                        errors.append(f"Directory {obj_id} statistics mismatch: stored={stored}, expected={expected}")

            expected_used_bytes = subvol_blocks * sb.block_bytes
            if subvol.used_bytes != expected_used_bytes:
                errors.append(
                    f"Subvolume {subvol.subvolume_id}: used_bytes={subvol.used_bytes} != actual {expected_used_bytes}"
                )

        # 5. Exact whole-volume block accounting: reserved + allocated + free == total_blocks
        _merge_and_check_ranges(all_block_ranges, sb.total_blocks, errors)
        reserved_count = prefix_blocks + 1
        allocated_dynamic = sb.total_blocks - reserved_count - free_blocks_sum

        return VerificationReport(
            ok=len(errors) == 0,
            errors=errors,
            superblock=sb,
            active_source=disc.active_source,
            generation=sb.generation,
            total_blocks=sb.total_blocks,
            reserved_blocks=reserved_count,
            allocated_blocks=allocated_dynamic,
            free_blocks=free_blocks_sum,
            tree_heights=tree_heights,
            tree_pages=tree_pages,
            verified_extents=verified_extents,
            verified_objects=verified_objects,
        )


def format_inspection_report(image_path: Union[str, os.PathLike[str]]) -> str:
    """Return a plain-English human-readable summary of a GFS v1 volume."""
    with VolumeReader(image_path) as reader:
        sb = reader.superblock
        disc = reader.discovery
        label = reader.get_volume_label()
        root_obj, root_stats = reader.get_object_record(ROOT_DIRECTORY_ID)
        subvol = reader.root_subvolume

        # Collect tree heights cleanly
        tree_info_lines: List[str] = []
        for name, ptr, tid in [
            ("Subvolume Tree", sb.subvolume_tree, TREE_ID_SUBVOLUMES),
            ("Free-By-Address Tree", sb.free_by_address_tree, TREE_ID_FREE_BY_ADDRESS),
            ("Free-By-Size Tree", sb.free_by_size_tree, TREE_ID_FREE_BY_SIZE),
            ("Root Subvolume Object Tree", subvol.root_tree, ROOT_SUBVOLUME_ID),
        ]:
            if ptr.is_empty():
                tree_info_lines.append(f"  {name}: empty")
            else:
                header, _ = reader.read_verified_tree_page(ptr, tid)
                tree_info_lines.append(
                    f"  {name}: root block {ptr.block_address}, height {header.level}, root entries {header.entry_count}"
                )

        prefix = reserved_prefix_blocks(sb.block_bytes, sb.metadata_page_bytes)
        reserved = prefix + 1
        allocated = sb.total_blocks - reserved - sb.free_blocks
        flag_names: List[str] = []
        if sb.flags & VOLUME_FLAG_READ_ONLY:
            flag_names.append("read-only")
        if sb.flags & VOLUME_FLAG_CLEAN_UNMOUNT:
            flag_names.append("clean-unmount")
        if sb.flags & VOLUME_FLAG_HAS_INTENT_LOG:
            flag_names.append("has-intent-log")

        lines = [
            f"GFS v1 Volume Inspection: {image_path}",
            f"  Format Version:      {sb.format_version} (magic {sb.magic.decode('ascii')})",
            f"  Volume Identifier:   {uuid.UUID(bytes=sb.volume_identifier)}",
            f"  Volume Label:        {label if label is not None else '(none)'}",
            f"  Active Superblock:   {disc.active_source} (generation {sb.generation})",
            f"  Fallback Recovery:   {'YES (primary slot damaged or stale)' if disc.used_fallback else 'no'}",
            f"  Backup Superblock:   block {sb.backup_block_address} ({'valid' if disc.backup_superblock else 'INVALID'})",
            f"  Volume Flags:        {', '.join(flag_names) if flag_names else '(none)'}",
            f"  Directory Hash Salt: {sb.directory_hash_salt:#018x}",
            f"  Block Size:          {sb.block_bytes} B",
            f"  Metadata Page Size:  {sb.metadata_page_bytes} B ({sb.metadata_page_bytes // sb.block_bytes} blocks/page)",
            f"  Total Capacity:      {format_human_bytes(sb.total_blocks * sb.block_bytes)} ({sb.total_blocks} blocks)",
            f"  Reserved Blocks:     {reserved} blocks (prefix 0..{prefix - 1} + backup {sb.total_blocks - 1})",
            f"  Allocated Blocks:    {allocated} blocks ({format_human_bytes(allocated * sb.block_bytes)})",
            f"  Free Blocks:         {sb.free_blocks} blocks ({format_human_bytes(sb.free_blocks * sb.block_bytes)})",
            "Trees:",
            *tree_info_lines,
            "Root Subvolume (ID 1):",
            f"  Next Object ID:      {subvol.next_object_id}",
            f"  Subvolume Used:      {format_human_bytes(subvol.used_bytes)}",
        ]
        if root_stats is not None:
            lines.extend(
                [
                    f"  Direct Children:     {root_stats.direct_child_count}",
                    f"  Descendant Files:    {root_stats.descendant_files}",
                    f"  Descendant Dirs:     {root_stats.descendant_directories}",
                    f"  Logical File Bytes:  {format_human_bytes(root_stats.logical_bytes)}",
                    f"  Physical File Bytes: {format_human_bytes(root_stats.physical_bytes)}",
                    f"  Root Attributes:     {root_obj.attribute_count}",
                ]
            )
        return "\n".join(lines)


# ============================================================================
# 10. Command-Line Interface
# ============================================================================

def _cmd_format(args: argparse.Namespace) -> int:
    size_bytes = parse_byte_size(args.size)
    builder = VolumeBuilder(
        block_bytes=args.block_bytes,
        metadata_page_bytes=args.page_bytes,
        label=args.label,
    )
    sb = builder.write_image(args.image, size_bytes=size_bytes)
    print(
        f"Formatted GFS v1 image '{args.image}': "
        f"{format_human_bytes(sb.total_blocks * sb.block_bytes)} "
        f"(block={sb.block_bytes} B, page={sb.metadata_page_bytes} B, free={sb.free_blocks} blocks)"
    )
    return 0


def _parse_seed_specs(specs: Sequence[str]) -> List[Tuple[str, str]]:
    parsed: List[Tuple[str, str]] = []
    for spec in specs:
        if "=" not in spec:
            raise ValueError(f"Invalid seed specification (expected DST=SRC): {spec!r}")
        dst, src = spec.split("=", 1)
        if not dst.strip() or not src.strip():
            raise ValueError(f"Invalid seed specification (empty DST or SRC): {spec!r}")
        parsed.append((dst, src))
    return parsed


def _cmd_pack(args: argparse.Namespace) -> int:
    if args.source_dir is None and not (
        args.mkdir or args.seed or args.seed_ro or args.seed_dir or args.seed_dir_ro
    ):
        raise ValueError(
            "pack requires a source_dir or at least one of --mkdir, --seed, --seed-ro, --seed-dir, or --seed-dir-ro"
        )
    size_bytes = parse_byte_size(args.size) if args.size is not None else None
    seeds = _parse_seed_specs(args.seed)
    readonly_seeds = _parse_seed_specs(args.seed_ro)
    seed_dirs = _parse_seed_specs(args.seed_dir)
    seed_dirs_ro = _parse_seed_specs(args.seed_dir_ro)
    sb = build_gfs_image(
        args.image,
        size_bytes=size_bytes,
        block_bytes=args.block_bytes,
        metadata_page_bytes=args.page_bytes,
        label=args.label,
        source_dir=args.source_dir,
        mkdir_paths=args.mkdir,
        seeds=seeds,
        readonly_seeds=readonly_seeds,
        seed_dirs=seed_dirs,
        seed_dirs_ro=seed_dirs_ro,
        immutable_paths=args.immutable,
    )
    if args.source_dir is not None:
        print(
            f"Packed '{args.source_dir}' into GFS v1 image '{args.image}': "
            f"{format_human_bytes(sb.total_blocks * sb.block_bytes)} "
            f"(free={sb.free_blocks} blocks)"
        )
    else:
        print(
            f"Created seeded GFS v1 image '{args.image}': "
            f"{format_human_bytes(sb.total_blocks * sb.block_bytes)} "
            f"(free={sb.free_blocks} blocks)"
        )
    return 0


def _cmd_unpack(args: argparse.Namespace) -> int:
    with VolumeReader(args.image) as reader:
        dirs, files = reader.unpack_to_directory(args.dest_dir)
    print(f"Unpacked '{args.image}' into '{args.dest_dir}': {dirs} directories, {files} files")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    with VolumeReader(args.image) as reader:
        target_id = reader.resolve_path(args.path)
        obj, _ = reader.get_object_record(target_id)
        if obj.kind != OBJECT_KIND_DIRECTORY:
            raise NotADirectoryError(f"Path is not a directory: {args.path}")
        for name_bytes, entry in reader.list_directory(target_id):
            child_obj, _ = reader.get_object_record(entry.child_object_id)
            kind_label = "dir " if entry.child_kind == OBJECT_KIND_DIRECTORY else "file"
            name_str = name_bytes.decode("utf-8", errors="replace")
            print(f"{kind_label}  {child_obj.size_bytes:>12d}  {name_str}")
    return 0


def _cmd_stat(args: argparse.Namespace) -> int:
    with VolumeReader(args.image) as reader:
        target_id = reader.resolve_path(args.path)
        obj, stats = reader.get_object_record(target_id)
        attrs = reader.list_attributes(target_id)
        kind_name = "directory" if obj.kind == OBJECT_KIND_DIRECTORY else "file"
        flags: List[str] = []
        if obj.flags & OBJECT_FLAG_IMMUTABLE:
            flags.append("immutable")
        if obj.flags & OBJECT_FLAG_INLINE_DATA:
            flags.append("inline-data")
        if obj.flags & OBJECT_FLAG_COMPRESS_LZ4:
            flags.append("lz4")
        if obj.flags & OBJECT_FLAG_COMPRESS_ZSTD:
            flags.append("zstd")
        if obj.flags & OBJECT_FLAG_ENCRYPTED:
            flags.append("encrypted")
        print(f"Path:                 {args.path}")
        print(f"Object Identifier:    {target_id}")
        print(f"Parent Identifier:    {obj.parent_object_id}")
        print(f"Kind:                 {kind_name}")
        print(f"Flags:                {', '.join(flags) if flags else '(none)'}")
        print(f"Size Bytes:           {obj.size_bytes}")
        print(f"Allocated Bytes:      {obj.allocated_bytes}")
        print(f"Created Nanoseconds:  {obj.created_nanoseconds}")
        print(f"Modified Nanoseconds: {obj.modified_nanoseconds}")
        print(f"Content Version:      {obj.content_version}")
        print(f"Attribute Count:      {obj.attribute_count}")
        for attr_name, attr_val in sorted(attrs.items()):
            print(f"  Attribute {attr_name.decode('utf-8', errors='replace')}: {attr_val!r}")
        if stats is not None:
            print("Directory Statistics:")
            print(f"  Direct Children:      {stats.direct_child_count}")
            print(f"  Descendant Files:     {stats.descendant_files}")
            print(f"  Descendant Dirs:      {stats.descendant_directories}")
            print(f"  Logical Bytes:        {stats.logical_bytes}")
            print(f"  Physical Bytes:       {stats.physical_bytes}")
            print(f"  Subtree Quota Bytes:  {stats.subtree_quota_bytes}")
            print(f"  Latest Modified (ns): {stats.latest_modified_nanoseconds}")
    return 0


def _cmd_cat(args: argparse.Namespace) -> int:
    with VolumeReader(args.image) as reader:
        target_id = reader.resolve_path(args.path)
        data = reader.read_file_bytes(target_id)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    report = verify_volume(args.image)
    if not report.ok:
        print(f"VERIFY FAILED for '{args.image}' ({len(report.errors)} errors):", file=sys.stderr)
        for error in report.errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    heights_summary = ", ".join(f"{name}=h{height}({report.tree_pages[name]}p)" for name, height in report.tree_heights.items())
    print(
        f"VERIFY OK for '{args.image}': {report.verified_objects} objects, {report.verified_extents} extents, "
        f"blocks reserved={report.reserved_blocks} + allocated={report.allocated_blocks} + free={report.free_blocks} "
        f"== total={report.total_blocks}; trees [{heights_summary}]"
    )
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    print(format_inspection_report(args.image))
    return 0


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gfs_tool.py",
        description="GeodeFS (GFS v1) reference formatter, packer, reader, inspector, and Merkle verifier.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_format = subparsers.add_parser("format", help="Create a fresh empty GFS v1 volume image.")
    p_format.add_argument("image", help="Output image file path")
    p_format.add_argument("--size", required=True, help="Total volume size (e.g. 64M, 1048576)")
    p_format.add_argument("--block-bytes", type=int, default=DEFAULT_BLOCK_BYTES, help="Block size (power of two >= 4096)")
    p_format.add_argument(
        "--page-bytes", type=int, default=DEFAULT_METADATA_PAGE_BYTES, help="Metadata page size (power of two >= block-bytes)"
    )
    p_format.add_argument("--label", default=None, help="Optional UTF-8 volume label")
    p_format.set_defaults(handler=_cmd_format)

    p_pack = subparsers.add_parser(
        "pack",
        help="Pack a host directory tree and/or seeded files/directories into a new GFS v1 image.",
    )
    p_pack.add_argument("image", help="Output image file path")
    p_pack.add_argument("source_dir", nargs="?", default=None, help="Optional host source directory to pack")
    p_pack.add_argument("--size", default=None, help="Optional explicit total volume size (auto-sized if omitted)")
    p_pack.add_argument("--block-bytes", type=int, default=DEFAULT_BLOCK_BYTES, help="Block size (power of two >= 4096)")
    p_pack.add_argument(
        "--page-bytes", type=int, default=DEFAULT_METADATA_PAGE_BYTES, help="Metadata page size (power of two >= block-bytes)"
    )
    p_pack.add_argument("--label", default=None, help="Optional UTF-8 volume label")
    p_pack.add_argument(
        "--immutable",
        "--ro-dir",
        dest="immutable",
        action="extend",
        nargs="+",
        default=[],
        metavar="RELPATH",
        help="Mark one or more volume files or directories immutable (OBJECT_FLAG_IMMUTABLE); repeatable",
    )
    p_pack.add_argument(
        "--mkdir",
        dest="mkdir",
        action="extend",
        nargs="+",
        default=[],
        metavar="RELPATH",
        help="Create one or more directories (and missing parents) inside the volume; repeatable",
    )
    p_pack.add_argument(
        "--seed",
        dest="seed",
        action="extend",
        nargs="+",
        default=[],
        metavar="DST=SRC",
        help="Copy host file SRC to volume path DST (auto-creating parent directories); repeatable",
    )
    p_pack.add_argument(
        "--seed-ro",
        dest="seed_ro",
        action="extend",
        nargs="+",
        default=[],
        metavar="DST=SRC",
        help="Copy host file SRC to volume path DST and mark it immutable (OBJECT_FLAG_IMMUTABLE); repeatable",
    )
    p_pack.add_argument(
        "--seed-dir",
        dest="seed_dir",
        action="extend",
        nargs="+",
        default=[],
        metavar="DST=SRC_DIR",
        help="Recursively copy host directory SRC_DIR to volume path DST (skipping .git); repeatable",
    )
    p_pack.add_argument(
        "--seed-dir-ro",
        dest="seed_dir_ro",
        action="extend",
        nargs="+",
        default=[],
        metavar="DST=SRC_DIR",
        help="Recursively copy host directory SRC_DIR to volume path DST (skipping .git) and mark DST and all descendants immutable; repeatable",
    )
    p_pack.set_defaults(handler=_cmd_pack)

    p_unpack = subparsers.add_parser("unpack", help="Unpack a GFS v1 image into a host directory.")
    p_unpack.add_argument("image", help="Input GFS v1 image path")
    p_unpack.add_argument("dest_dir", help="Destination host directory")
    p_unpack.set_defaults(handler=_cmd_unpack)

    p_list = subparsers.add_parser("list", help="List entries of a directory inside a GFS v1 image.")
    p_list.add_argument("image", help="Input GFS v1 image path")
    p_list.add_argument("path", nargs="?", default="/", help="Directory path inside volume (default '/')")
    p_list.set_defaults(handler=_cmd_list)

    p_stat = subparsers.add_parser("stat", help="Display metadata and statistics for an object inside a GFS v1 image.")
    p_stat.add_argument("image", help="Input GFS v1 image path")
    p_stat.add_argument("path", help="Object path inside volume")
    p_stat.set_defaults(handler=_cmd_stat)

    p_cat = subparsers.add_parser("cat", help="Write raw contents of a file inside a GFS v1 image to stdout.")
    p_cat.add_argument("image", help="Input GFS v1 image path")
    p_cat.add_argument("path", help="File path inside volume")
    p_cat.set_defaults(handler=_cmd_cat)

    p_verify = subparsers.add_parser("verify", help="Run full Merkle scrub and invariant verification on a GFS v1 image.")
    p_verify.add_argument("image", help="Input GFS v1 image path")
    p_verify.set_defaults(handler=_cmd_verify)

    p_inspect = subparsers.add_parser("inspect", help="Print a plain-English summary of a GFS v1 image.")
    p_inspect.add_argument("image", help="Input GFS v1 image path")
    p_inspect.set_defaults(handler=_cmd_inspect)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

# GFS v1 — GeodeFS On-Disk Format & Engine Specification

> **Status:** Authoritative clean-break **v1** specification (`"GEODEFS1"`, `sharkkhq/gfs`).
> **Core Invariants:**
> 1. **Plain English inside and out** — zero C abbreviations, zero Unix jargon (`TreePage` for B+Tree pages, `Object` for files and directories, `*_nanoseconds`, `DirectoryStatistics`), and zero module-name stutter.
> 2. **Zero arbitrary limits** — full 64-bit volume sizes, file sizes, extent sizes, object identifiers, attribute counts, key slots, and feature masks; arbitrary-length UTF-8 filenames, volume labels, and extended attributes (inline fast path with automatic external-extent overflow); iterative arbitrary-depth directory trees; dynamically growable runtime tables bounded strictly by `Job` memory budgets and real hardware capacity.
> 3. **Userspace owns the work; the kernel owns the grants** — executes in a restartable userspace service (`storage.exe`) over Ruby's mediated zero-copy `BlockVolume` + `DmaBuf` + `Port` + `ChannelEnd` + `VmObj` capabilities.
> 4. **End-to-end Merkle integrity** — parent-pointer BLAKE3-256 (default), XXH3-128 (opt-in), or AEAD authentication tags (encrypted) catch bitrot, torn writes, phantom writes, and misdirected writes.

---

## 1. Fundamental Geometry & Zero-Limits Guarantees

| Property | Design Rule |
| :--- | :--- |
| **Byte Order & Magic** | Little-endian integers across `x86_64` and `aarch64`. All 8-byte on-disk magic fields are stored as `[8]u8` byte arrays so on-disk bytes read naturally in hex dumps and static magic probes (`"GEODEFS1"`, `"GFSPAGE1"`, `"GFSLOG01"`). |
| **Data Block Size (`block_bytes`)** | Any power of two `>= max(4096, physical_sector_bytes)` (default `4096`; `16384` supported natively). **All** on-disk `block_address` and `block_count` fields across every struct and tree are strictly in `block_bytes` units. |
| **Metadata Page Size (`metadata_page_bytes`)** | Any power of two `>= block_bytes` (default `16384`; `4096` supported for small images). All intra-page offsets and lengths are `u32`. |
| **Volume & File Sizes** | Full `u64` blocks (`total_blocks`) and full `u64` byte counts (`size_bytes`, `logical_bytes`, `stored_bytes`, `slice_offset_bytes`, `slice_length_bytes`). |
| **Object & Subvolume Identifiers** | Full `u64` monotonic identifiers (`0` = invalid, `1` = root directory / root subvolume). System trees use dedicated high `tree_identifier` constants (`0xFFFF_FFFF_FFFF_FF00..`) that can never collide with subvolume IDs. |
| **Filename Length** | Any non-empty UTF-8 byte sequence containing neither `'/'` nor NUL (`0x00`), and not equal to `"."` or `".."`. Names `<= metadata_page_bytes / 4` store inline in the directory entry leaf record; arbitrarily longer names automatically spill into an external `BlockPointer` extent (`ENTRY_FLAG_EXTERNAL_NAME`). |
| **Volume Label & Extended Attributes** | Arbitrary UTF-8 / byte spans stored inline when small and spilled to external `BlockPointer` extents (`ATTRIBUTE_FLAG_EXTERNAL_NAME` / `ATTRIBUTE_FLAG_EXTERNAL_VALUE`) when large. The volume label is stored as the root subvolume's `volume.label` attribute (zero fixed-width truncation). |
| **Directory Nesting Depth** | Strictly **unlimited**. All path walks, cycle checks, ancestor statistics updates, and rename Lowest-Common-Ancestor walks are iterative (never recursive on stack). |
| **Timestamps** | Signed `i64` nanoseconds since Unix epoch across both GFS and the Storage Protocol (`TIMESTAMP_UNKNOWN = -9223372036854775808` / `i64::MIN`). |
| **Runtime Concurrency Tables** | Open handles, active transactions, staged operations, cache entries, and client channels live in growable `VmObj`-backed arenas bounded strictly by the owning `Job`'s memory limit. |

---

## 2. On-Disk Layout & Superblock Discovery

```text
Block 0 .. 3            : Primary Superblock Ring (4 dedicated >= 4 KiB physical failure units,
                          slot = generation & 3; freshly formatted volumes start at generation = 1)
Blocks 4 .. R-1         : Reserved alignment padding when metadata_page_bytes > 4 * block_bytes,
                          where R = max(4, metadata_page_bytes / block_bytes)
Blocks R .. N-2         : Dynamically allocated CoW data extents, metadata B+Tree pages,
                          deadlist B+Tree pages, and optional Sync Intent Log ring
Block N-1               : Backup Superblock (slot_block_address == backup_block_address == N-1;
                          excluded from allocator; updated on clean unmount & periodic checkpoints)
```

### Mount & Discovery Procedure
1. Read `Superblock` at byte offset `0` (Slot 0).
   - If Slot 0 is valid, it directly provides `block_bytes` and `total_blocks`. Read Slots `1, 2, 3` at `1 * block_bytes`, `2 * block_bytes`, `3 * block_bytes`.
   - If Slot 0 is torn/corrupt, probe candidate power-of-two `block_bytes = 4096 << k` (`k = 0..16`, bounded by volume byte length) at `1 * block_bytes`, `2 * block_bytes`, `3 * block_bytes`, and the end-of-volume backup superblock at `volume_bytes - block_bytes`.
2. A primary superblock slot `s` (`0..3`) is valid iff:
   - `magic == "GEODEFS1"`, `format_version == 1`, `generation >= 1`,
   - `block_bytes` is a power of two `>= 4096`, `metadata_page_bytes` is a power of two `>= block_bytes`,
   - `(generation & 3) == s` AND `slot_block_address == s`,
   - `superblock_digest == BLAKE3_256(superblock[0x000 .. 0x3E0])`.
   A backup superblock is valid under the same checks except `slot_block_address == backup_block_address == total_blocks - 1`.
3. Feature compatibility checks before mount:
   - Unknown bit in `incompatible_features` → **refuse mount (`ERR_UNSUPPORTED`)**.
   - Unknown bit in `read_only_compatible_features` → **force read-only mount** (refuse writable mount with `ERR_ACCESS`).
   - Unknown bit in `compatible_features` → safe to mount read-write.
4. Select the valid superblock with the highest `generation`.
5. If `intent_log_block_count > 0`, replay any unbroken BLAKE3-chained `IntentLogHeader` transactions where `sequence > intent_log_committed_sequence` and `base_generation == generation` (§5), then advance to `generation + 1`. Clean unmount leaves 0 intent-log blocks to replay (`O(1)` mount).

---

## 3. Canonical System Trees & Key Ordering

Every B+Tree in GFS v1 uses the exact same `TreePageHeader` + `TreeKey` engine. Total order on `TreeKey` is lexicographical on:

`(primary_key, record_kind, secondary_key, collision_sequence)`

(`TreeKey.flags` and `TreeKey.reserved` do **not** participate in ordering and must be zero unless specified.)

### Hash Function for Directory & Attribute Keys
- `key_hash(salt, bytes)`: Compute `BLAKE3_256` keyed with a 32-byte key formed by repeating little-endian `salt: u64` four times (`salt || salt || salt || salt`) over `bytes[0..length]`, then take the first 8 bytes as a little-endian `u64`.
- **Collision Rule:** Lookup MUST range-scan **all** entries matching `(primary_key, record_kind, secondary_key, *)` from `collision_sequence = 0` upward without stopping at gaps (deleting `collision_sequence = 0` must never hide `collision_sequence = 1`). Insert picks the lowest unused `collision_sequence` in `0..0xFFFF_FFFF`.

### Tree Schema Table

| Tree | `tree_identifier` | `primary_key` | `record_kind` | `secondary_key` | Leaf Value |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Subvolume Tree** | `TREE_ID_SUBVOLUMES` | `subvolume_id` | `RECORD_SUBVOLUME (16)` | `0` | `SubvolumeRecord` (224 B) |
| **Free By Address** | `TREE_ID_FREE_BY_ADDRESS` | `block_address` | `RECORD_FREE_BY_ADDRESS (17)` | `0` | `block_count: u64` (8 B) |
| **Free By Size** | `TREE_ID_FREE_BY_SIZE` | `block_count` | `RECORD_FREE_BY_SIZE (18)` | `block_address` | empty (0 B) |
| **Shared References** | `TREE_ID_SHARED_REFERENCES` | `physical_extent_address` | `RECORD_SHARED_REFERENCE (19)` | `0` | `SharedReferenceRecord` (16 B) |
| **Key Table** | `TREE_ID_KEY_TABLE` | `key_slot` | `RECORD_KEY_ENTRY (20)` | `0` | `KeyEntryRecord` (96 B) |
| **Subvolume Deadlist** | `TREE_ID_DEADLIST_BASE + subvolume_id` | `birth_generation` | `RECORD_DEADLIST (21)` | `block_address` | `block_count: u64` (8 B) |
| **Subvolume Object Tree** | `subvolume_id` (`1..`) | `object_id` | `RECORD_OBJECT (1)` | `0` | `ObjectRecord` (96 B) or `DirectoryRecord` (152 B) |
| ↳ *Inline File Data* | `subvolume_id` | `object_id` | `RECORD_INLINE_DATA (2)` | `0` | Raw/compressed/encrypted file bytes |
| ↳ *File Data Extent* | `subvolume_id` | `object_id` | `RECORD_EXTENT (3)` | `file_byte_offset` | `ExtentRecord` (88 B) |
| ↳ *Directory Entry* | `subvolume_id` | `directory_object_id` | `RECORD_DIRECTORY_ENTRY (4)` | `key_hash(salt, name)` | `DirectoryEntryRecord` (24 B) + inline name or `BlockPointer` |
| ↳ *Extended Attribute* | `subvolume_id` | `object_id` | `RECORD_ATTRIBUTE (5)` | `key_hash(salt, attr_name)` | `AttributeRecord` (24 B) + name + value (8-byte aligned!) |

### Alignment Rule Inside Leaf Pages
Every `LeafSlot.value_offset` MUST be **8-byte aligned** (rounded down to a multiple of 8 when packing from the end of the page). Inside `AttributeRecord` payloads, external `BlockPointer`s precede variable-length inline bytes (or inline name length is rounded up to an 8-byte boundary before any trailing `BlockPointer`) so every struct field is naturally aligned on both `x86_64` and `aarch64`.

---

## 4. Frozen On-Disk Structures (Hydro `layout=c`, Exact Size Proofs)

```hydro
// 8-byte natural-order magic constants (stored as [8]u8 on disk)
// SUPERBLOCK_MAGIC = "GEODEFS1"
// TREE_PAGE_MAGIC  = "GFSPAGE1"
// INTENT_LOG_MAGIC = "GFSLOG01"
export const FORMAT_VERSION_1: u32  = 1
export const INVALID_OBJECT_ID: u64 = 0
export const ROOT_DIRECTORY_ID: u64 = 1
export const ROOT_SUBVOLUME_ID: u64 = 1
export const TIMESTAMP_UNKNOWN: i64 = -9223372036854775807 - 1 // i64::MIN

// Reserved system tree identifiers (distinct from subvolume_id 1 .. 0x7FFF_FFFF_FFFF_FFFF)
export const TREE_ID_SUBVOLUMES: u64        = 0xFFFF_FFFF_FFFF_FF01
export const TREE_ID_FREE_BY_ADDRESS: u64   = 0xFFFF_FFFF_FFFF_FF02
export const TREE_ID_FREE_BY_SIZE: u64      = 0xFFFF_FFFF_FFFF_FF03
export const TREE_ID_SHARED_REFERENCES: u64 = 0xFFFF_FFFF_FFFF_FF04
export const TREE_ID_KEY_TABLE: u64         = 0xFFFF_FFFF_FFFF_FF05
export const TREE_ID_DEADLIST_BASE: u64     = 0x8000_0000_0000_0000 // + subvolume_id

// BlockPointer.flags
export const POINTER_FLAG_METADATA: u16  = 1 << 0
export const POINTER_FLAG_SHARED: u16    = 1 << 1
export const POINTER_FLAG_ENCRYPTED: u16 = 1 << 2

// Checksum algorithms (BlockPointer.checksum_kind)
export const CHECKSUM_NONE: u8       = 0
export const CHECKSUM_BLAKE3_256: u8 = 1 // Default for all metadata & data
export const CHECKSUM_XXH3_128: u8   = 2 // Opt-in non-crypto fast integrity
export const CHECKSUM_AEAD_TAG: u8   = 3 // Automatic when POINTER_FLAG_ENCRYPTED is set

// Compression algorithms (BlockPointer.compression_kind)
export const COMPRESSION_NONE: u8 = 0
export const COMPRESSION_LZ4: u8  = 1
export const COMPRESSION_ZSTD: u8 = 2

// Encryption ciphers (KeyEntryRecord.cipher_kind)
export const CIPHER_NONE: u8                = 0
export const CIPHER_XCHACHA20_POLY1305: u8  = 1 // Default (192-bit nonce, constant-time ARX)
export const CIPHER_AES_256_GCM: u8         = 2 // Hardware-accelerated (96-bit nonce)

// TreeKey.record_kind
export const RECORD_OBJECT: u8           = 1
export const RECORD_INLINE_DATA: u8      = 2
export const RECORD_EXTENT: u8           = 3
export const RECORD_DIRECTORY_ENTRY: u8  = 4
export const RECORD_ATTRIBUTE: u8        = 5
export const RECORD_SUBVOLUME: u8        = 16
export const RECORD_FREE_BY_ADDRESS: u8  = 17
export const RECORD_FREE_BY_SIZE: u8     = 18
export const RECORD_SHARED_REFERENCE: u8 = 19
export const RECORD_KEY_ENTRY: u8        = 20
export const RECORD_DEADLIST: u8         = 21

// Object kinds
export const OBJECT_KIND_DIRECTORY: u16 = 1
export const OBJECT_KIND_FILE: u16      = 2

// Superblock.flags
export const VOLUME_FLAG_READ_ONLY: u32      = 1 << 0
export const VOLUME_FLAG_CLEAN_UNMOUNT: u32  = 1 << 1
export const VOLUME_FLAG_HAS_INTENT_LOG: u32 = 1 << 2

// ObjectRecord.flags
export const OBJECT_FLAG_IMMUTABLE: u16      = 1 << 0
export const OBJECT_FLAG_INLINE_DATA: u16    = 1 << 1
export const OBJECT_FLAG_COMPRESS_LZ4: u16   = 1 << 2
export const OBJECT_FLAG_COMPRESS_ZSTD: u16  = 1 << 3
export const OBJECT_FLAG_ENCRYPTED: u16      = 1 << 4
export const OBJECT_FLAG_FAST_CHECKSUM: u16  = 1 << 5

// DirectoryEntryRecord.flags
export const ENTRY_FLAG_EXTERNAL_NAME: u16   = 1 << 0
export const ENTRY_FLAG_ENCRYPTED_NAME: u16  = 1 << 1

// AttributeRecord.flags
export const ATTRIBUTE_FLAG_EXTERNAL_NAME: u16  = 1 << 0
export const ATTRIBUTE_FLAG_EXTERNAL_VALUE: u16 = 1 << 1
export const ATTRIBUTE_FLAG_ENCRYPTED: u16      = 1 << 2

// IntentLogHeader.flags
export const INTENT_LOG_FLAG_CONTINUATION: u32 = 1 << 0 // more fragments follow for this transaction
export const INTENT_LOG_FLAG_COMMIT: u32       = 1 << 1 // final fragment completing atomic transaction

// 1. Merkle Block Pointer — 80 bytes (naturally 8-byte aligned, full u64 lengths & key_slot!)
export struct BlockPointer
    block_address:    u64    // +0x00 physical start block (in block_bytes units; 0 = empty/sparse)
    birth_generation: u64    // +0x08 transaction generation when physical block was allocated
    logical_bytes:    u64    // +0x10 uncompressed logical byte count of the full physical extent
    stored_bytes:     u64    // +0x18 physical payload byte count on media
    key_slot:         u64    // +0x20 encryption key slot (0 = plaintext)
    flags:            u16    // +0x28 POINTER_FLAG_*
    checksum_kind:    u8     // +0x2A CHECKSUM_*
    compression_kind: u8     // +0x2B COMPRESSION_*
    reserved:         u32    // +0x2C reserved zero
    digest:           [32]u8 // +0x30 BLAKE3-256 | [XXH3_128, 0] | [AEAD_TAG128, SALT128]
end
const assert(sizeof(BlockPointer) == 80)

// 2. File Data Extent Record — 104 bytes (supports O(1) partial clones & partial CoW overwrites!)
export struct ExtentRecord
    pointer:                  BlockPointer // +0x00 (80 B) immutable physical extent (keyed in SharedReferenceTree!)
    slice_offset_bytes:       u64          // +0x50 byte offset within pointer's uncompressed logical_bytes
    slice_length_bytes:       u64          // +0x58 logical byte length exposed to this file at TreeKey.secondary_key
    reference_generation:     u64          // +0x60 generation when THIS file reference was created (deadlist pivot!)
end
const assert(sizeof(ExtentRecord) == 104)

// 3. Volume Superblock — 1024 bytes (clean room for future roots; occupies bytes [0..1024) of >= 4 KiB slot)
export struct Superblock
    magic:                         [8]u8        // +0x000 "GEODEFS1"
    format_version:                u32          // +0x008 FORMAT_VERSION_1 (1)
    flags:                         u32          // +0x00C VOLUME_FLAG_*
    generation:                    u64          // +0x010 monotonic checkpoint generation (>= 1; slot = gen & 3)
    slot_block_address:            u64          // +0x018 expected block address of this slot (anti-misdirection)
    block_bytes:                   u32          // +0x020 data block size (power of two >= 4096)
    metadata_page_bytes:           u32          // +0x024 B+Tree page size (power of two >= block_bytes)
    total_blocks:                  u64          // +0x028 total volume blocks
    free_blocks:                   u64          // +0x030 free blocks at this committed generation
    next_subvolume_id:             u64          // +0x038 monotonic subvolume/snapshot ID allocator
    volume_identifier:             [16]u8       // +0x040 RFC 4122 volume UUID
    directory_hash_salt:           u64          // +0x050 per-volume random salt
    intent_log_start_block:        u64          // +0x058 optional Sync Intent Log start block (0 = disabled)
    intent_log_block_count:        u64          // +0x060 optional Sync Intent Log block count (0 = disabled)
    intent_log_head_block:         u64          // +0x068 next ring offset (0 .. intent_log_block_count-1)
    intent_log_committed_sequence: u64          // +0x070 highest intent-log sequence absorbed into checkpoint
    compatible_features:           u64          // +0x078 backward-compatible feature bits (full u64)
    incompatible_features:         u64          // +0x080 mount-required feature bits (full u64)
    read_only_compatible_features: u64          // +0x088 read-only compatible feature bits (full u64)
    default_checksum_kind:         u8           // +0x090 CHECKSUM_BLAKE3_256
    default_compression_kind:      u8           // +0x091 COMPRESSION_NONE | COMPRESSION_LZ4
    reserved_header0:              u16          // +0x092 reserved zero
    reserved_header1:              u32          // +0x094 reserved zero
    backup_block_address:          u64          // +0x098 block address of backup superblock (total_blocks - 1)
    subvolume_tree:                BlockPointer // +0x0A0 (80 B) root of SubvolumeTree
    free_by_address_tree:          BlockPointer // +0x0F0 (80 B) root of FreeByAddressTree
    free_by_size_tree:             BlockPointer // +0x140 (80 B) root of FreeBySizeTree
    shared_reference_tree:         BlockPointer // +0x190 (80 B) root of SharedReferenceTree (0 if unused)
    key_table_tree:                BlockPointer // +0x1E0 (80 B) root of KeyTableTree (0 if plaintext)
    reserved_tail:                 [432]u8      // +0x230 reserved zero (room for 5 future BlockPointers)
    superblock_digest:             [32]u8       // +0x3E0 BLAKE3-256 over bytes [0x000..0x3E0)
end
const assert(sizeof(Superblock) == 1024)

// 4. Unified Ordered B+Tree Key — 24 bytes
// Total order: (primary_key, record_kind, secondary_key, collision_sequence)
export struct TreeKey
    primary_key:        u64 // +0x00 object_id | subvolume_id | block_address | block_count | birth_generation
    secondary_key:      u64 // +0x08 0 | file_byte_offset | key_hash | block_address
    collision_sequence: u32 // +0x10 deterministic collision sequence (0..2^32-1)
    record_kind:        u8  // +0x14 RECORD_*
    flags:              u8  // +0x15 key flags (excluded from sort order)
    reserved:           u16 // +0x16 reserved zero
end
const assert(sizeof(TreeKey) == 24)

// 5. B+Tree Slotted Page Header — 64 bytes
export struct TreePageHeader
    magic:                  [8]u8 // +0x00 "GFSPAGE1"
    generation:             u64   // +0x08 must equal parent BlockPointer.birth_generation
    self_block_address:     u64   // +0x10 must equal parent BlockPointer.block_address
    tree_identifier:        u64   // +0x18 must equal expected tree_identifier
    key_slot:               u64   // +0x20 encryption key slot (0 = plaintext)
    entry_count:            u32   // +0x28 number of InternalEntry or LeafSlot items
    free_start_offset:      u32   // +0x2C byte offset immediately after entry/slot array
    free_end_offset:        u32   // +0x30 byte offset of lowest packed value byte
    reclaimable_free_bytes: u32   // +0x34 total free bytes inside this page
    level:                  u8    // +0x38 0 = leaf, 1+ = internal index (verified on every descent!)
    page_flags:             u8    // +0x39 page flags
    reserved0:              u16   // +0x3A reserved zero
    reserved1:              u32   // +0x3C reserved zero
end
const assert(sizeof(TreePageHeader) == 64)

// Internal Page Entry (level > 0): 104 bytes -> fanout = 156 per 16 KiB page!
export struct InternalEntry
    minimum_key: TreeKey      // +0x00 (24 B)
    child:       BlockPointer // +0x18 (80 B)
end
const assert(sizeof(InternalEntry) == 104)

// Leaf Page Slot Entry (level == 0; values packed downward at 8-byte aligned offsets): 40 bytes
export struct LeafSlot
    key:          TreeKey // +0x00 (24 B)
    value_offset: u32     // +0x18 8-byte-aligned offset within leaf page
    value_bytes:  u32     // +0x1C exact byte length of payload
    value_flags:  u32     // +0x20 record-local flags
    reserved:     u32     // +0x24 reserved zero
end
const assert(sizeof(LeafSlot) == 40)

// 6. Exact Recursive Directory Statistics — 56 bytes
// Note: latest_modified_nanoseconds tracks the latest mutation or structural-change timestamp
// within this subtree (updated on create/write/delete/rename in O(depth), exact by construction).
export struct DirectoryStatistics
    direct_child_count:          u64 // +0x00 immediate children of this directory
    descendant_files:            u64 // +0x08 total recursive files
    descendant_directories:      u64 // +0x10 total recursive subdirectories
    logical_bytes:               u64 // +0x18 total recursive logical file bytes
    physical_bytes:              u64 // +0x20 total recursive physical allocated bytes
    subtree_quota_bytes:         u64 // +0x28 optional hard byte limit (0 = unlimited)
    latest_modified_nanoseconds: i64 // +0x30 signed UTC ns of latest subtree mutation/structural change
end
const assert(sizeof(DirectoryStatistics) == 56)

// 7. File Object Record (96 bytes) & Directory Record (152 bytes)
export struct ObjectRecord
    parent_object_id:     u64 // +0x00 single parent directory ID (1 for root itself)
    size_bytes:           u64 // +0x08 logical file byte length (always 0 for directories)
    allocated_bytes:      u64 // +0x10 physical bytes allocated to this object
    created_nanoseconds:  i64 // +0x18 signed UTC nanoseconds (TIMESTAMP_UNKNOWN if unset)
    modified_nanoseconds: i64 // +0x20 signed UTC nanoseconds
    created_generation:   u64 // +0x28 transaction generation created
    modified_generation:  u64 // +0x30 transaction generation last modified (MVCC check)
    key_slot:             u64 // +0x38 inheritable encryption key slot (0 = plaintext)
    content_version:      u64 // +0x40 monotonic version incremented on every mutation
    attribute_count:      u64 // +0x48 exact extended attribute count (O(1) ObjectInfo!)
    kind:                 u16 // +0x50 OBJECT_KIND_DIRECTORY (1) | OBJECT_KIND_FILE (2)
    flags:                u16 // +0x52 OBJECT_FLAG_*
    reserved:             u32 // +0x54 reserved zero
    reserved_tail:        u64 // +0x58 reserved zero
end
const assert(sizeof(ObjectRecord) == 96)

export struct DirectoryRecord
    object:     ObjectRecord        // +0x00 (96 B)
    statistics: DirectoryStatistics // +0x60 (56 B)
end
const assert(sizeof(DirectoryRecord) == 152)

// 8. Directory Entry Header — 24 bytes (followed by inline UTF-8 name OR 80 B BlockPointer)
export struct DirectoryEntryRecord
    child_object_id: u64 // +0x00 target object_id
    name_bytes:      u64 // +0x08 exact UTF-8 byte length (full u64, unlimited!)
    child_kind:      u16 // +0x10 cached OBJECT_KIND_*
    flags:           u16 // +0x12 ENTRY_FLAG_*
    reserved:        u32 // +0x14 reserved zero
end
const assert(sizeof(DirectoryEntryRecord) == 24)

// 9. Extended Attribute Header — 24 bytes
// Layout after header (all BlockPointers strictly 8-byte aligned):
//   [optional 80 B name_pointer if ATTRIBUTE_FLAG_EXTERNAL_NAME]
//   [optional 80 B value_pointer if ATTRIBUTE_FLAG_EXTERNAL_VALUE]
//   [optional inline name bytes if !EXTERNAL_NAME]
//   [optional inline value bytes if !EXTERNAL_VALUE]
export struct AttributeRecord
    name_bytes:  u64 // +0x00 exact UTF-8 attribute name byte length (full u64)
    value_bytes: u64 // +0x08 exact attribute value byte length (full u64)
    flags:       u16 // +0x10 ATTRIBUTE_FLAG_*
    reserved0:   u16 // +0x12 reserved zero
    reserved1:   u32 // +0x14 reserved zero
end
const assert(sizeof(AttributeRecord) == 24)

// 10. Subvolume / Snapshot Record — 232 bytes (stored in SubvolumeTree)
export struct SubvolumeRecord
    subvolume_id:                 u64          // +0x00 unique ID (1 = root subvolume)
    parent_snapshot_id:           u64          // +0x08 previous snapshot in linear lineage (0 = none)
    snapshot_generation:          u64          // +0x10 frozen generation if snapshot (0 = live writable)
    previous_snapshot_generation: u64          // +0x18 most recent snapshot generation (deadlist pivot)
    next_object_id:               u64          // +0x20 per-subvolume monotonic object_id allocator
    default_key_slot:             u64          // +0x28 default encryption key slot (0 = plaintext)
    quota_bytes:                  u64          // +0x30 optional hard subvolume byte limit (0 = unlimited)
    used_bytes:                   u64          // +0x38 physical bytes accounted to this subvolume
    flags:                        u32          // +0x40 read-only / snapshot / encrypted flags
    reserved:                     u32          // +0x44 reserved zero
    root_tree:                    BlockPointer // +0x48 (80 B) Merkle root of subvolume Object B+Tree
    deadlist_tree:                BlockPointer // +0x98 (80 B) Merkle root of subvolume Deadlist B+Tree
end
const assert(sizeof(SubvolumeRecord) == 232)

// 11. Lazy Shared Reference Record — 16 bytes (keyed by immutable physical_extent_address)
export struct SharedReferenceRecord
    reference_count: u64 // +0x00 logical extent-reference count (physical extent freed when 1 -> 0)
    block_count:     u64 // +0x08 physical block_bytes count
end
const assert(sizeof(SharedReferenceRecord) == 16)

// 12. Encryption Key Slot Entry — 96 bytes (stored in KeyTableTree; never stores raw plaintext keys)
export struct KeyEntryRecord
    key_slot:       u64    // +0x00 unique monotonic key slot ID
    cipher_kind:    u8     // +0x08 CIPHER_XCHACHA20_POLY1305 (1) | CIPHER_AES_256_GCM (2)
    flags:          u8     // +0x09 key flags
    reserved0:      u16    // +0x0A reserved zero
    reserved1:      u32    // +0x0C reserved zero
    key_salt:       [32]u8 // +0x10 random 256-bit salt for KDF / key wrapping
    key_verify_mac: [32]u8 // +0x30 BLAKE3 keyed MAC verifying unlocked capability key
    wrapped_nonce:  [16]u8 // +0x50 optional wrapping metadata
end
const assert(sizeof(KeyEntryRecord) == 96)

// 13. Optional Sync Intent Log Block Header — 96 bytes (written via single BLOCK_F_FUA / atomic block)
// Chained: digest = BLAKE3_256(header[0x00..0x40] || payload[0..payload_bytes] || previous_digest),
// where previous_digest for the first block after checkpoint = superblock.superblock_digest.
export struct IntentLogHeader
    magic:              [8]u8  // +0x00 "GFSLOG01"
    sequence:           u64    // +0x08 monotonic block sequence (> superblock.intent_log_committed_sequence)
    base_generation:    u64    // +0x10 checkpoint generation this record extends
    self_block_address: u64    // +0x18 expected physical ring block address (anti-misdirection)
    transaction_id:     u64    // +0x20 logical transaction ID grouping CONTINUATION..COMMIT fragments
    fragment_index:     u64    // +0x28 0-based fragment index within transaction_id
    operation_count:    u64    // +0x30 total operations in this transaction (full u64)
    payload_bytes:      u32    // +0x38 payload bytes contained in THIS block (<= block_bytes - 96)
    flags:              u32    // +0x3C INTENT_LOG_FLAG_*
    digest:             [32]u8 // +0x40 BLAKE3-256 chain digest
end
const assert(sizeof(IntentLogHeader) == 96)
```

---

## 5. Sound Reclamation, Encryption & Crash-Durability Proofs

### 5.1 Sound Reflink × Snapshot Reclamation (Zero Use-After-Free, Zero Leaks)
1. **Immutable Physical Extents + Slicing:** Every `ExtentRecord` references an immutable physical extent (`pointer: BlockPointer`, whose `block_address` is the extent's physical root) and exposes `[slice_offset_bytes .. slice_offset_bytes + slice_length_bytes)` at `TreeKey.secondary_key`. Partial clones (`CLONE_RANGE`) and partial overwrites create new `ExtentRecord` slices pointing to the **same** immutable physical `pointer.block_address` — **never** registering sub-addresses in `SharedReferenceTree`.
2. **Bounded Checksum Granularity:** For efficient random reads and partial overwrites, newly written logical files automatically segment into checksummed extents of up to `1 MiB` (configurable per subvolume) while still supporting arbitrarily large `u64` single extents when explicitly requested for immutable linear assets.
3. **Linear Snapshot Lineage per Subvolume:** Each writable subvolume maintains a linear chain of read-only snapshots `S_1 -> S_2 -> ... -> S_k -> Live` (branching a new writable subvolume clones the root via `SharedReferenceTree`, keeping every subvolume's snapshot chain strictly linear).
4. **Exact Freeing Rule (Zero Bit-63 Stale-Flag Race):**
   - When an `ExtentRecord` with `reference_generation` is removed from a live subvolume:
     - If `reference_generation > subvolume.previous_snapshot_generation`: this reference was created *after* the latest snapshot → **retire immediately** via `retire_physical_extent(pointer.block_address, block_count)`.
     - If `reference_generation <= subvolume.previous_snapshot_generation`: this reference is still visible in `S_k` → insert `(birth_generation = reference_generation, block_address = pointer.block_address) -> block_count` into `subvolume.deadlist_tree`.
   - When deleting snapshot `S_i` (between `S_{i-1}` and `S_{i+1}`, where `S_0.snapshot_generation = 0`):
     - Walk `S_{i+1}.deadlist_tree` strictly for entries with `birth_generation > S_{i-1}.snapshot_generation`:
       - Remove each such entry from `S_{i+1}.deadlist_tree` and call `retire_physical_extent(entry.block_address, entry.block_count)`.
     - Entries with `birth_generation <= S_{i-1}.snapshot_generation` remain untouched in `S_{i+1}.deadlist_tree` (they are still live in `S_{i-1}`!). Because `deadlist_tree` is keyed by `birth_generation` first, this is a single contiguous `O(Delta)` range deletion!
   - **`retire_physical_extent(block_address, block_count)`:**
     - If `superblock.shared_reference_tree.block_address == 0` (no clones exist on the volume): queue `(block_address, block_count)` directly into `pending_free[current_generation]` (**zero extra tree lookup!**).
     - Otherwise, probe `SharedReferenceTree[block_address]`:
       - If absent or `reference_count == 1`: delete entry (if present) and queue `(block_address, block_count)` into `pending_free[current_generation]`.
       - If `reference_count > 1`: decrement `reference_count -= 1` (other clones still hold references; physical extent stays intact!).

### 5.2 AEAD Encryption & Authenticated Associated Data (AAD)
- Default cipher: **XChaCha20-Poly1305** (192-bit nonce = `digest[16..32]` 128-bit random salt || `birth_generation` 64-bit little-endian; AES-256-GCM uses 96-bit nonce = `digest[16..28]`).
- **Mandatory AAD:** Every encrypted extent/page binds `(tree_identifier, block_address, birth_generation, key_slot, logical_bytes, stored_bytes, compression_kind)` as AEAD Associated Data so encrypted blocks can never be swapped across files, offsets, or volumes.
- **Inline Encrypted Payloads:** Inline encrypted file data (`RECORD_INLINE_DATA`), names (`ENTRY_FLAG_ENCRYPTED_NAME`), and attributes (`ATTRIBUTE_FLAG_ENCRYPTED`) prefix their ciphertext with a 32-byte header `[tag: [16]u8, salt: [16]u8]`, authenticated with AAD `(tree_identifier, primary_key, record_kind, secondary_key, key_slot)`.

### 5.3 Crash-Durability & Intent Log Recovery
- **Non-Reuse Gate (Invariant P1):** Blocks in `pending_free[G]` are never inserted into `FreeByAddressTree`/`FreeBySizeTree` until generation `G+2`'s post-superblock `BLOCK_OP_FLUSH` completes with `BLOCK_CQ_MEDIA` **and** zero live immutable `VmObj` views pin them.
- **4-Step Epoch Checkpoint Barrier:** (1) Write all new extents, deadlist pages, and CoW B+Tree pages → await completion; (2) `BLOCK_OP_FLUSH` → await `BLOCK_CQ_MEDIA`; (3) Write `Superblock(G+1)` to Slot `(G+1) & 3` → await completion; (4) `BLOCK_OP_FLUSH` → await `BLOCK_CQ_MEDIA` → complete waiting callers and release `pending_free[G-1]`.
- **Intent Log Replay:** Starting at `intent_log_head_block` with `expected_seq = intent_log_committed_sequence + 1` and `prev_digest = superblock.superblock_digest`, advance around the circular ring `(pos + 1) % intent_log_block_count` verifying `magic`, `self_block_address`, `sequence == expected_seq`, `base_generation == superblock.generation`, and BLAKE3 chain digest. Buffer fragments of a `transaction_id` until a block with `INTENT_LOG_FLAG_COMMIT` validates; discard any trailing uncommitted `CONTINUATION` fragments. For every committed transaction, remove any pre-written data extent addresses from `FreeByAddressTree`/`FreeBySizeTree` and apply the logical mutations atomically, then run one Epoch Checkpoint Barrier.

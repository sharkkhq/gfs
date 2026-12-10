# Ruby Storage Protocol (`v1`) & Sandboxed Shim Specification

> **Status:** Authoritative **v1** userspace storage protocol (`"GSTOR001"`, `sharkkhq/gfs`).
> **Core Premise:** Ruby's native filesystem (`storage.exe` serving **GeodeFS / GFS v1**) and every foreign or virtual filesystem shim (**FAT32, exFAT, ext4, Btrfs, APFS, NTFS, ISO9660, `virtio-fs`, `9P2000.L`, `.tar`, `.zip`, `GRD1`, SFTP, SMB, S3**) speak the **exact same capability-first userspace protocol** over Ruby's `ChannelEnd`, `Port`, and `VmObj` primitives — with **zero kernel VFS code**, **plain English everywhere**, and **zero arbitrary limits**.

---

## 1. Zero-Limits & Plain-English Invariants

- **Zero kernel VFS bloat:** `0 LOC` of foreign filesystem parsing or FUSE proxy code in Ring 0 / EL1.
- **Full 64-bit addressing everywhere:** Every byte offset, length, object identifier, capacity, link count, attribute count, and generation is `u64`. Timestamps are signed `i64` nanoseconds (`TIMESTAMP_UNKNOWN = i64::MIN`), matching GFS v1 identically.
- **Arbitrary path, filename, and volume-format lengths:**
  - Any request carrying a name or byte payload supports **both** an inline fast path (`<= 3840` bytes inside the `ChannelEnd` frame) **and** a registered `VmObj` slab path (`slab_id != 0`, `slab_offset`, `byte_count: u64`), removing any 4 KiB ceiling on filenames, attribute names/values, symlink targets, or volume metadata.
  - `OPERATION_LIST_DIRECTORY` uses an opaque 16-byte `DirectoryCursor` (encoding `(name_hash: u64, collision_sequence: u32, reserved: u32)` on GFS) and supports registered `VmObj` slabs. If a single entry's name exceeds the caller's current reply buffer, the entry sets `ENTRY_FLAG_NAME_TRUNCATED`, carries its exact `name_bytes: u64` and `entry_cookie: u64`, and the caller fetches the full name via `OPERATION_READ_DIRECTORY_ENTRY_NAME(parent_object_id, entry_cookie, byte_offset, slab)` in `O(log N)` — working cleanly even on foreign filesystems with hard links.
  - `OPERATION_GET_VOLUME_INFO` returns `VolumeInfo` followed by variable-length UTF-8 trailing bytes for `format_name` (and arbitrary volume metadata such as `volume.label` via `OPERATION_ATTRIBUTE_GET` on `object_id = 0`).
- **First-class transactions on every mutating operation:** Every mutating request carries `transaction_id: u64` (`0` = standalone immediate mutation; `> 0` = staged inside that active transaction). There is no redundant `STAGE` wrapper opcode — `CREATE_OBJECT`, `WRITE_BYTES`, `SET_FILE_SIZE`, `DELETE_CHILD`, `RENAME_CHILD`, `ATTRIBUTE_SET`, `ATTRIBUTE_DELETE`, `SET_OBJECT_INFO`, and `CLONE_RANGE` all participate cleanly inside multi-file atomic transactions with full slab support! On channel close or process death, all uncommitted transactions owned by that channel auto-abort deterministically.
- **Strict capability confinement:** Every `ChannelEnd` is anchored permanently to `(root_object_id, rights_ceiling)`. `OPERATION_DERIVE_ROOT(object_id, rights_mask)` binds a fresh `ChannelEnd` to `(object_id, rights_ceiling & rights_mask)`.

---

## 2. Four-Tier Zero-Copy Transport

1. **Inline Frame Payload (`<= 3840` bytes):** Fast zero-mapping path for small metadata, directory entries, attributes, and small files.
2. **Registered `VmObj` Transfer Slabs:** Clients register reusable `VmObj` buffers via `OPERATION_REGISTER_SLAB(vmo) -> slab_id` and release them via `OPERATION_UNREGISTER_SLAB(slab_id)`. All bulk reads, writes, directory listings, and arbitrarily long names transfer directly through registered slabs with zero per-op handle passing.
3. **Zero-Copy Immutable `VmObj` View (`OPERATION_MAP_AS_MEMORY`):** Providers return an immutable read-only `VmObj` (`VMO_F_SEALED_RO` or attenuated `RIGHT_READ | RIGHT_MAP`) backed by their `Job`-budgeted cache or direct `BlockVolume` DMA, allowing zero-copy shared mappings across processes (`milotic.exe`, `fonts.glyf`, `icons.vpk`, executables).
4. **Optional SPSC Shared Rings (`OPERATION_ATTACH_RINGS`) & Extent Leases (`OPERATION_ACQUIRE_EXTENT_LEASE`):** High-IOPS providers attach two `PortRingHeader`-formatted `VmObj`s (arbitrary power-of-two ring capacity `>= 16`, signaled via `ChannelEnd` doorbell or `(VmObj, offset)` futex). Tier-3 native GFS can additionally delegate revocable, LBA-confined sub-`BlockVolume` handles for zero-hop multi-GB DMA.

---

## 3. Profile Tiers & Honest Capability Advertisement

Unsupported operations always return canonical `ERR_UNSUPPORTED`; providers never fake durability or atomicity.

| Tier | Name | Required Operations | Typical Providers |
| :---: | :--- | :--- | :--- |
| **0** | **Read-Only Tree** | `GET_VOLUME_INFO`, `OPEN_CHILD`, `CLOSE_OBJECT`, `GET_OBJECT_INFO`, `LIST_DIRECTORY`, `READ_BYTES`, `READ_DIRECTORY_ENTRY_NAME`, `DERIVE_ROOT`, `REGISTER_SLAB`, `UNREGISTER_SLAB`, `UNMOUNT` | ISO9660, `.tar`, `.zip`, `GRD1`, read-only rescue mounts |
| **1** | **Mutable Tree** | Tier 0 + `WRITE_BYTES`, `SET_FILE_SIZE`, `CREATE_OBJECT`, `DELETE_CHILD`, `RENAME_CHILD`, `SET_OBJECT_INFO`, `FLUSH` | FAT32, exFAT, SFTP, SMB, S3 |
| **2** | **Atomic & Extended** | Tier 1 + any of `{TRANSACTION_*, ATTRIBUTE_*, MAP_AS_MEMORY, ATTACH_RINGS}` | ext4, NTFS, `virtio-fs`, `9P2000.L` |
| **3** | **CoW & Versioned** | Tier 2 + `{CLONE_RANGE, SNAPSHOT_CONTROL, VERIFY_INTEGRITY}` (+ optional `ACQUIRE_EXTENT_LEASE`) | **GFS v1 (native)**, Btrfs, ZFS, APFS |

---

## 4. Frozen Wire Structures (Hydro `layout=c`, Exact Size Proofs)

```hydro
// 8-byte natural-order protocol magic: "GSTOR001"
export const PROTOCOL_VERSION: u32  = 1
export const TIMESTAMP_UNKNOWN: i64 = -9223372036854775807 - 1 // i64::MIN

// Operation codes
// Tier 0 — Read-Only Tree
export const OPERATION_GET_VOLUME_INFO: u16           = 0x0001
export const OPERATION_OPEN_CHILD: u16                = 0x0002
export const OPERATION_CLOSE_OBJECT: u16              = 0x0003
export const OPERATION_GET_OBJECT_INFO: u16           = 0x0004
export const OPERATION_LIST_DIRECTORY: u16            = 0x0005
export const OPERATION_READ_BYTES: u16                = 0x0006
export const OPERATION_READ_SYMBOLIC_LINK: u16        = 0x0007
export const OPERATION_READ_DIRECTORY_ENTRY_NAME: u16 = 0x0008
export const OPERATION_DERIVE_ROOT: u16               = 0x0009
export const OPERATION_REGISTER_SLAB: u16             = 0x000A
export const OPERATION_UNREGISTER_SLAB: u16           = 0x000B
export const OPERATION_MAP_AS_MEMORY: u16             = 0x000C
export const OPERATION_UNMOUNT: u16                   = 0x000D

// Tier 1 — Mutable Tree
export const OPERATION_WRITE_BYTES: u16               = 0x0010
export const OPERATION_SET_FILE_SIZE: u16             = 0x0011
export const OPERATION_CREATE_OBJECT: u16             = 0x0012
export const OPERATION_DELETE_CHILD: u16              = 0x0013
export const OPERATION_RENAME_CHILD: u16              = 0x0014
export const OPERATION_SET_OBJECT_INFO: u16           = 0x0015
export const OPERATION_FLUSH: u16                     = 0x0016

// Tier 2 — Transactions, Attributes & High-IOPS Rings
export const OPERATION_TRANSACTION_BEGIN: u16         = 0x0020
export const OPERATION_TRANSACTION_COMMIT: u16        = 0x0021
export const OPERATION_TRANSACTION_ABORT: u16         = 0x0022
export const OPERATION_ATTRIBUTE_LIST: u16            = 0x0023
export const OPERATION_ATTRIBUTE_GET: u16             = 0x0024
export const OPERATION_ATTRIBUTE_SET: u16             = 0x0025
export const OPERATION_ATTRIBUTE_DELETE: u16          = 0x0026
export const OPERATION_ATTACH_RINGS: u16              = 0x0027

// Tier 3 — CoW, Snapshots, Verification & Extent Leases
export const OPERATION_CLONE_RANGE: u16               = 0x0030
export const OPERATION_SNAPSHOT_CONTROL: u16          = 0x0031
export const OPERATION_VERIFY_INTEGRITY: u16          = 0x0032
export const OPERATION_ACQUIRE_EXTENT_LEASE: u16      = 0x0033

// MessageHeader.flags
export const MESSAGE_FLAG_REPLY: u16       = 1 << 0
export const MESSAGE_FLAG_INLINE_DATA: u16 = 1 << 1
export const MESSAGE_FLAG_SLAB_DATA: u16   = 1 << 2
export const MESSAGE_FLAG_FORCE_MEDIA: u16 = 1 << 3

// VolumeInfo.capabilities bitmask
export const CAPABILITY_WRITABLE: u64                      = 1 << 0
export const CAPABILITY_ATOMIC_RENAME: u64                 = 1 << 1
export const CAPABILITY_RENAME_EXCHANGE: u64               = 1 << 2
export const CAPABILITY_ATOMIC_TRANSACTION: u64            = 1 << 3
export const CAPABILITY_DURABLE_FLUSH: u64                 = 1 << 4
export const CAPABILITY_SPARSE_FILES: u64                  = 1 << 5
export const CAPABILITY_ATTRIBUTES: u64                    = 1 << 6
export const CAPABILITY_STREAMS: u64                       = 1 << 7
export const CAPABILITY_CLONE_RANGE: u64                   = 1 << 8
export const CAPABILITY_SNAPSHOTS: u64                     = 1 << 9
export const CAPABILITY_DATA_CHECKSUMS: u64                = 1 << 10
export const CAPABILITY_HARD_LINKS: u64                    = 1 << 11
export const CAPABILITY_SYMBOLIC_LINKS_READ: u64           = 1 << 12
export const CAPABILITY_SYMBOLIC_LINKS_CREATE: u64         = 1 << 13
export const CAPABILITY_DIRECT_MEMORY_MAP: u64             = 1 << 14
export const CAPABILITY_SHARED_RINGS: u64                  = 1 << 15
export const CAPABILITY_EXTENT_LEASES: u64                 = 1 << 16
export const CAPABILITY_RECURSIVE_DIRECTORY_STATISTICS: u64 = 1 << 17
export const CAPABILITY_SUBTREE_ENCRYPTION: u64            = 1 << 18
export const CAPABILITY_COMPRESSION: u64                   = 1 << 19
export const CAPABILITY_ATOMIC_OBJECT_REPLACE: u64         = 1 << 20
export const CAPABILITY_EVENTUAL_LISTING: u64              = 1 << 21
export const CAPABILITY_FOREIGN_POSIX_METADATA: u64        = 1 << 22
export const CAPABILITY_FOREIGN_DOS_METADATA: u64          = 1 << 23

// Object kinds & flags
export const OBJECT_KIND_DIRECTORY: u16 = 1
export const OBJECT_KIND_FILE: u16      = 2
export const OBJECT_KIND_LINK: u16      = 3
export const OBJECT_KIND_SPECIAL: u16   = 4

export const OBJECT_INFO_FLAG_READ_ONLY: u16          = 1 << 0
export const OBJECT_INFO_FLAG_HIDDEN: u16             = 1 << 1
export const OBJECT_INFO_FLAG_HAS_ATTRIBUTES: u16     = 1 << 2
export const OBJECT_INFO_FLAG_HAS_STREAMS: u16        = 1 << 3
export const OBJECT_INFO_FLAG_SPARSE: u16             = 1 << 4
export const OBJECT_INFO_FLAG_COMPRESSED: u16         = 1 << 5
export const OBJECT_INFO_FLAG_ENCRYPTED: u16          = 1 << 6
export const OBJECT_INFO_FLAG_HAS_CONTENT_DIGEST: u16 = 1 << 7

// Directory entry listing flags
export const LIST_ENTRY_FLAG_NAME_TRUNCATED: u16 = 1 << 0

// Case policies
export const CASE_SENSITIVE: u16              = 0
export const CASE_INSENSITIVE_PRESERVING: u16 = 1
export const CASE_INSENSITIVE_UPPER: u16      = 2

// 1. Common Framed Message Header — 48 bytes (first-class transaction_id on every message!)
export struct MessageHeader
    magic:          [8]u8 // +0x00 "GSTOR001"
    request_id:     u64   // +0x08 caller-chosen correlation ID echoed verbatim
    object_id:      u64   // +0x10 target object (0 = volume / session root)
    transaction_id: u64   // +0x18 0 = standalone; >0 = active transaction ID
    operation:      u16   // +0x20 OPERATION_*
    flags:          u16   // +0x22 MESSAGE_FLAG_*
    status:         i32   // +0x24 0 on request; canonical Ruby OK / ERR_* on reply
    payload_bytes:  u32   // +0x28 byte length of payload immediately following header
    auxiliary:      u32   // +0x2C opcode-specific flags, rights mask, or sub-operation
end
const assert(sizeof(MessageHeader) == 48)

// 2. Volume Information — 112 bytes (followed by format_name_bytes of UTF-8 format identifier!)
export struct VolumeInfo
    protocol_version:          u32    // +0x00 PROTOCOL_VERSION (1)
    profile_tier:              u16    // +0x04 0..3
    case_policy:               u16    // +0x06 CASE_*
    capabilities:              u64    // +0x08 CAPABILITY_* bitmask
    max_file_bytes:            u64    // +0x10 0xFFFF_FFFF_FFFF_FFFF = u64 max (4 GiB-1 on FAT32)
    max_name_bytes:            u64    // +0x18 0xFFFF_FFFF_FFFF_FFFF = unlimited (255 on ext4)
    total_bytes:               u64    // +0x20 0 if virtual/unbounded
    free_bytes:                u64    // +0x28 0 if read-only or unbounded
    timestamp_granularity_nanoseconds: u64 // +0x30 1 (GFS/ext4/APFS), 100 (NTFS), 2_000_000_000 (FAT32)
    forbidden_ascii_mask:      [2]u64 // +0x38 128-bit ASCII disallow mask ([0]=0..63, [1]=64..127; covers '\' and '|'!)
    volume_identifier:         [16]u8 // +0x48 RFC 4122 UUID or format serial
    preferred_block_bytes:     u32    // +0x58 preferred aligned transfer size
    active_rights:             u32    // +0x5C mount-boundary attenuated RIGHT_* ceiling
    format_name_bytes:         u32    // +0x60 byte length of trailing UTF-8 format name ("gfs", "fat32", ...)
    unicode_normalization:     u16    // +0x64 0=raw_utf8, 1=nfc, 2=nfd
    reserved0:                 u16    // +0x66 zero
    reserved1:                 u64    // +0x68 zero
end
const assert(sizeof(VolumeInfo) == 112)

// 3. Object Information — 176 bytes (zero 32-bit caps; exact alignment with GFS v1!)
export struct ObjectInfo
    object_id:               u64    // +0x00 immutable object ID within volume
    parent_object_id:        u64    // +0x08 parent directory ID (0 if multi-linked or unknown)
    size_bytes:              u64    // +0x10 logical file byte length (always 0 for directories)
    allocated_bytes:         u64    // +0x18 physical allocated bytes
    content_version:         u64    // +0x20 monotonic version / etag hash
    modified_nanoseconds:    i64    // +0x28 signed UTC ns (TIMESTAMP_UNKNOWN if unknown)
    created_nanoseconds:     i64    // +0x30 signed UTC ns (TIMESTAMP_UNKNOWN if unsupported)
    direct_child_count:      u64    // +0x38 direct children (directories only; 0 for files)
    descendant_files:        u64    // +0x40 valid when CAPABILITY_RECURSIVE_DIRECTORY_STATISTICS set
    descendant_directories:  u64    // +0x48 valid when CAPABILITY_RECURSIVE_DIRECTORY_STATISTICS set
    subtree_logical_bytes:   u64    // +0x50 valid when CAPABILITY_RECURSIVE_DIRECTORY_STATISTICS set
    subtree_physical_bytes:  u64    // +0x58 valid when CAPABILITY_RECURSIVE_DIRECTORY_STATISTICS set
    subtree_quota_bytes:     u64    // +0x60 optional hard quota (0 = unlimited)
    link_count:              u64    // +0x68 1 for normal files; >1 for foreign hard links
    attribute_count:         u64    // +0x70 exact extended attribute count (0xFFFF_FFFF_FFFF_FFFF if unknown)
    kind:                    u16    // +0x78 OBJECT_KIND_*
    flags:                   u16    // +0x7A OBJECT_INFO_FLAG_*
    effective_rights:        u32    // +0x7C RIGHT_* permitted on this object
    content_digest:          [32]u8 // +0x80 optional BLAKE3-256 (valid iff OBJECT_INFO_FLAG_HAS_CONTENT_DIGEST)
    reserved:                [16]u8 // +0xA0 zero
end
const assert(sizeof(ObjectInfo) == 176)

// 4. Opaque 16-Byte Directory Pagination Cursor (collision-safe!)
export struct DirectoryCursor
    primary:   u64 // +0x00 GFS: name_hash (0 = start)
    secondary: u64 // +0x08 GFS: collision_sequence
end
const assert(sizeof(DirectoryCursor) == 16)

// 5. Packed Directory Listing Entry Header — 32 bytes (followed by inline_name_bytes UTF-8 bytes, 8B padded)
export struct DirectoryListEntry
    object_id:         u64 // +0x00 target object ID
    entry_cookie:      u64 // +0x08 O(log N) lookup key for READ_DIRECTORY_ENTRY_NAME
    name_bytes:        u64 // +0x10 full UTF-8 byte length of entry name
    inline_name_bytes: u32 // +0x18 bytes immediately following this header (== name_bytes unless truncated)
    kind:              u16 // +0x1C OBJECT_KIND_*
    flags:             u16 // +0x1E LIST_ENTRY_FLAG_*
end
const assert(sizeof(DirectoryListEntry) == 32)

// 6. Core Request Payloads (all support slab_id != 0 for arbitrary-length names/data!)
export struct NameSpan
    slab_id:     u32 // +0x00 0 = inline payload after struct; >0 = registered VmObj slab
    reserved:    u32 // +0x04 zero
    slab_offset: u64 // +0x08 byte offset in slab (or inline payload offset)
    byte_count:  u64 // +0x10 exact UTF-8 byte length (full u64!)
end
const assert(sizeof(NameSpan) == 24)

export struct OpenChildRequest
    requested_rights: u32      // +0x00 attenuated RIGHT_*
    open_flags:       u32      // +0x04 open flags
    name:             NameSpan // +0x08 (24 B)
end
const assert(sizeof(OpenChildRequest) == 32)

export struct CreateObjectRequest
    kind:             u16      // +0x00 OBJECT_KIND_DIRECTORY | OBJECT_KIND_FILE
    create_flags:     u16      // +0x02 create flags (e.g., EXCLUSIVE)
    requested_rights: u32      // +0x04 attenuated RIGHT_*
    name:             NameSpan // +0x08 (24 B)
end
const assert(sizeof(CreateObjectRequest) == 32)

export struct RenameChildRequest
    destination_directory_id: u64      // +0x00 target parent directory object_id
    rename_flags:             u32      // +0x08 NO_REPLACE | EXCHANGE
    reserved:                 u32      // +0x0C zero
    source_name:              NameSpan // +0x10 (24 B)
    destination_name:         NameSpan // +0x28 (24 B)
end
const assert(sizeof(RenameChildRequest) == 64)

export struct ListDirectoryRequest
    cursor:      DirectoryCursor // +0x00 (16 B)
    output_slab: NameSpan        // +0x10 (24 B) slab_id == 0 -> inline reply; >0 -> write entries into slab
end
const assert(sizeof(ListDirectoryRequest) == 40)

export struct TransferRequest
    request_id:     u64 // +0x00 caller-chosen correlation ID echoed in TransferReply
    object_id:      u64 // +0x08 target file object
    transaction_id: u64 // +0x10 0 = standalone; >0 = active transaction
    file_offset:    u64 // +0x18 byte offset in file (full u64)
    slab_offset:    u64 // +0x20 byte offset in registered VmObj slab
    byte_count:     u64 // +0x28 byte length (full u64)
    slab_id:        u32 // +0x30 registered VmObj slab ID (0 = inline)
    operation:      u16 // +0x34 OPERATION_READ_BYTES | OPERATION_WRITE_BYTES | OPERATION_FLUSH
    flags:          u16 // +0x36 MESSAGE_FLAG_*
    reserved:       u64 // +0x38 zero
end
const assert(sizeof(TransferRequest) == 64)

export struct TransferReply
    request_id:        u64 // +0x00 matching TransferRequest.request_id
    bytes_transferred: u64 // +0x08 actual bytes read/written
    updated_size:      u64 // +0x10 updated file size after WRITE / SET_FILE_SIZE
    content_version:   u64 // +0x18 updated object content_version
    status:            i32 // +0x20 OK (0) or canonical negative Ruby error
    flags:             u32 // +0x24 MEDIA_DURABLE | END_OF_FILE
    reserved0:         u64 // +0x28 zero
    reserved1:         u64 // +0x30 zero
    reserved2:         u64 // +0x38 zero
end
const assert(sizeof(TransferReply) == 64)

export struct CloneRangeRequest
    source_object_id:   u64 // +0x00 source file object
    source_file_offset: u64 // +0x08 source byte offset
    target_file_offset: u64 // +0x10 target byte offset (target is MessageHeader.object_id)
    byte_count:         u64 // +0x18 byte length to clone (full u64)
end
const assert(sizeof(CloneRangeRequest) == 32)

export struct SetObjectInfoRequest
    field_mask:           u64 // +0x00 bitmask of fields to update (MODIFIED | CREATED | QUOTA | FLAGS | KEY_SLOT)
    modified_nanoseconds: i64 // +0x08
    created_nanoseconds:  i64 // +0x10
    subtree_quota_bytes:  u64 // +0x18
    key_slot:             u64 // +0x20
    flags:                u16 // +0x28
    reserved0:            u16 // +0x2A
    reserved1:            u32 // +0x2C
end
const assert(sizeof(SetObjectInfoRequest) == 48)
```

---

## 5. Sandboxed Auto-Mount, `.shim` Bundles & Ecosystem SDK

1. **Zero-Trust `volumes.exe` Pipeline:**
   - `overseer.exe` stays minimal and grants raw disk `BlockVolume` handles + `/System/Shims` read-only directory to `volumes.exe`.
   - `volumes.exe` spawns a disposable `partition_scanner.exe` `Job` (`2 MiB` RAM, `500 ms` timeout) to discover GPT/MBR partition slices.
   - `volumes.exe` matches partition GPT GUIDs + static magic bytes declared in `/System/Shims/<Name>.shim/shim.toml` **before executing any untrusted parser code**.
   - Each mounted volume runs its shim in an isolated `Job` holding **only** its partition-confined `BlockVolume` (removable media strips `RIGHT_EXEC`) and its Storage Protocol `ChannelEnd`.
2. **App-Local Zero-Privilege Mounts:**
   - Archives (`.tar`, `.zip`, `.iso`, `GRD1`) and cloud shares (`s3://`, `sftp://`) launch directly in a child `Job` holding only a single read-only `File` handle or `network` `ChannelEnd` — zero global mount table, instant teardown on close.
3. **Authoring Multipliers:**
   - **6-Callback `shim` SDK (Hydro + Kyogre + Kahlua):** Implement `mount`, `get_object_info`, `list_directory`, `open_child`, `read_bytes`, `unmount` (and optionally Tier-1 mutators); the SDK manages `Port` loops, `VmObj` slabs, `derive_root` attenuation, and `..` confinement automatically.
   - **Native Hydro / Kyogre Shims + Kahlua Shims:** Write performance-critical block shims (`fat32.shim`, `exfat.shim`, `ext4.shim`) in Hydro + Kyogre `.asm` (`GEX1`), and ergonomic archive/network shims (`tar.shim`, `zip.shim`, `s3.shim`) in Kahlua (Lua 5.5) running on the shared runner with zero C toolchains.
   - **`virtiofs.shim` + `plan9.shim`:** Instant host-filesystem bridge in QEMU/KVM and NAS environments.
   - **`shim-verify` Conformance & Fuzzing Suite:** Automated path-escape torture, `VolumeInfo.capabilities` honesty audit, corrupt-disk fuzzing inside a capped `Job`, and throughput benchmarks.

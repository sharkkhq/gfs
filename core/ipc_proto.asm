// user/gfs/core/ipc_proto.asm — Confined GFS v1 Worker IPC Wire Protocol (0 bytes emitted on import)
// Dual-Arch (`sysv_x64` + `aapcs64`), little-endian, compile-time layout proofs.
//
// Handle Slot Convention for confined worker invocation (/System/Commands/gfs.exe):
//   Slot 0..2: Standard self handles (SelfProc, SelfVmSpace, SelfJob)
//   Slot 3:    HANDLE_GFS_CTL — OBJ_CHANNEL_END carrying GfsRequest / GfsReply + 1 RO disk-image VmObj
//
// Security & Resource Contract:
//   - Callers should seal untrusted disk-image VmObjs read-only (SYS_VMOBJ_SEAL_EXEC with
//     VMO_SEAL_FLAG_READ_ONLY) before transferring them, preventing concurrent TOCTOU mutation
//     while the worker mounts and Merkle-scrubs the image.
//   - Worker uses zero global writable BSS: all working state is allocated from caller-quota
//     VmObjs and released before returning GfsReply.

import "l0/ipc_types.asm" as ipc

// ---- Capability Slot & Protocol Constants ----
HANDLE_GFS_CTL      = (1 << 16) | 3         // Slot 3 (gen=1): worker control ChannelEnd
GFS_RPC_MAGIC       = 0x31534647            // "GFS1" little-endian
MAX_IMAGE_BYTES     = 134217728             // 128 MiB max attached RO disk-image VmObj
MIN_IMAGE_BYTES     = 24576                 // 6 x 4 KiB minimum GFS v1 volume image
MIN_BLOCK_BYTES     = 4096
MAX_BLOCK_BYTES     = 65536

// ---- Request Opcodes (GfsRequest.op) ----
OP_VERIFY_IMAGE     = 1                     // Mount RO disk-image VmObj & run full Merkle B+Tree + extent scrub
OP_INFO_IMAGE       = 2                     // Mount RO disk-image VmObj & return verified volume geometry + object counts

// ---- Frozen 24-Byte Request Payload (align 8) ----
struct GfsRequest, layout=c
    magic:            u32                   // +0x00  GFS_RPC_MAGIC ("GFS1")
    op:               u16                   // +0x04  OP_VERIFY_IMAGE (1) or OP_INFO_IMAGE (2)
    reserved0:        u16                   // +0x06  must be 0
    flags:            u32                   // +0x08  reserved (must be 0)
    block_bytes_hint: u32                   // +0x0C  0 = default 4096, or power-of-two 4096..65536
    image_bytes:      u64                   // +0x10  byte length of attached RO disk-image VmObj
end

assert GfsRequest.SIZE == 24
assert GfsRequest.magic == 0
assert GfsRequest.op == 4
assert GfsRequest.reserved0 == 6
assert GfsRequest.flags == 8
assert GfsRequest.block_bytes_hint == 12
assert GfsRequest.image_bytes == 16
assert GfsRequest.SIZE <= ipc.CHAN_MAX_MSG_BYTES

// ---- Frozen 96-Byte Reply Payload (align 8) ----
struct GfsReply, layout=c
    magic:               u32                // +0x00  GFS_RPC_MAGIC ("GFS1")
    status:              i32                // +0x04  format.STATUS_OK (0) or negative format.STATUS_*
    block_bytes:         u32                // +0x08  superblock block_bytes
    metadata_page_bytes: u32                // +0x0C  superblock metadata_page_bytes
    total_blocks:        u64                // +0x10  superblock total_blocks
    free_blocks:         u64                // +0x18  superblock free_blocks
    generation:          u64                // +0x20  active superblock generation
    checked_pages:       u64                // +0x28  Merkle-verified metadata pages (OP_VERIFY_IMAGE)
    checked_objects:     u64                // +0x30  verified object count (OP_VERIFY_IMAGE) or root tree object count (OP_INFO_IMAGE)
    volume_flags:        u32                // +0x38  superblock flags
    reserved:            u32                // +0x3C  0
    root_digest:         u8[32]             // +0x40  BLAKE3-256 Merkle root hash of root subvolume ObjectTree
end

assert GfsReply.SIZE == 96
assert GfsReply.magic == 0
assert GfsReply.status == 4
assert GfsReply.block_bytes == 8
assert GfsReply.metadata_page_bytes == 12
assert GfsReply.total_blocks == 16
assert GfsReply.free_blocks == 24
assert GfsReply.generation == 32
assert GfsReply.checked_pages == 40
assert GfsReply.checked_objects == 48
assert GfsReply.volume_flags == 56
assert GfsReply.reserved == 60
assert GfsReply.root_digest == 64
assert GfsReply.SIZE <= ipc.CHAN_MAX_MSG_BYTES

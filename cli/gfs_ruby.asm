// user/gfs/cli/gfs_ruby.asm — Native Dual-Arch Ruby OS GeodeFS (GFS v1) Verifier & Confined RPC Worker
// Artifact: /System/Commands/gfs.exe (100% PIC, Dual-Arch sysv_x64 + aapcs64, --no-simd, --emit gex, Strict W^X, 0 BSS)
//
// Reuses user/gfs/core/{format,crypto,storage_io,tree,allocator,volume}.asm directly with zero duplication.
//
// Execution Modes (selected automatically by inspecting Slot 3 via SYS_HANDLE_INSPECT):
//   Mode A — Confined RPC Worker (Slot 3 == OBJ_CHANNEL_END, HANDLE_GFS_CTL):
//     Receives one GfsRequest + 1 attached RO disk-image VmObj via SYS_CHAN_RECV + Port wait (0% idle CPU),
//     mounts the image strictly read-only via volume.mount_volume, dispatches OP_VERIFY_IMAGE (full Merkle
//     B+Tree + extent checksum scrub via volume.verify_volume) or OP_INFO_IMAGE (volume stats + object counts),
//     unmounts and releases all temporary VmObjs cleanly, sends GfsReply on Slot 3, exits 0.
//   Mode B — Interactive Shell Self-Check (Slot 3 != OBJ_CHANNEL_END, e.g. `run /System/Commands/gfs.exe`):
//     Prints architecture, GeodeFS (GFS v1) Merkle CoW B+Tree engine capabilities, and Slot 3..7 confinement self-audit
//     on H_PANE_CONSOLE, then exits 0.

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/lib/system_calls.asm" as usys
import "user/lib/console_messages.asm" as pcon
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/core/format.asm" as format
import "user/gfs/core/tree.asm" as tree
import "user/gfs/core/allocator.asm" as allocator
import "user/gfs/core/volume.asm" as volume
import "user/gfs/core/ipc_proto.asm" as proto

if_arch x86
    bits 64
end

export _start

// ---- Worker Constants & Zero-BSS State Layouts ----
MAX_TEMP_ALLOC_BYTES    = 16777216          // 16 MiB cap for single temp engine allocation
ALLOC_HDR_BYTES         = 16                // [0]=vmo_handle, [8]=mapped_aligned_bytes

CON_WRITE_CHUNK_MAX     = 4096
CON_WRITE_MAX_RETRY     = 1024
CON_CSTR_MAX_LEN        = 4095

struct ImageBackendCtx, layout=c
    image_va:     u64                       // +0x00 mapped RO disk-image VA
    image_bytes:  u64                       // +0x08 exact byte size of disk image
    block_bytes:  u64                       // +0x10 block size in bytes
    total_blocks: u64                       // +0x18 total blocks in disk image
    live_allocs:  u64                       // +0x20 active temp VmObj allocations
end
assert ImageBackendCtx.SIZE == 40
assert ImageBackendCtx.image_va == 0
assert ImageBackendCtx.image_bytes == 8
assert ImageBackendCtx.block_bytes == 16
assert ImageBackendCtx.total_blocks == 24
assert ImageBackendCtx.live_allocs == 32

struct WorkerState, layout=c
    vol:      u8[volume.VolumeState.SIZE]        // +0x000 (1744 B)
    backend:  u8[storage_io.StorageBackend.SIZE] // +0x6D0 (64 B)
    ctx:      u8[ImageBackendCtx.SIZE]           // +0x710 (40 B)
    dir_rec:  u8[format.DirectoryRecord.SIZE]    // +0x738 (152 B)
end
assert WorkerState.SIZE <= typ.PAGE_SIZE

// ============================================================================
// Machine-Checked Contracts (Dual-Arch sysv_x64 + aapcs64, --no-simd)
// ============================================================================

contract align_up_page
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract close_handle_if_valid
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

contract unmap_and_close_vmo
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

contract alloc_rw_vmo
    inputs    abi.arg0
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

contract img_read_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract img_write_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.ret0, flags
    stack_max 0
    stack_net 0
end

contract img_flush_media
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, flags
    stack_max 0
    stack_net 0
end

contract img_discard_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.ret0, flags
    stack_max 0
    stack_net 0
end

contract img_alloc_mem
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 160
    stack_net 0
end

contract img_free_mem
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 160
    stack_net 0
end

contract img_now_ns
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, flags
    stack_max 0
    stack_net 0
end

contract bind_image_backend
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.t0, flags
    stack_max 0
    stack_net 0
end

contract probe_image_block_bytes
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 2688
    stack_net 0
end

contract wait_channel_signal
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract recv_request
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 288
    stack_net 0
end

contract send_reply
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract send_error_reply
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 448
    stack_net 0
end

contract handle_image_request
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 640
    stack_net 0
end

contract run_worker
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 3072
    stack_net 0
end

contract write_console_all
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract write_console_cstr
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

contract inspect_slot_char
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

contract run_self_check
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 224
    stack_net 0
end

// ============================================================================
// Read-Only Data (Strict W^X: SEG_RO)
// ============================================================================

region rodata, alloc, align=8
    if_arch x86
        msg_banner: byte "[gfs.exe] Ruby OS GeodeFS (GFS v1) Merkle CoW B+Tree tool (arch=x86_64, PIC, W^X, zero-SIMD, zero-BSS)\n", 0
    elseif_arch aarch64
        msg_banner: byte "[gfs.exe] Ruby OS GeodeFS (GFS v1) Merkle CoW B+Tree tool (arch=aarch64, PIC, W^X, zero-SIMD, zero-BSS)\n", 0
    end
    msg_engine: byte "[gfs.exe] engine: GEODEFS1 superblock ring, BLAKE3-256 Merkle B+Trees, CoW extents, LZ4, AEAD, full scrub\n", 0
    msg_mode:   byte "[gfs.exe] mode: interactive self-check (Slot 3 ChannelEnd enables confined OP_VERIFY_IMAGE / OP_INFO_IMAGE)\n", 0
    msg_audit:  byte "[gfs.exe] confinement s3=? s4=? s5=? s6=? s7=?\n", 0
end

// ============================================================================
// Executable Text (Strict W^X: SEG_RX)
// ============================================================================

region text, exec, align=16

    // align_up_page(arg0=bytes) -> ret0=page_aligned_bytes (min 4096; 0 on overflow)
    align 4
    align_up_page:
        do
            let n @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            if n == 0 then
                r0 = typ.PAGE_SIZE
                ret
            end
            movi @t0, typ.PAGE_MASK
            if n >u t0 then
                r0 = 0
                ret
            end
            r0 := n
            r0 += 4095
            r0 &= t0
            ret
        end

    // close_handle_if_valid(arg0=handle)
    align 4
    close_handle_if_valid:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            if a0 == 0 then
                ret
            end
            frame save abi.lr, align 16
                a1 := a0
                a0 = sc.SYS_HANDLE_CLOSE
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // unmap_and_close_vmo(arg0=vmo_h, arg1=mapped_va, arg2=mapped_len)
    align 4
    unmap_and_close_vmo:
        do
            let vh @ abi.s0, va @ abi.s1, mlen @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                vh := a0
                va := a1
                mlen := a2
                if va ~= 0 then
                    if mlen ~= 0 then
                        a0 = sc.SYS_VM_UNMAP
                        movi @a1, pcon.H_SLOT_SELF_SPACE
                        a2 := va
                        a3 := mlen
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end
                if vh ~= 0 then
                    a0 := vh
                    invoke close_handle_if_valid
                end
            end
            ret
        end

    // alloc_rw_vmo(arg0=aligned_bytes) -> (ret0=va, ret1=vmo_h) or (0, 0)
    align 4
    alloc_rw_vmo:
        do
            let sz @ abi.s0, vh @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1
            frame save abi.lr, abi.s0, abi.s1, align 16
                sz := a0
                vh = 0
                if sz == 0 then
                    r0 = 0
                    r1 = 0
                    goto .done
                end
                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, pcon.H_SLOT_SELF_JOB
                a2 := sz
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = 0
                    r1 = 0
                    goto .done
                end
                vh := r0

                movi @a0, pcon.H_SLOT_SELF_SPACE
                a1 = 0
                a2 := vh
                a3 = 0
                a4 := sz
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    a0 := vh
                    invoke close_handle_if_valid
                    r0 = 0
                    r1 = 0
                    goto .done
                end
                r1 := vh
            .done:
            end
            ret
        end

    // ========================================================================
    // Read-Only VmObj Disk-Image StorageBackend Callbacks (Zero BSS)
    // ========================================================================

    // img_read_blocks(ctx, block_address, block_count, destination) -> i32
    align 4
    img_read_blocks:
        do
            let ctx @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                ctx := a0
                if ctx == 0 then
                    r0 = format.STATUS_INVALID
                    goto .done
                end
                if a2 == 0 then
                    r0 = format.STATUS_OK
                    goto .done
                end
                if a3 == 0 then
                    r0 = format.STATUS_INVALID
                    goto .done
                end
                t0 = mem64[ctx + ImageBackendCtx.total_blocks]
                if a1 >u t0 then
                    r0 = format.STATUS_IO_ERROR
                    goto .done
                end
                t1 := t0
                t1 -= a1
                if a2 >u t1 then
                    r0 = format.STATUS_IO_ERROR
                    goto .done
                end

                // Overflow-safe byte-range verification against exact image_bytes
                t0 = mem64[ctx + ImageBackendCtx.block_bytes]
                if t0 == 0 then
                    r0 = format.STATUS_IO_ERROR
                    goto .done
                end
                a1 *= t0                        // byte_offset
                a2 *= t0                        // byte_count
                t0 = mem64[ctx + ImageBackendCtx.image_bytes]
                if a1 >u t0 then
                    r0 = format.STATUS_IO_ERROR
                    goto .done
                end
                t1 := t0
                t1 -= a1
                if a2 >u t1 then
                    r0 = format.STATUS_IO_ERROR
                    goto .done
                end

                t1 = mem64[ctx + ImageBackendCtx.image_va]
                a1 += t1                        // source VA
                a0 := a3                        // destination VA
                invoke crypto.copy_bytes
                r0 = format.STATUS_OK
            .done:
            end
            ret
        end

    align 4
    img_write_blocks:
        do
            let r0 @ abi.ret0
            r0 = format.STATUS_ACCESS_DENIED
            ret
        end

    align 4
    img_flush_media:
        do
            let r0 @ abi.ret0
            r0 = format.STATUS_OK
            ret
        end

    align 4
    img_discard_blocks:
        do
            let r0 @ abi.ret0
            r0 = format.STATUS_ACCESS_DENIED
            ret
        end

    // img_alloc_mem(ctx, byte_count) -> *u8 (backed by private RW VmObj with 16-byte header)
    align 4
    img_alloc_mem:
        do
            let ctx @ abi.s0, aln @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
                ctx := a0
                if a1 == 0 then
                    r0 = 0
                    goto .done
                end
                movi @t0, MAX_TEMP_ALLOC_BYTES - ALLOC_HDR_BYTES
                if a1 >u t0 then
                    r0 = 0
                    goto .done
                end
                a0 := a1
                a0 += ALLOC_HDR_BYTES
                invoke align_up_page
                if r0 == 0 then
                    goto .done
                end
                aln := r0
                a0 := aln
                invoke alloc_rw_vmo
                if r0 == 0 then
                    goto .done
                end
                mem64[r0 + 0] = r1              // vmo_h
                mem64[r0 + 8] = aln             // mapped aligned size
                if ctx ~= 0 then
                    t0 = mem64[ctx + ImageBackendCtx.live_allocs]
                    t0 += 1
                    mem64[ctx + ImageBackendCtx.live_allocs] = t0
                end
                r0 += ALLOC_HDR_BYTES
            .done:
            end
            ret
        end

    // img_free_mem(ctx, ptr, byte_count)
    align 4
    img_free_mem:
        do
            let ctx @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let t0 @ abi.t0
            frame save abi.lr, abi.s0, align 16
                ctx := a0
                if a1 == 0 then
                    goto .done
                end
                a1 -= ALLOC_HDR_BYTES
                a0 = mem64[a1 + 0]              // vmo_h
                a2 = mem64[a1 + 8]              // aligned size
                invoke unmap_and_close_vmo
                if ctx ~= 0 then
                    t0 = mem64[ctx + ImageBackendCtx.live_allocs]
                    if t0 ~= 0 then
                        t0 -= 1
                        mem64[ctx + ImageBackendCtx.live_allocs] = t0
                    end
                end
            .done:
            end
            ret
        end

    align 4
    img_now_ns:
        do
            let r0 @ abi.ret0
            movi @r0, format.TIMESTAMP_UNKNOWN
            ret
        end

    // bind_image_backend(ctx, out_backend)
    align 4
    bind_image_backend:
        do
            let ctx @ abi.arg0, be @ abi.arg1, fn_p @ abi.t0
            if be == 0 then
                ret
            end
            mem64[be + storage_io.StorageBackend.context] = ctx
            addr @fn_p, img_read_blocks
            mem64[be + storage_io.StorageBackend.read_blocks_fn] = fn_p
            addr @fn_p, img_write_blocks
            mem64[be + storage_io.StorageBackend.write_blocks_fn] = fn_p
            addr @fn_p, img_flush_media
            mem64[be + storage_io.StorageBackend.flush_media_fn] = fn_p
            addr @fn_p, img_discard_blocks
            mem64[be + storage_io.StorageBackend.discard_blocks_fn] = fn_p
            addr @fn_p, img_alloc_mem
            mem64[be + storage_io.StorageBackend.allocate_memory_fn] = fn_p
            addr @fn_p, img_free_mem
            mem64[be + storage_io.StorageBackend.free_memory_fn] = fn_p
            addr @fn_p, img_now_ns
            mem64[be + storage_io.StorageBackend.now_nanoseconds_fn] = fn_p
            ret
        end

    // probe_image_block_bytes(arg0=img_va, arg1=img_bytes) -> ret0=detected block_bytes (4096..65536, fallback 4096)
    // Probes candidate power-of-two block sizes 4096..65536 across Primary Slots 0..3 and Backup Superblock,
    // verifying magic, format_version, block_bytes, and BLAKE3-256 digest before selecting the highest generation.
    align 4
    probe_image_block_bytes:
        do
            let img_va @ abi.s0, img_len @ abi.s1, cand @ abi.s2, slot @ abi.s3, best_gen @ abi.s4, best_blk @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(digest: u8[32], sb_ptr: u64), align 16
                img_va := a0
                img_len := a1
                best_gen = 0
                movi @best_blk, proto.MIN_BLOCK_BYTES
                movi @cand, proto.MIN_BLOCK_BYTES

                while cand ~= 0 do
                    movi @t0, proto.MAX_BLOCK_BYTES
                    if cand >u t0 then
                        break
                    end
                    if cand >u img_len then
                        break
                    end
                    // Probe slots 0..3 (slot=0..3) and backup (slot=4)
                    slot = 0
                    while slot <u 5 do
                        if slot <u 4 then
                            t0 := slot
                            t0 *= cand
                        else
                            // Backup at img_len - cand only if img_len is exact multiple of cand
                            t1 := cand
                            t1 -= 1
                            t1 &= img_len
                            if t1 ~= 0 then
                                slot += 1
                                continue
                            end
                            t0 := img_len
                            t0 -= cand
                        end

                        // Bounds check: offset + Superblock.SIZE (1024) <= img_len
                        if t0 >u img_len then
                            slot += 1
                            continue
                        end
                        t1 := img_len
                        t1 -= t0
                        if t1 <u format.Superblock.SIZE then
                            slot += 1
                            continue
                        end

                        t0 += img_va
                        mem64[stack + frame.sb_ptr] = t0

                        a0 := t0
                        invoke format.check_superblock_magic
                        if r0 == 0 then
                            slot += 1
                            continue
                        end

                        t0 = mem64[stack + frame.sb_ptr]
                        t1:32 = mem32[t0 + format.Superblock.format_version]
                        if t1 ~= format.FORMAT_VERSION_1 then
                            slot += 1
                            continue
                        end
                        t1:32 = mem32[t0 + format.Superblock.block_bytes]
                        if t1 ~= cand then
                            slot += 1
                            continue
                        end
                        t1 = mem64[t0 + format.Superblock.generation]
                        if t1 == 0 then
                            slot += 1
                            continue
                        end
                        if t1 <=u best_gen then
                            slot += 1
                            continue
                        end

                        // Verify BLAKE3-256 digest over Superblock[0..SUPERBLOCK_DIGEST_OFFSET)
                        a0 := t0
                        movi @a1, volume.SUPERBLOCK_DIGEST_OFFSET
                        addr_stack @a2, frame.digest
                        invoke crypto.hash_blake3_256

                        addr_stack @a0, frame.digest
                        a1 = mem64[stack + frame.sb_ptr]
                        a1 += format.Superblock.superblock_digest
                        a2 = 32
                        invoke crypto.bytes_equal_constant_time
                        if r0 ~= 0 then
                            t0 = mem64[stack + frame.sb_ptr]
                            best_gen = mem64[t0 + format.Superblock.generation]
                            best_blk := cand
                        end

                        slot += 1
                    end
                    cand <<= 1
                end

                r0 := best_blk
            end
            ret
        end

    // ========================================================================
    // Mode A: Confined RPC Worker (Slot 3 == OBJ_CHANNEL_END, 0% Idle CPU)
    // ========================================================================

    // wait_channel_signal(arg0=channel_h, arg1=sig_mask) -> (ret0=err, ret1=ready_mask)
    align 4
    wait_channel_signal:
        do
            let ch_h @ abi.s0, sigs @ abi.s1, port_h @ abi.s2, res_err @ abi.s3, ready_mask @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(ev: u8[ipc.PortEvent.SIZE]), align 16
                ch_h := a0
                sigs := a1
                port_h = 0
                ready_mask = 0

                a0 = sc.SYS_PORT_CREATE
                movi @a1, pcon.H_SLOT_SELF_JOB
                a2 = 2
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    res_err := r1
                    goto .done
                end
                port_h := r0

                a0 = sc.SYS_PORT_BIND
                a1 := port_h
                a2 := ch_h
                a3 := sigs
                a4 = 1
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    res_err := r1
                    goto .close_port
                end

                a0 = sc.SYS_PORT_WAIT
                a1 := port_h
                addr_stack @a2, frame.ev
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    res_err := r1
                    goto .close_port
                end

                addr_stack @t0, frame.ev
                ready_mask = mem64[t0 + ipc.PortEvent.result0]
                res_err = err.OK

            .close_port:
                if port_h ~= 0 then
                    a0 := port_h
                    invoke close_handle_if_valid
                end
            .done:
                r0 := res_err
                r1 := ready_mask
            end
            ret
        end

    // recv_request(arg0=channel_h, arg1=req_ptr, arg2=handle_ptr) -> (ret0=bytes|(hcnt<<32), ret1=err)
    align 4
    recv_request:
        do
            let ch_h @ abi.s0, req_p @ abi.s1, h_p @ abi.s2, ready_m @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(desc: u8[ipc.ChanMsgDesc.SIZE]), align 16
                ch_h := a0
                req_p := a1
                h_p := a2

            .recv_try:
                addr_stack @t0, frame.desc
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = req_p
                t1 = proto.GfsRequest.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = h_p
                t1 = 1
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                a1 := ch_h
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                movi @t0, err.ERR_AGAIN
                if r1 ~= t0 then
                    goto .done
                end

                a0 := ch_h
                a1 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                invoke wait_channel_signal
                if r0 ~= err.OK then
                    r1 := r0
                    r0 = 0
                    goto .done
                end
                ready_m := r1

                addr_stack @t0, frame.desc
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = req_p
                t1 = proto.GfsRequest.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = h_p
                t1 = 1
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                a1 := ch_h
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    t0 := ready_m
                    t0 &= ipc.SIG_PEER_CLOSED
                    if t0 ~= 0 then
                        r0 = 0
                        movi @r1, err.ERR_PEER_CLOSED
                        goto .done
                    end
                    goto .recv_try
                end
            .done:
            end
            ret
        end

    // send_reply(arg0=channel_h, arg1=reply_ptr) -> ret0=err
    align 4
    send_reply:
        do
            let ch_h @ abi.s0, rep_p @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, locals(desc: u8[ipc.ChanMsgDesc.SIZE]), align 16
                ch_h := a0
                rep_p := a1

            .send_try:
                addr_stack @t0, frame.desc
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = rep_p
                t1 = proto.GfsReply.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := ch_h
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    a0 := ch_h
                    a1 = ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                    invoke wait_channel_signal
                    if r0 ~= err.OK then
                        goto .done
                    end
                    t0 := r1
                    t0 &= ipc.SIG_PEER_CLOSED
                    if t0 ~= 0 then
                        movi @r0, err.ERR_PEER_CLOSED
                        goto .done
                    end
                    goto .send_try
                end
                r0 := r1
            .done:
            end
            ret
        end

    // send_error_reply(arg0=channel_h, arg1=status_i32)
    align 4
    send_error_reply:
        do
            let ch_h @ abi.s0, st_code @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, locals(rep: u8[proto.GfsReply.SIZE]), align 16
                ch_h := a0
                st_code := a1
                addr_stack @a0, frame.rep
                a1 = proto.GfsReply.SIZE
                invoke crypto.zero_bytes

                addr_stack @t0, frame.rep
                movi @t1, proto.GFS_RPC_MAGIC
                mem32[t0 + proto.GfsReply.magic] = t1:32
                mem32[t0 + proto.GfsReply.status] = st_code:32

                a0 := ch_h
                a1 := t0
                invoke send_reply
            end
            ret
        end

    // handle_image_request(arg0=ch_h, arg1=op, arg2=img_va, arg3=img_bytes, arg4=blk_hint)
    align 4
    handle_image_request:
        do
            let ch_h @ abi.s0, op @ abi.s1, img_va @ abi.s2, img_bytes @ abi.s3, blk_hint @ abi.s4, ws_va @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(rep: u8[proto.GfsReply.SIZE], ws_vmo: u64, pages: u64, objects: u64, tot_blks: u64), align 16
                ch_h := a0
                op := a1
                img_va := a2
                img_bytes := a3
                blk_hint := a4
                t0 = 0
                mem64[stack + frame.ws_vmo] = t0
                mem64[stack + frame.pages] = t0
                mem64[stack + frame.objects] = t0

                // Allocate 1-page RW state VMO (0 global writable BSS!)
                movi @a0, typ.PAGE_SIZE
                invoke alloc_rw_vmo
                if r0 == 0 then
                    a0 := ch_h
                    a1 = format.STATUS_NO_MEMORY
                    invoke send_error_reply
                    goto .done
                end
                ws_va := r0
                mem64[stack + frame.ws_vmo] = r1

                a0 := ws_va
                movi @a1, typ.PAGE_SIZE
                invoke crypto.zero_bytes

                // Compute total_blocks = img_bytes / blk_hint (blk_hint validated power-of-two in {4096..65536})
                t0 := img_bytes
                t1 := blk_hint
                while t1 >u 1 do
                    t0 >>= 1
                    t1 >>= 1
                end
                mem64[stack + frame.tot_blks] = t0

                // Initialize ImageBackendCtx & StorageBackend inside ws_va
                t1 := ws_va
                t1 += WorkerState.ctx
                mem64[t1 + ImageBackendCtx.image_va] = img_va
                mem64[t1 + ImageBackendCtx.image_bytes] = img_bytes
                mem64[t1 + ImageBackendCtx.block_bytes] = blk_hint
                mem64[t1 + ImageBackendCtx.total_blocks] = t0
                t0 = 0
                mem64[t1 + ImageBackendCtx.live_allocs] = t0

                a0 := t1
                a1 := ws_va
                a1 += WorkerState.backend
                invoke bind_image_backend

                // Mount disk image strictly read-only via real volume.mount_volume
                a0 := ws_va                     // &ws.vol
                a1 := ws_va
                a1 += WorkerState.backend
                a2 = mem64[stack + frame.tot_blks]
                a3 := blk_hint
                invoke volume.mount_volume
                if r0 ~= format.STATUS_OK then
                    a1 := r0
                    a0 := ch_h
                    invoke send_error_reply
                    goto .cleanup_ws
                end

                // Enforce read-only flag & cap ctx.total_blocks to floor(img_bytes / sb.block_bytes)
                t0 = 1
                mem32[ws_va + volume.VolumeState.read_only] = t0:32
                t0:32 = mem32[ws_va + volume.VolumeState.superblock + format.Superblock.block_bytes]
                t1 := ws_va
                t1 += WorkerState.ctx
                mem64[t1 + ImageBackendCtx.block_bytes] = t0

                // floor(img_bytes / sb.block_bytes) without widening beyond mapped VmObj
                a0 := img_bytes
                a1 := t0
                while a1 >u 1 do
                    a0 >>= 1
                    a1 >>= 1
                end
                t0 = mem64[ws_va + volume.VolumeState.superblock + format.Superblock.total_blocks]
                if t0 >u a0 then
                    t0 := a0
                end
                mem64[t1 + ImageBackendCtx.total_blocks] = t0

                // Zero GfsReply
                addr_stack @a0, frame.rep
                a1 = proto.GfsReply.SIZE
                invoke crypto.zero_bytes

                if op == proto.OP_VERIFY_IMAGE then
                    a0 := ws_va
                    addr_stack @a1, frame.pages
                    addr_stack @a2, frame.objects
                    invoke volume.verify_volume
                    if r0 ~= format.STATUS_OK then
                        t0 := r0
                        addr_stack @a0, frame.rep
                        mem32[a0 + proto.GfsReply.status] = t0:32
                        movi @t1, proto.GFS_RPC_MAGIC
                        mem32[a0 + proto.GfsReply.magic] = t1:32
                        goto .unmount_and_send
                    end
                else
                    // OP_INFO_IMAGE: read root DirectoryRecord to report exact object counts
                    a0 := ws_va
                    a1 = format.ROOT_DIRECTORY_ID
                    a2 := ws_va
                    a2 += WorkerState.dir_rec
                    invoke volume.get_object_record
                    if r0 ~= format.STATUS_OK then
                        t0 := r0
                        addr_stack @a0, frame.rep
                        mem32[a0 + proto.GfsReply.status] = t0:32
                        movi @t1, proto.GFS_RPC_MAGIC
                        mem32[a0 + proto.GfsReply.magic] = t1:32
                        goto .unmount_and_send
                    end
                    t0 := ws_va
                    t0 += WorkerState.dir_rec
                    t1 = mem64[t0 + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_files]
                    a0 = mem64[t0 + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_directories]
                    t1 += a0
                    t1 += 1                     // include root directory itself
                    mem64[stack + frame.objects] = t1
                end

                // Populate verified GfsReply fields from VolumeState
                addr_stack @t0, frame.rep
                movi @t1, proto.GFS_RPC_MAGIC
                mem32[t0 + proto.GfsReply.magic] = t1:32
                t1 = format.STATUS_OK
                mem32[t0 + proto.GfsReply.status] = t1:32
                t1:32 = mem32[ws_va + volume.VolumeState.superblock + format.Superblock.block_bytes]
                mem32[t0 + proto.GfsReply.block_bytes] = t1:32
                t1:32 = mem32[ws_va + volume.VolumeState.superblock + format.Superblock.metadata_page_bytes]
                mem32[t0 + proto.GfsReply.metadata_page_bytes] = t1:32
                t1 = mem64[ws_va + volume.VolumeState.superblock + format.Superblock.total_blocks]
                mem64[t0 + proto.GfsReply.total_blocks] = t1
                t1 = mem64[ws_va + volume.VolumeState.superblock + format.Superblock.free_blocks]
                mem64[t0 + proto.GfsReply.free_blocks] = t1
                t1 = mem64[ws_va + volume.VolumeState.superblock + format.Superblock.generation]
                mem64[t0 + proto.GfsReply.generation] = t1
                t1 = mem64[stack + frame.pages]
                mem64[t0 + proto.GfsReply.checked_pages] = t1
                t1 = mem64[stack + frame.objects]
                mem64[t0 + proto.GfsReply.checked_objects] = t1
                t1:32 = mem32[ws_va + volume.VolumeState.superblock + format.Superblock.flags]
                mem32[t0 + proto.GfsReply.volume_flags] = t1:32

                // Copy 32-byte Merkle root hash of root subvolume ObjectTree
                addr_stack @a0, frame.rep
                a0 += proto.GfsReply.root_digest
                a1 := ws_va
                a1 += volume.VolumeState.root_subvolume + format.SubvolumeRecord.root_tree + format.BlockPointer.digest
                a2 = 32
                invoke crypto.copy_bytes

            .unmount_and_send:
                a0 := ws_va
                invoke volume.unmount_volume

                a0 := ch_h
                addr_stack @a1, frame.rep
                invoke send_reply

            .cleanup_ws:
                a0 = mem64[stack + frame.ws_vmo]
                a1 := ws_va
                movi @a2, typ.PAGE_SIZE
                invoke unmap_and_close_vmo
            .done:
            end
            ret
        end

    // run_worker() — Mode A main dispatch: one confined request per worker invocation
    align 4
    run_worker:
        do
            let ch_h @ abi.s0, op @ abi.s1, img_len @ abi.s2, blk_hint @ abi.s3, err_code @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(req: u8[proto.GfsRequest.SIZE], rx_h: u64, img_va: u64, img_aln: u64), align 16
                movi @ch_h, proto.HANDLE_GFS_CTL
                t0 = 0
                mem64[stack + frame.rx_h] = t0
                mem64[stack + frame.img_va] = t0
                mem64[stack + frame.img_aln] = t0

                a0 := ch_h
                addr_stack @a1, frame.req
                addr_stack @a2, frame.rx_h
                invoke recv_request
                if r1 ~= err.OK then
                    movi @t0, err.ERR_PEER_CLOSED
                    if r1 == t0 then
                        goto .cleanup
                    end
                    a0 := ch_h
                    a1 = format.STATUS_INVALID
                    invoke send_error_reply
                    goto .cleanup
                end

                // Unpack ret0 = rx_bytes | (rx_hcnt << 32)
                t0 := r0
                movi @t1, 0xffffffff
                t0 &= t1
                t1 := r0
                t1 >>= 32
                if t0 ~= proto.GfsRequest.SIZE then
                    err_code = format.STATUS_INVALID
                    goto .reply_err
                end
                if t1 ~= 1 then
                    err_code = format.STATUS_INVALID
                    goto .reply_err
                end

                addr_stack @t0, frame.req
                t1:32 = mem32[t0 + proto.GfsRequest.magic]
                movi @a0, proto.GFS_RPC_MAGIC
                if t1 ~= a0 then
                    err_code = format.STATUS_INVALID
                    goto .reply_err
                end
                t1 = mem16[t0 + proto.GfsRequest.reserved0]
                if t1 ~= 0 then
                    err_code = format.STATUS_INVALID
                    goto .reply_err
                end
                t1:32 = mem32[t0 + proto.GfsRequest.flags]
                if t1 ~= 0 then
                    err_code = format.STATUS_INVALID
                    goto .reply_err
                end

                op = mem16[t0 + proto.GfsRequest.op]
                if op ~= proto.OP_VERIFY_IMAGE then
                    if op ~= proto.OP_INFO_IMAGE then
                        err_code = format.STATUS_UNSUPPORTED
                        goto .reply_err
                    end
                end

                blk_hint:32 = mem32[t0 + proto.GfsRequest.block_bytes_hint]
                if blk_hint ~= 0 then
                    movi @a0, proto.MIN_BLOCK_BYTES
                    if blk_hint <u a0 then
                        err_code = format.STATUS_INVALID
                        goto .reply_err
                    end
                    movi @a0, proto.MAX_BLOCK_BYTES
                    if blk_hint >u a0 then
                        err_code = format.STATUS_INVALID
                        goto .reply_err
                    end
                    a0 := blk_hint
                    a0 -= 1
                    a0 &= blk_hint
                    if a0 ~= 0 then
                        err_code = format.STATUS_INVALID
                        goto .reply_err
                    end
                end

                img_len = mem64[t0 + proto.GfsRequest.image_bytes]
                movi @a0, proto.MIN_IMAGE_BYTES
                if img_len <u a0 then
                    err_code = format.STATUS_INVALID
                    goto .reply_err
                end
                movi @a0, proto.MAX_IMAGE_BYTES
                if img_len >u a0 then
                    err_code = format.STATUS_OUT_OF_RANGE
                    goto .reply_err
                end
                if blk_hint ~= 0 then
                    a0 := blk_hint
                    a0 -= 1
                    a0 &= img_len
                    if a0 ~= 0 then
                        err_code = format.STATUS_INVALID
                        goto .reply_err
                    end
                else
                    movi @a0, proto.MIN_BLOCK_BYTES - 1
                    a0 &= img_len
                    if a0 ~= 0 then
                        err_code = format.STATUS_INVALID
                        goto .reply_err
                    end
                end

                // Map attached RO disk-image VmObj read-only (atomic rights + size check in kernel)
                a0 := img_len
                invoke align_up_page
                if r0 == 0 then
                    err_code = format.STATUS_INVALID
                    goto .reply_err
                end
                mem64[stack + frame.img_aln] = r0

                a4 := r0
                movi @a0, pcon.H_SLOT_SELF_SPACE
                a1 = 0
                a2 = mem64[stack + frame.rx_h]
                a3 = 0
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    err_code = format.STATUS_ACCESS_DENIED
                    goto .reply_err
                end
                mem64[stack + frame.img_va] = r0

                // Auto-probe superblock block_bytes (4096..65536) when caller passed hint == 0
                if blk_hint == 0 then
                    a0 := r0
                    a1 := img_len
                    invoke probe_image_block_bytes
                    blk_hint := r0
                end

                a2 = mem64[stack + frame.img_va]
                a0 := ch_h
                a1 := op
                a3 := img_len
                a4 := blk_hint
                invoke handle_image_request
                goto .cleanup

            .reply_err:
                a0 := ch_h
                a1 := err_code
                invoke send_error_reply

            .cleanup:
                a0 = mem64[stack + frame.rx_h]
                a1 = mem64[stack + frame.img_va]
                a2 = mem64[stack + frame.img_aln]
                invoke unmap_and_close_vmo
            end
            ret
        end

    // ========================================================================
    // Mode B: Interactive Shell Self-Check (Zero-SIMD Console Output + Audit)
    // ========================================================================

    align 4
    write_console_all:
        do
            let ptr @ abi.s0, rem @ abi.s1, retries @ abi.s2, chunk @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                ptr := a0
                rem := a1
                retries = 0
                while rem ~= 0 do
                    chunk := rem
                    movi @t0, CON_WRITE_CHUNK_MAX
                    if chunk >u t0 then
                        chunk := t0
                    end
                    a0 = sc.SYS_STREAM_WRITE
                    movi @a1, pcon.H_PANE_CONSOLE
                    a2 := ptr
                    a3 := chunk
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        if r0 == 0 then
                            break
                        end
                        ptr += r0
                        rem -= r0
                        retries = 0
                    else
                        movi @t0, err.ERR_AGAIN
                        if r1 == t0 then
                            retries += 1
                            movi @t0, CON_WRITE_MAX_RETRY
                            if retries >u t0 then
                                break
                            end
                            a0 = sc.SYS_THREAD_YIELD
                            a1 = 0
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        else
                            break
                        end
                    end
                end
            end
            ret
        end

    align 4
    write_console_cstr:
        do
            let s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                s := a0
                a1 = 0
                movi @t1, CON_CSTR_MAX_LEN
                while a1 <u t1 do
                    t0 = mem8[s + a1]
                    if t0 == 0 then
                        break
                    end
                    a1 += 1
                end
                if a1 ~= 0 then
                    a0 := s
                    invoke write_console_all
                end
            end
            ret
        end

    align 4
    inspect_slot_char:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, align 16
                a1 := a0
                movi @t0, 1 << 16
                a1 |= t0
                a0 = sc.SYS_HANDLE_INSPECT
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = '-'
                else
                    r0 &= 0xffff
                    if r0 == typ.OBJ_BYTE_STREAM then
                        r0 = 'S'
                    elseif r0 == typ.OBJ_CHANNEL_END then
                        r0 = 'C'
                    elseif r0 == typ.OBJ_VMOBJ then
                        r0 = 'V'
                    elseif r0 == typ.OBJ_PORT then
                        r0 = 'P'
                    elseif r0 == typ.OBJ_DIR then
                        r0 = 'D'
                    elseif r0 == typ.OBJ_FILE then
                        r0 = 'F'
                    else
                        r0 = '?'
                    end
                end
            end
            ret
        end

    align 4
    run_self_check:
        do
            let i @ abi.s0, n @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, locals(audit_buf: u8[64]), align 16
                addr @a0, msg_banner
                invoke write_console_cstr
                addr @a0, msg_engine
                invoke write_console_cstr
                addr @a0, msg_mode
                invoke write_console_cstr

                // Copy audit template "[gfs.exe] confinement s3=? s4=? s5=? s6=? s7=?\n"
                // '?' offsets are 25, 30, 35, 40, 45 (= 25 + i * 5)
                addr @t0, msg_audit
                addr_stack @t1, frame.audit_buf
                n = 0
                while n <u 63 do
                    a0 = mem8[t0 + n]
                    mem8[t1 + n] = a0
                    if a0 == 0 then
                        break
                    end
                    n += 1
                end

                i = 0
                while i <u 5 do
                    a0 := i
                    a0 += 3
                    invoke inspect_slot_char
                    t0 := i
                    t1 = 5
                    t0 *= t1
                    t0 += 25
                    addr_stack @t1, frame.audit_buf
                    mem8[t1 + t0] = r0
                    i += 1
                end

                addr_stack @a0, frame.audit_buf
                a1 := n
                invoke write_console_all
            end
            ret
        end

    // ========================================================================
    // Entry Point (_start)
    // ========================================================================

    align 4
    _start:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1

            // Probe Slot 3 (HANDLE_GFS_CTL): ChannelEnd -> Mode A (RPC worker), else Mode B (self-check)
            a0 = sc.SYS_HANDLE_INSPECT
            movi @a1, proto.HANDLE_GFS_CTL
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 == err.OK then
                r0 &= 0xffff
                if r0 == typ.OBJ_CHANNEL_END then
                    invoke run_worker
                    goto .exit_ok
                end
            end

            invoke run_self_check

        .exit_ok:
            a0 = sc.SYS_PROC_EXIT
            a1 = 0
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
        .spin:
            a0 = sc.SYS_THREAD_YIELD
            a1 = 0
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            goto .spin
        end

    // Emit shared runtime & GFS v1 freestanding core modules (zero duplication)
    emit usys.text
    emit blake3.text
    emit aead.text
    emit lz4.text
    emit mem.text
    emit crypto.text
    emit storage_io.text
    emit format.text
    emit tree.text
    emit allocator.text
    emit volume.text
end

// user/gfs/service/storage.asm — Ruby Bare-Metal Userspace GeodeFS (GFS v1) Service (storage.exe)
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, W^X `GEX_KIND_USER` (0 RWX pages).
// Plain English inside and out. Zero C-isms. Zero arbitrary limits.
//
// Pre-wired Handle Slots (matching src/l3_core/core.asm & user/lib/console_messages.asm):
//   Slot 0 = H_SELF_PROC  (OBJ_PROC)
//   Slot 1 = H_SELF_SPACE (OBJ_VMSPACE)
//   Slot 2 = H_SELF_JOB   (OBJ_JOB)
//   Slot 3 = H_BLOCK_DEV        (DEV_KIND_BLK BlockVolume or BLK1 OBJ_CHANNEL_END)
//   Slot 4..30 = Pre-wired client ChannelEnds (auto-discovered via SYS_HANDLE_INSPECT)
//   Slot 31 = H_STORAGE_HANDOVER (optional OBJ_CHANNEL_END live-handover control channel)
//
// Entry Argument (`entry_arg` in abi.arg0):
//   0 = Mount existing GFS v1 volume (exits with status 1 without writing a byte if blank/non-GFS!)
//   1 = Format a fresh GFS v1 volume on H_BLOCK_DEV, then serve (or exit 0 if no client channels)
//   2 = Standby handover target: wait on Slot 31 for HO_OP_ACTIVATE + sealed RO HandoverBlob,
//       validate, mount H_BLOCK_DEV, restore & bind client sessions, reply HO_OP_READY, and serve!

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/dev_types.asm" as devt
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/hash/crc32c.asm" as crc
import "std/mem.asm" as mem
import "user/lib/system_calls.asm" as usys
import "user/lib/console_messages.asm" as pcon
import "user/lib/handover.asm" as handover
import "user/lib/driver.asm" as drv
import "user/gfs/core/format.asm" as format
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/core/tree.asm" as tree
import "user/gfs/core/allocator.asm" as allocator
import "user/gfs/core/volume.asm" as volume
import "user/gfs/protocol/storage_protocol.asm" as protocol
import "user/gfs/protocol/client.asm" as client
import "user/gfs/shim/shim_sdk.asm" as shim_sdk
import "user/gfs/service/storage_server.asm" as srv

if_arch x86
    bits 64
end

export _start

// ============================================================================
// Service Handle Slots, DMA & Allocator Constants
// ============================================================================

H_SELF_PROC               = pcon.H_SLOT_SELF_PROC   // Slot 0 = OBJ_PROC
H_SELF_SPACE              = pcon.H_SLOT_SELF_SPACE  // Slot 1 = OBJ_VMSPACE
H_SELF_JOB                = pcon.H_SLOT_SELF_JOB    // Slot 2 = OBJ_JOB
H_BLOCK_DEV               = (1 << 16) | 3           // Slot 3 = DEV_KIND_BLK
H_STORAGE_HANDOVER        = (1 << 16) | 31          // Slot 31 = optional handover control ChannelEnd

DISCOVER_SLOT_FIRST       = 4
DISCOVER_SLOT_END         = 31                      // Slots 4..30 = up to 27 pre-wired client sessions

PORT_CAPACITY             = ipc.PORT_MAX_CQ         // 64
BLK_CHAN_PORT_CAPACITY    = 2                       // Dedicated 2-slot Port for synchronous BLK1 replies
BLK_SECTOR_SHIFT          = 9                       // 1 << 9 == devt.BLOCK_SECTOR_BYTES (512)
IO_BOUNCE_BYTES           = 131072                  // 128 KiB (32 pages <= 61-desc VirtIO-Blk SG limit & NVMe MDTS)
DEFAULT_BLOCK_BYTES       = 4096
DEFAULT_BLOCK_SHIFT       = 12
DEFAULT_METADATA_BYTES    = 16384

// Port user_key ranges (disjoint, zero ambiguity)
KEY_BLOCK_IO              = 1
KEY_BLK_CHAN_RX           = 2
KEY_BLK_CHAN_WR           = 3
KEY_SESSION_BASE          = 0x10000
KEY_HANDOVER              = 0x20000

// Live handover defensive limits
HANDOVER_MAX_BLOB_BYTES   = 16777216                // 16 MiB defensive upper bound on HandoverBlob VmObj
HANDOVER_MAX_DISCOVERED   = 36                      // 27 pre-wired slots (4..30) + up to 7 moved ChannelEnds

// Dynamic VmObj-backed memory allocator geometry (zero fixed heap cap!)
LARGE_ALLOC_THRESHOLD     = 32768                   // >= 32 KiB: direct SYS_VMOBJ_CREATE + SYS_VM_MAP
LARGE_HEADER_BYTES        = 16                      // [0]=vmo_handle, [8]=aligned_bytes
SLAB_CLASS_COUNT          = 12                      // 16B .. 32768B power-of-two size classes
SLAB_INITIAL_CHUNK_BYTES  = 65536                   // 64 KiB initial slab chunk
SLAB_MAX_CHUNK_BYTES      = 1048576                 // grows dynamically up to 1 MiB per VmObj chunk

MAP_AS_MEMORY_RO_RIGHTS   = typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_INSPECT | typ.RIGHT_DUP | typ.RIGHT_TRANSFER

// ============================================================================
// Read-Only Data (W^X SEG_RO)
// ============================================================================

region rodata, alloc, align=16
    emit crc.rodata
end

// ============================================================================
// Service BSS State (Zero-Initialized, W^X SEG_RW)
// ============================================================================

region bss, write, nobits, align=16
    service_port_h:         reserve u64
    handover_ctl_h:         reserve u64
    blk_is_channel:         reserve u64
    blk_chan_port_h:        reserve u64
    blk_cap_sectors:        reserve u64
    blk_rpc_seq:            reserve u64
    io_bounce_vmo_h:        reserve u64
    io_bounce_dma_h:        reserve u64
    io_bounce_va:           reserve u64
    device_total_bytes:     reserve u64
    device_block_bytes:     reserve u64
    device_block_shift:     reserve u64
    initial_session_rights: reserve u32
    _pad_rights:            reserve u32

    // Dynamic VmObj-backed allocator state (growable without bound up to Job quota)
    slab_free_heads:        reserve u64[SLAB_CLASS_COUNT]
    slab_chunk_cursor:      reserve u64
    slab_chunk_end:         reserve u64
    slab_next_chunk_bytes:  reserve u64

    // Growable queue of PortEvents saved if client readiness arrives during synchronous block I/O
    pending_events_ptr:     reserve u64
    pending_events_head:    reserve u64
    pending_events_tail:    reserve u64
    pending_events_cap:     reserve u64

    // Reusable buffers & descriptors (single-threaded event loop)
    dev_info_buf:           reserve u8[devt.DevInfo.SIZE]
    io_submit_buf:          reserve u8[ipc.IoSubmitEntry.SIZE]
    port_event_buf:         reserve u8[ipc.PortEvent.SIZE]
    blk_chan_desc_buf:      reserve u8[ipc.ChanMsgDesc.SIZE]
    blk_port_event_buf:     reserve u8[ipc.PortEvent.SIZE]
    blk_req_buf:            reserve u8[drv.DrvBlkReq.SIZE + devt.BLOCK_SECTOR_BYTES]
    blk_resp_buf:           reserve u8[drv.DrvBlkResp.SIZE + devt.BLOCK_SECTOR_BYTES]
    blk_rx_handles_buf:     reserve u64[ipc.CHAN_MAX_MSG_HANDLES]
    chan_desc_buf:          reserve u8[ipc.ChanMsgDesc.SIZE]
    tx_grant_buf:           reserve u8[st.HandleGrant.SIZE]
    rx_frame_buf:           reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    tx_frame_buf:           reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    rx_handles_buf:         reserve u64[ipc.CHAN_MAX_MSG_HANDLES]
    ho_tx_buf:              reserve u8[handover.HandoverControlMsg.SIZE]
    ho_extra_handles:       reserve u64[ipc.CHAN_MAX_MSG_HANDLES]
    ho_disc_handles:        reserve u64[HANDOVER_MAX_DISCOVERED]
    ho_disc_matched:        reserve u64[HANDOVER_MAX_DISCOVERED]

    storage_backend:        reserve u8[storage_io.StorageBackend.SIZE]
    format_options:         reserve u8[volume.FormatOptions.SIZE]
    server_state:           reserve u8[srv.StorageServer.SIZE]
    request_ctx:            reserve u8[srv.RequestContext.SIZE]
    dispatch_action:        reserve u8[srv.DispatchAction.SIZE]
    slab_tmp:               reserve u8[srv.SlabEntry.SIZE]
end

// ============================================================================
// Machine-Checked Contracts for BLK1 Transport & Block Backend (Dual-Arch)
// ============================================================================

contract align_up_page
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, flags
    stack_max 0
    stack_net 0
end

contract service_allocate_memory
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract service_free_memory
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract push_pending_event
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract wait_block_io_completion
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 160
    stack_net 0
end

contract blk_chan_drain_port
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

contract blk_chan_bind_rx
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

contract blk_chan_unbind
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract blk_chan_wait_writable
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 112
    stack_net 0
end

contract blk_chan_rpc
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 176
    stack_net 0
end

contract blk_chan_bind_and_query_info
    inputs    none
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 208
    stack_net 0
end

contract gfs_block_to_sector_shift
    inputs    none
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract blk_read_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract blk_write_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract blk_flush_media
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract blk_discard_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract close_handle_array
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// ============================================================================
// Service Implementation (W^X SEG_RX)
// ============================================================================

region text, exec, align=16

    // align_up_page(arg0=bytes) -> ret0=page_aligned_bytes (minimum 4096 if bytes == 0)
    align 4
    align_up_page:
        do
            let n @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            if n == 0 then
                movi @r0, typ.PAGE_SIZE
                ret
            end
            movi @t0, typ.PAGE_OFFSET_MASK
            r0 := n
            r0 += t0
            movi @t0, typ.PAGE_MASK
            r0 &= t0
            ret
        end

    // exit_service(arg0=exit_code) — never returns
    align 4
    exit_service:
        do
            let code @ abi.arg0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            a1 := code
            a0 = sc.SYS_PROC_EXIT
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            .hang_loop:
                a0 = sc.SYS_THREAD_YIELD
                a1 = 0
                invoke usys.u_syscall5
                goto .hang_loop
        end

    // ========================================================================
    // Dynamic VmObj-Backed Memory Allocator (Zero Fixed Heap Cap!)
    // ========================================================================

    // service_allocate_memory(arg0=context, arg1=byte_count) -> ret0=ptr (or 0 on OOM)
    align 4
    service_allocate_memory:
        do
            let byte_count @ abi.s0, class_idx @ abi.s1, blk_bytes @ abi.s2, vmo_h @ abi.s3, mapped_va @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a1 == 0 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                byte_count := a1

                // Path A: Large allocations (>= 32 KiB) -> direct SYS_VMOBJ_CREATE + SYS_VM_MAP
                movi @t0, LARGE_ALLOC_THRESHOLD
                if byte_count >=u t0 then
                    a0 := byte_count
                    a0 += LARGE_HEADER_BYTES
                    invoke align_up_page
                    blk_bytes := r0

                    a0 = sc.SYS_VMOBJ_CREATE
                    movi @a1, H_SELF_JOB
                    a2 := blk_bytes
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 = 0
                        goto .done
                    end
                    vmo_h := r0

                    movi @a0, H_SELF_SPACE
                    a1 = 0
                    a2 := vmo_h
                    a3 = 0
                    a4 := blk_bytes
                    a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := vmo_h
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        r0 = 0
                        goto .done
                    end
                    mapped_va := r0
                    mem64[mapped_va + 0] = vmo_h
                    mem64[mapped_va + 8] = blk_bytes
                    r0 := mapped_va
                    r0 += LARGE_HEADER_BYTES
                    goto .done
                end

                // Path B: Small allocations (< 32 KiB) -> segregated power-of-two free lists backed by VmObj chunks
                class_idx = 0
                blk_bytes = 16
                while blk_bytes <u byte_count do
                    blk_bytes <<= 1
                    class_idx += 1
                end

                // Fast O(1) pop from free list if available
                addr @t0, slab_free_heads
                t1 := class_idx
                t1 <<= 3
                t0 += t1
                mapped_va = mem64[t0]
                if mapped_va ~= 0 then
                    t1 = mem64[mapped_va]
                    mem64[t0] = t1
                    r0 := mapped_va
                    goto .done
                end

                // Carve from current bump chunk; grow with a fresh VmObj chunk when exhausted!
                addr @t0, slab_chunk_cursor
                mapped_va = mem64[t0]
                addr @t1, slab_chunk_end
                t1 = mem64[t1]
                a0 := mapped_va
                a0 += blk_bytes
                if mapped_va == 0 then
                    goto .need_chunk
                end
                if a0 >u t1 then
                .need_chunk:
                    addr @t0, slab_next_chunk_bytes
                    a2 = mem64[t0]
                    if a2 == 0 then
                        movi @a2, SLAB_INITIAL_CHUNK_BYTES
                        mem64[t0] = a2
                    end
                    if a2 <u blk_bytes then
                        movi @a2, SLAB_INITIAL_CHUNK_BYTES
                    end
                    vmo_h = 0

                    // Try requested chunk size; fall back to 64 KiB if close to Job memory quota
                .chunk_retry:
                    a0 = sc.SYS_VMOBJ_CREATE
                    movi @a1, H_SELF_JOB
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    // preserve chunk size in class_idx (no longer needed!)
                    class_idx := a2
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        vmo_h := r0
                        goto .got_chunk_vmo
                    end
                    movi @t0, SLAB_INITIAL_CHUNK_BYTES
                    if class_idx <=u t0 then
                        r0 = 0
                        goto .done
                    end
                    a2 := class_idx
                    a2 >>= 1
                    goto .chunk_retry

                .got_chunk_vmo:
                    movi @a0, H_SELF_SPACE
                    a1 = 0
                    a2 := vmo_h
                    a3 = 0
                    a4 := class_idx
                    a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := vmo_h
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        r0 = 0
                        goto .done
                    end
                    mapped_va := r0

                    // VmSpace mapping holds its own kernel reference on the VmObj; release our handle slot immediately!
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    // Grow next chunk size exponentially up to 1 MiB to minimize VMA count under heavy load
                    t0 := class_idx
                    t0 <<= 1
                    movi @t1, SLAB_MAX_CHUNK_BYTES
                    if t0 >u t1 then
                        t0 := t1
                    end
                    addr @a0, slab_next_chunk_bytes
                    mem64[a0] = t0

                    // Publish new chunk window
                    t0 := mapped_va
                    t0 += class_idx
                    addr @a0, slab_chunk_end
                    mem64[a0] = t0

                    t0 := mapped_va
                    t0 += blk_bytes
                    addr @a0, slab_chunk_cursor
                    mem64[a0] = t0
                    r0 := mapped_va
                    goto .done
                end

                // Advance bump cursor within existing chunk
                addr @t0, slab_chunk_cursor
                mem64[t0] = a0
                r0 := mapped_va
            .done:
            end
            ret
        end

    // service_free_memory(arg0=context, arg1=pointer, arg2=byte_count)
    align 4
    service_free_memory:
        do
            let ptr @ abi.s0, byte_count @ abi.s1, vmo_h @ abi.s2, aligned_len @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            if a1 == 0 then
                ret
            end
            if a2 == 0 then
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                ptr := a1
                byte_count := a2

                movi @t0, LARGE_ALLOC_THRESHOLD
                if byte_count >=u t0 then
                    ptr -= LARGE_HEADER_BYTES
                    vmo_h = mem64[ptr + 0]
                    aligned_len = mem64[ptr + 8]

                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := ptr
                    a3 := aligned_len
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    if vmo_h ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := vmo_h
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .done
                end

                // Small block: push onto segregated power-of-two free list in O(1)
                t0 = 0
                t1 = 16
                while t1 <u byte_count do
                    t1 <<= 1
                    t0 += 1
                end
                t0 <<= 3
                addr @a0, slab_free_heads
                a0 += t0
                t1 = mem64[a0]
                mem64[ptr] = t1
                mem64[a0] = ptr
            .done:
            end
            ret
        end

    // ========================================================================
    // Pending PortEvent Queue (Guarantees Lossless Multiplexing Across Block I/O)
    // ========================================================================

    // push_pending_event(arg0=event_ptr) -> ret0=0 (OK) or err
    align 4
    push_pending_event:
        do
            let ev_src @ abi.s0, cnt @ abi.s1, cap @ abi.s2, new_cap @ abi.s3, new_buf @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                ev_src := a0
                addr @t0, pending_events_tail
                t0 = mem64[t0]
                addr @t1, pending_events_head
                t1 = mem64[t1]
                cnt := t0
                cnt -= t1
                addr @t0, pending_events_cap
                cap = mem64[t0]

                if cnt >=u cap then
                    if cap == 0 then
                        new_cap = 16
                    else
                        new_cap := cap
                        new_cap <<= 1
                    end
                    a0 = 0
                    a1 := new_cap
                    a1 <<= 6                            // * 64 (PortEvent.SIZE)
                    invoke service_allocate_memory
                    if r0 == 0 then
                        r0 = err.ERR_OOM
                        goto .done
                    end
                    new_buf := r0

                    // Copy existing queued events in FIFO order into new_buf[0..cnt)
                    if cnt ~= 0 then
                        addr @t0, pending_events_head
                        a2 = mem64[t0]
                        a1 = 0
                        while a1 <u cnt do
                            t0 := a2
                            t0 += a1
                            t1 := cap
                            t1 -= 1
                            t0 &= t1
                            t0 <<= 6
                            addr @t1, pending_events_ptr
                            t1 = mem64[t1]
                            t1 += t0
                            a0 := a1
                            a0 <<= 6
                            a0 += new_buf
                            // Save loop vars across mem.copy? Simpler: copy 8 u64 words inline!
                            t0 = mem64[t1 + 0]
                            mem64[a0 + 0] = t0
                            t0 = mem64[t1 + 8]
                            mem64[a0 + 8] = t0
                            t0 = mem64[t1 + 16]
                            mem64[a0 + 16] = t0
                            t0 = mem64[t1 + 24]
                            mem64[a0 + 24] = t0
                            t0 = mem64[t1 + 32]
                            mem64[a0 + 32] = t0
                            t0 = mem64[t1 + 40]
                            mem64[a0 + 40] = t0
                            t0 = mem64[t1 + 48]
                            mem64[a0 + 48] = t0
                            t0 = mem64[t1 + 56]
                            mem64[a0 + 56] = t0
                            a1 += 1
                        end
                    end

                    if cap ~= 0 then
                        a0 = 0
                        addr @t0, pending_events_ptr
                        a1 = mem64[t0]
                        a2 := cap
                        a2 <<= 6
                        invoke service_free_memory
                    end

                    addr @t0, pending_events_ptr
                    mem64[t0] = new_buf
                    addr @t0, pending_events_head
                    t1 = 0
                    mem64[t0] = t1
                    addr @t0, pending_events_tail
                    mem64[t0] = cnt
                    addr @t0, pending_events_cap
                    mem64[t0] = new_cap
                    cap := new_cap
                end

                // Append ev_src at ring[tail & (cap - 1)]
                addr @t0, pending_events_tail
                a1 = mem64[t0]
                t1 := a1
                t1 += 1
                mem64[t0] = t1
                t0 := cap
                t0 -= 1
                a1 &= t0
                a1 <<= 6
                addr @t0, pending_events_ptr
                a0 = mem64[t0]
                a0 += a1
                a1 := ev_src
                a2 = ipc.PortEvent.SIZE
                invoke mem.copy
                r0 = err.OK
            .done:
            end
            ret
        end

    // pop_pending_event(arg0=out_event_ptr) -> ret0=1 if popped, 0 if empty
    align 4
    pop_pending_event:
        do
            let dst @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, pending_events_head
            t0 = mem64[t0]
            addr @t1, pending_events_tail
            t1 = mem64[t1]
            if t0 == t1 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, align 16
                dst := a0
                addr @t0, pending_events_head
                a1 = mem64[t0]
                t1 := a1
                t1 += 1
                mem64[t0] = t1

                addr @t0, pending_events_cap
                t0 = mem64[t0]
                t0 -= 1
                a1 &= t0
                a1 <<= 6
                addr @t0, pending_events_ptr
                t0 = mem64[t0]
                a1 += t0
                a0 := dst
                a2 = ipc.PortEvent.SIZE
                invoke mem.copy
                r0 = 1
            end
            ret
        end

    // ========================================================================
    // BLK1 Userspace Block Microdriver Channel Transport (Slot 3 = ChannelEnd)
    // ========================================================================

    // blk_chan_drain_port() — non-blocking drain of up to 2 stale CQ events on blk_chan_port_h
    align 4
    blk_chan_drain_port:
        do
            let tries @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, align 16
                tries = 0
                while tries <u BLK_CHAN_PORT_CAPACITY do
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, blk_chan_port_h
                    a1 = mem64[t0]
                    addr @a2, blk_port_event_buf
                    a3 = 1
                    a4 = 1                              // past deadline -> immediate non-blocking drain
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        break
                    end
                    tries += 1
                end
            end
            ret
        end

    // blk_chan_bind_rx() -> ret0=err
    align 4
    blk_chan_bind_rx:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, align 16
                a0 = sc.SYS_PORT_BIND
                addr @t0, blk_chan_port_h
                a1 = mem64[t0]
                movi @a2, H_BLOCK_DEV
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_BLK_CHAN_RX
                a5 = 0
                invoke usys.u_syscall5
                r0 := r1
            end
            ret
        end

    // blk_chan_unbind() — unbinds H_BLOCK_DEV from blk_chan_port_h and drains stale CQ events
    align 4
    blk_chan_unbind:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0

            frame save abi.lr, align 16
                a0 = sc.SYS_PORT_BIND
                addr @t0, blk_chan_port_h
                a1 = mem64[t0]
                movi @a2, H_BLOCK_DEV
                a3 = 0                                  // PORT_BIND_UNBIND requires signals == 0
                a4 = 0
                a5 = ipc.PORT_BIND_UNBIND
                invoke usys.u_syscall5
                invoke blk_chan_drain_port
            end
            ret
        end

    // blk_chan_wait_writable() -> ret0=err
    // Blocks at 0% idle CPU on SIG_WRITABLE | SIG_PEER_CLOSED when Slot 3 queue is full (ERR_AGAIN),
    // then restores the permanent SIG_READABLE | SIG_PEER_CLOSED binding before returning.
    align 4
    blk_chan_wait_writable:
        do
            let wait_err @ abi.s0, ready_sigs @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, align 16
                ready_sigs = 0
                invoke blk_chan_unbind

                a0 = sc.SYS_PORT_BIND
                addr @t0, blk_chan_port_h
                a1 = mem64[t0]
                movi @a2, H_BLOCK_DEV
                a3 = ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_BLK_CHAN_WR
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    wait_err := r1
                    invoke blk_chan_bind_rx
                    r0 := wait_err
                    goto .done
                end

                a0 = sc.SYS_PORT_WAIT
                addr @t0, blk_chan_port_h
                a1 = mem64[t0]
                addr @a2, blk_port_event_buf
                a3 = 1
                a4 = 0                                  // infinite timeout (0% idle CPU!)
                a5 = 0
                invoke usys.u_syscall5
                wait_err := r1
                if wait_err == err.OK then
                    addr @t0, blk_port_event_buf
                    ready_sigs = mem64[t0 + ipc.PortEvent.result0]
                end

                invoke blk_chan_unbind
                invoke blk_chan_bind_rx
                if wait_err ~= err.OK then
                    r0 := wait_err
                    goto .done
                end
                if r0 ~= err.OK then
                    goto .done
                end

                t0 := ready_sigs
                t0 &= ipc.SIG_WRITABLE
                if t0 == 0 then
                    t0 := ready_sigs
                    t0 &= ipc.SIG_PEER_CLOSED
                    if t0 ~= 0 then
                        r0 = err.ERR_PEER_CLOSED
                        goto .done
                    end
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // blk_chan_rpc(arg0=op, arg1=lba, arg2=data_ptr) -> ret0=i32
    // Executes one synchronous BLK1 RPC (INFO / READ / WRITE / FLUSH) on Slot 3.
    align 4
    blk_chan_rpc:
        do
            let op_s @ abi.s0, lba_s @ abi.s1, data_s @ abi.s2, seq_s @ abi.s3, rlen_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                op_s := a0
                lba_s := a1
                data_s := a2

                addr @t0, blk_rpc_seq
                seq_s = mem64[t0]
                seq_s += 1
                if seq_s == 0 then
                    seq_s = 1
                end
                mem64[t0] = seq_s

                addr @t0, blk_req_buf
                movi @t1, drv.DRV_BLK_MAGIC
                mem32[t0 + drv.DrvBlkReq.magic] = t1:32
                mem16[t0 + drv.DrvBlkReq.op] = op_s
                t1 = 0
                mem16[t0 + drv.DrvBlkReq.flags] = t1
                mem64[t0 + drv.DrvBlkReq.lba] = lba_s
                if op_s == drv.DRV_BLK_OP_READ then
                    t1 = 1
                elseif op_s == drv.DRV_BLK_OP_WRITE then
                    t1 = 1
                end
                mem32[t0 + drv.DrvBlkReq.count] = t1:32
                t1 = 0
                mem32[t0 + drv.DrvBlkReq.reserved] = t1:32
                mem64[t0 + drv.DrvBlkReq.seq] = seq_s

                rlen_s = drv.DrvBlkReq.SIZE
                if op_s == drv.DRV_BLK_OP_WRITE then
                    addr @a0, blk_req_buf
                    a0 += drv.DrvBlkReq.SIZE
                    a1 := data_s
                    a2 = devt.BLOCK_SECTOR_BYTES
                    invoke mem.copy
                    rlen_s = drv.DrvBlkReq.SIZE + devt.BLOCK_SECTOR_BYTES
                end

            .send_retry:
                addr @t0, blk_chan_desc_buf
                addr @t1, blk_req_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = rlen_s:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_BLOCK_DEV
                addr @a2, blk_chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    goto .recv_retry
                end
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    invoke blk_chan_wait_writable
                    if r0 ~= err.OK then
                        goto .done
                    end
                    goto .send_retry
                end
                r0 := r1
                goto .done

            .recv_retry:
                addr @t0, blk_chan_desc_buf
                addr @t1, blk_resp_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr @t1, blk_rx_handles_buf
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                t1 = drv.DrvBlkResp.SIZE + devt.BLOCK_SECTOR_BYTES
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = ipc.CHAN_MAX_MSG_HANDLES
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_BLOCK_DEV
                addr @a2, blk_chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    goto .got_reply
                end
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, blk_chan_port_h
                    a1 = mem64[t0]
                    addr @a2, blk_port_event_buf
                    a3 = 1
                    a4 = 0                              // infinite timeout (0% idle CPU!)
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    goto .recv_retry
                end
                r0 := r1
                goto .done

            .got_reply:
                rlen_s := r0
                movi @t1, 0xffffffff
                rlen_s &= t1
                t1 := r0
                t1 >>= 32
                if t1 ~= 0 then
                    if t1 >u ipc.CHAN_MAX_MSG_HANDLES then
                        t1 = ipc.CHAN_MAX_MSG_HANDLES
                    end
                    addr @a0, blk_rx_handles_buf
                    a1 = 0
                    a2 := t1
                    invoke close_handle_array
                end

                if rlen_s <u drv.DrvBlkResp.SIZE then
                    r0 = err.ERR_IO
                    goto .done
                end
                addr @t0, blk_resp_buf
                t1:32 = mem32[t0 + drv.DrvBlkResp.magic]
                movi @a0, drv.DRV_BLK_MAGIC
                if t1:32 ~= a0:32 then
                    r0 = err.ERR_IO
                    goto .done
                end
                t1 = mem64[t0 + drv.DrvBlkResp.seq]
                if t1 ~= seq_s then
                    r0 = err.ERR_IO
                    goto .done
                end

                r0:32 = mem32[t0 + drv.DrvBlkResp.status]
                movi @t1, 0x80000000
                if r0 >=u t1 then
                    movi @t1, 0xffffffff00000000
                    r0 |= t1
                end
                if r0 ~= err.OK then
                    goto .done
                end

                if op_s == drv.DRV_BLK_OP_READ then
                    t1:32 = mem32[t0 + drv.DrvBlkResp.out_bytes]
                    if t1:32 ~= devt.BLOCK_SECTOR_BYTES then
                        r0 = err.ERR_IO
                        goto .done
                    end
                    if rlen_s <u (drv.DrvBlkResp.SIZE + devt.BLOCK_SECTOR_BYTES) then
                        r0 = err.ERR_IO
                        goto .done
                    end
                    a0 := data_s
                    addr @a1, blk_resp_buf
                    a1 += drv.DrvBlkResp.SIZE
                    a2 = devt.BLOCK_SECTOR_BYTES
                    invoke mem.copy
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // blk_chan_bind_and_query_info() -> (ret0=total_gfs_blocks, ret1=err)
    // Binds H_BLOCK_DEV to blk_chan_port_h, sends DRV_BLK_OP_INFO, validates capacity,
    // and populates blk_cap_sectors, device_total_bytes, device_block_bytes, device_block_shift.
    align 4
    blk_chan_bind_and_query_info:
        do
            let err_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, align 16
                invoke blk_chan_bind_rx
                if r0 ~= err.OK then
                    r1 := r0
                    r0 = 0
                    goto .done
                end

                a0 = drv.DRV_BLK_OP_INFO
                a1 = 0
                a2 = 0
                invoke blk_chan_rpc
                if r0 ~= err.OK then
                    err_s := r0
                    invoke blk_chan_unbind
                    r1 := err_s
                    r0 = 0
                    goto .done
                end

                addr @t0, blk_resp_buf
                t1 = mem64[t0 + drv.DrvBlkResp.cap_sectors]
                if t1 == 0 then
                    invoke blk_chan_unbind
                    r0 = 0
                    r1 = err.ERR_RANGE
                    goto .done
                end
                a0 := t1
                a0 >>= (64 - BLK_SECTOR_SHIFT)
                if a0 ~= 0 then
                    invoke blk_chan_unbind
                    r0 = 0
                    r1 = err.ERR_RANGE
                    goto .done
                end

                addr @a0, blk_cap_sectors
                mem64[a0] = t1
                t1 <<= BLK_SECTOR_SHIFT                 // total_bytes = cap_sectors * 512
                addr @a0, device_total_bytes
                mem64[a0] = t1
                a0 = devt.BLOCK_SECTOR_BYTES
                addr @a1, device_block_bytes
                mem64[a1] = a0
                a0 = BLK_SECTOR_SHIFT
                addr @a1, device_block_shift
                mem64[a1] = a0

                t1 >>= DEFAULT_BLOCK_SHIFT
                if t1 <u 6 then
                    invoke blk_chan_unbind
                    r0 = 0
                    r1 = err.ERR_RANGE
                    goto .done
                end
                r0 := t1
                r1 = err.OK
            .done:
            end
            ret
        end

    // gfs_block_to_sector_shift() -> ret0=shift (3 for 4096B, 4 for 8192B, etc.)
    align 4
    gfs_block_to_sector_shift:
        do
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            r0 = DEFAULT_BLOCK_SHIFT - BLK_SECTOR_SHIFT
            addr @t0, server_state
            t0:32 = mem32[t0 + srv.StorageServer.volume + volume.VolumeState.superblock + format.Superblock.block_bytes]
            movi @t1, DEFAULT_BLOCK_BYTES
            if t0 <u t1 then
                ret
            end
            movi @t1, 65536
            if t0 >u t1 then
                ret
            end
            t1 := t0
            t1 -= 1
            t1 &= t0
            if t1 ~= 0 then
                ret
            end
            r0 = 0
            t1 = devt.BLOCK_SECTOR_BYTES
            while t1 <u t0 do
                t1 <<= 1
                r0 += 1
            end
            ret
        end

    // ========================================================================
    // BlockVolume DMA StorageBackend Callbacks (SYS_PORT_SUBMIT_BATCH + SYS_PORT_WAIT)
    // ========================================================================

    // wait_block_io_completion() -> ret0=i32 status (OK or canonical negative error)
    align 4
    wait_block_io_completion:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
            .wait_again:
                a0 = sc.SYS_PORT_WAIT
                addr @t0, service_port_h
                a1 = mem64[t0]
                addr @a2, port_event_buf
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                addr @t0, port_event_buf
                a0 = mem64[t0 + ipc.PortEvent.user_key]
                if a0 == KEY_BLOCK_IO then
                    r0:32 = mem32[t0 + ipc.PortEvent.status]
                    movi @t1, 0x80000000
                    if r0 >=u t1 then
                        movi @t1, 0xffffffff00000000
                        r0 |= t1
                    end
                    goto .done
                end
                // Save client readiness event for the main loop (never dropped!)
                addr @a0, port_event_buf
                invoke push_pending_event
                goto .wait_again
            .done:
            end
            ret
        end

    // blk_read_blocks(arg0=ctx, arg1=block_address, arg2=block_count, arg3=destination) -> ret0=i32
    align 4
    blk_read_blocks:
        do
            let cur_blk @ abi.s0, rem_blks @ abi.s1, dst_ptr @ abi.s2, chunk_bytes @ abi.s3, chunk_blks @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a2 == 0 then
                r0 = err.OK
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cur_blk := a1
                rem_blks := a2
                dst_ptr := a3

                addr @t0, blk_is_channel
                t0 = mem64[t0]
                if t0 ~= 0 then
                    invoke gfs_block_to_sector_shift
                    chunk_blks := r0
                    while chunk_blks ~= 0 do
                        t0 := cur_blk
                        t0 >>= 63
                        if t0 ~= 0 then
                            r0 = err.ERR_RANGE
                            goto .done
                        end
                        cur_blk <<= 1
                        t0 := rem_blks
                        t0 >>= 63
                        if t0 ~= 0 then
                            r0 = err.ERR_RANGE
                            goto .done
                        end
                        rem_blks <<= 1
                        chunk_blks -= 1
                    end
                    t0 := cur_blk
                    t0 += rem_blks
                    if t0 <u cur_blk then
                        r0 = err.ERR_RANGE
                        goto .done
                    end
                    addr @t1, blk_cap_sectors
                    t1 = mem64[t1]
                    if t0 >u t1 then
                        r0 = err.ERR_RANGE
                        goto .done
                    end
                    while rem_blks ~= 0 do
                        a0 = drv.DRV_BLK_OP_READ
                        a1 := cur_blk
                        a2 := dst_ptr
                        invoke blk_chan_rpc
                        if r0 ~= err.OK then
                            goto .done
                        end
                        cur_blk += 1
                        rem_blks -= 1
                        dst_ptr += devt.BLOCK_SECTOR_BYTES
                    end
                    r0 = err.OK
                    goto .done
                end

                while rem_blks ~= 0 do
                    // Compute chunk_blks = min(rem_blks, IO_BOUNCE_BYTES >> DEFAULT_BLOCK_SHIFT)
                    movi @chunk_blks, IO_BOUNCE_BYTES >> DEFAULT_BLOCK_SHIFT
                    if rem_blks <u chunk_blks then
                        chunk_blks := rem_blks
                    end
                    chunk_bytes := chunk_blks
                    chunk_bytes <<= DEFAULT_BLOCK_SHIFT

                    // Build IoSubmitEntry (IO_OP_READ)
                    addr @t0, io_submit_buf
                    t1 = KEY_BLOCK_IO
                    mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                    movi @t1, H_BLOCK_DEV
                    mem64[t0 + ipc.IoSubmitEntry.target] = t1
                    addr @t1, io_bounce_dma_h
                    t1 = mem64[t1]
                    mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                    t1 = ipc.IO_OP_READ
                    mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                    t1 = 0
                    mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                    mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                    a0 := cur_blk
                    a0 <<= DEFAULT_BLOCK_SHIFT
                    mem64[t0 + ipc.IoSubmitEntry.target_off] = a0
                    t1 = 0
                    mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                    mem64[t0 + ipc.IoSubmitEntry.len] = chunk_bytes
                    mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                    a0 = sc.SYS_PORT_SUBMIT_BATCH
                    addr @t1, service_port_h
                    a1 = mem64[t1]
                    addr @a2, io_submit_buf
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end

                    invoke wait_block_io_completion
                    if r0 ~= err.OK then
                        goto .done
                    end

                    a0 = sc.SYS_DMABUF_SYNC
                    addr @t1, io_bounce_dma_h
                    a1 = mem64[t1]
                    a2 = 0
                    a3 := chunk_bytes
                    a4 = devt.DMA_SYNC_FOR_CPU
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end

                    a0 := dst_ptr
                    addr @t1, io_bounce_va
                    a1 = mem64[t1]
                    a2 := chunk_bytes
                    invoke mem.copy

                    cur_blk += chunk_blks
                    rem_blks -= chunk_blks
                    dst_ptr += chunk_bytes
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // blk_write_blocks(arg0=ctx, arg1=block_address, arg2=block_count, arg3=source, arg4=flags) -> ret0=i32
    align 4
    blk_write_blocks:
        do
            let cur_blk @ abi.s0, rem_blks @ abi.s1, src_ptr @ abi.s2, chunk_bytes @ abi.s3, chunk_blks @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a2 == 0 then
                r0 = err.OK
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(wflags: u64), align 16
                cur_blk := a1
                rem_blks := a2
                src_ptr := a3
                mem64[stack + frame.wflags] = a4

                addr @t0, blk_is_channel
                t0 = mem64[t0]
                if t0 ~= 0 then
                    invoke gfs_block_to_sector_shift
                    chunk_blks := r0
                    while chunk_blks ~= 0 do
                        t0 := cur_blk
                        t0 >>= 63
                        if t0 ~= 0 then
                            r0 = err.ERR_RANGE
                            goto .done
                        end
                        cur_blk <<= 1
                        t0 := rem_blks
                        t0 >>= 63
                        if t0 ~= 0 then
                            r0 = err.ERR_RANGE
                            goto .done
                        end
                        rem_blks <<= 1
                        chunk_blks -= 1
                    end
                    t0 := cur_blk
                    t0 += rem_blks
                    if t0 <u cur_blk then
                        r0 = err.ERR_RANGE
                        goto .done
                    end
                    addr @t1, blk_cap_sectors
                    t1 = mem64[t1]
                    if t0 >u t1 then
                        r0 = err.ERR_RANGE
                        goto .done
                    end
                    while rem_blks ~= 0 do
                        a0 = drv.DRV_BLK_OP_WRITE
                        a1 := cur_blk
                        a2 := src_ptr
                        invoke blk_chan_rpc
                        if r0 ~= err.OK then
                            goto .done
                        end
                        cur_blk += 1
                        rem_blks -= 1
                        src_ptr += devt.BLOCK_SECTOR_BYTES
                    end
                    t0 = mem64[stack + frame.wflags]
                    t0 &= storage_io.WRITE_FLAG_FORCE_MEDIA
                    if t0 ~= 0 then
                        a0 = drv.DRV_BLK_OP_FLUSH
                        a1 = 0
                        a2 = 0
                        invoke blk_chan_rpc
                        goto .done
                    end
                    r0 = err.OK
                    goto .done
                end

                while rem_blks ~= 0 do
                    movi @chunk_blks, IO_BOUNCE_BYTES >> DEFAULT_BLOCK_SHIFT
                    if rem_blks <u chunk_blks then
                        chunk_blks := rem_blks
                    end
                    chunk_bytes := chunk_blks
                    chunk_bytes <<= DEFAULT_BLOCK_SHIFT

                    addr @t1, io_bounce_va
                    a0 = mem64[t1]
                    a1 := src_ptr
                    a2 := chunk_bytes
                    invoke mem.copy

                    a0 = sc.SYS_DMABUF_SYNC
                    addr @t1, io_bounce_dma_h
                    a1 = mem64[t1]
                    a2 = 0
                    a3 := chunk_bytes
                    a4 = devt.DMA_SYNC_FOR_DEV
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end

                    addr @t0, io_submit_buf
                    t1 = KEY_BLOCK_IO
                    mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                    movi @t1, H_BLOCK_DEV
                    mem64[t0 + ipc.IoSubmitEntry.target] = t1
                    addr @t1, io_bounce_dma_h
                    t1 = mem64[t1]
                    mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                    t1 = ipc.IO_OP_WRITE
                    mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                    a0 = mem64[stack + frame.wflags]
                    a0 &= storage_io.WRITE_FLAG_FORCE_MEDIA
                    if a0 ~= 0 then
                        t1 = devt.BLOCK_F_FUA
                    else
                        t1 = 0
                    end
                    mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                    t1 = 0
                    mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                    a0 := cur_blk
                    a0 <<= DEFAULT_BLOCK_SHIFT
                    mem64[t0 + ipc.IoSubmitEntry.target_off] = a0
                    t1 = 0
                    mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                    mem64[t0 + ipc.IoSubmitEntry.len] = chunk_bytes
                    mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                    a0 = sc.SYS_PORT_SUBMIT_BATCH
                    addr @t1, service_port_h
                    a1 = mem64[t1]
                    addr @a2, io_submit_buf
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end

                    invoke wait_block_io_completion
                    if r0 ~= err.OK then
                        goto .done
                    end

                    cur_blk += chunk_blks
                    rem_blks -= chunk_blks
                    src_ptr += chunk_bytes
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // blk_flush_media(arg0=ctx) -> ret0=i32
    align 4
    blk_flush_media:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
                addr @t0, blk_is_channel
                t0 = mem64[t0]
                if t0 ~= 0 then
                    a0 = drv.DRV_BLK_OP_FLUSH
                    a1 = 0
                    a2 = 0
                    invoke blk_chan_rpc
                    goto .done
                end

                addr @t0, io_submit_buf
                t1 = KEY_BLOCK_IO
                mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                movi @t1, H_BLOCK_DEV
                mem64[t0 + ipc.IoSubmitEntry.target] = t1
                t1 = 0
                mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                t1 = ipc.IO_OP_FLUSH
                mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                t1 = 0
                mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                mem64[t0 + ipc.IoSubmitEntry.target_off] = t1
                mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                mem64[t0 + ipc.IoSubmitEntry.len] = t1
                mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                a0 = sc.SYS_PORT_SUBMIT_BATCH
                addr @t1, service_port_h
                a1 = mem64[t1]
                addr @a2, io_submit_buf
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                invoke wait_block_io_completion
            .done:
            end
            ret
        end

    // blk_discard_blocks(arg0=ctx, arg1=block_address, arg2=block_count) -> ret0=i32
    align 4
    blk_discard_blocks:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a2 == 0 then
                r0 = err.OK
                ret
            end
            addr @t0, blk_is_channel
            t0 = mem64[t0]
            if t0 ~= 0 then
                r0 = format.STATUS_OK
                ret
            end

            frame save abi.lr, align 16
                a1 <<= DEFAULT_BLOCK_SHIFT              // target_off in bytes
                a2 <<= DEFAULT_BLOCK_SHIFT              // len in bytes

                addr @t0, io_submit_buf
                t1 = KEY_BLOCK_IO
                mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                movi @t1, H_BLOCK_DEV
                mem64[t0 + ipc.IoSubmitEntry.target] = t1
                t1 = 0
                mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                t1 = ipc.IO_OP_DISCARD
                mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                t1 = 0
                mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                mem64[t0 + ipc.IoSubmitEntry.target_off] = a1
                mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                mem64[t0 + ipc.IoSubmitEntry.len] = a2
                mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                a0 = sc.SYS_PORT_SUBMIT_BATCH
                addr @t1, service_port_h
                a1 = mem64[t1]
                addr @a2, io_submit_buf
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                invoke wait_block_io_completion
            .done:
            end
            ret
        end

    // blk_now_nanoseconds(arg0=ctx) -> ret0=i64 monotonic nanoseconds
    align 4
    blk_now_nanoseconds:
        do
            frame save abi.lr, align 16
                invoke usys.u_clock_monotonic
            end
            ret
        end

    // ========================================================================
    // Session Teardown & Kernel Handle Helpers
    // ========================================================================

    // teardown_session(arg0=session_id) — unmaps all registered slabs, closes VmObjs,
    // calls storage_server.close_session (auto-aborting active tx!), and closes channel handle.
    align 4
    teardown_session:
        do
            let sid @ abi.s0, ch_h @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, align 16
                sid := a0

                addr @a0, server_state
                a1 := sid
                invoke srv.get_session_channel
                ch_h := r0

                // Pop and unmap/close every registered slab VmObj owned by this session
            .slab_pop_loop:
                addr @a0, server_state
                a1 := sid
                addr @a2, slab_tmp
                invoke srv.pop_session_slab
                if r0 ~= format.STATUS_OK then
                    goto .slab_pop_done
                end
                addr @t0, slab_tmp
                a2 = mem64[t0 + srv.SlabEntry.mapped_ptr]
                if a2 ~= 0 then
                    a0 = mem64[t0 + srv.SlabEntry.byte_length]
                    invoke align_up_page
                    a3 := r0
                    addr @t0, slab_tmp
                    a2 = mem64[t0 + srv.SlabEntry.mapped_ptr]
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, slab_tmp
                a1 = mem64[t0 + srv.SlabEntry.vmo_handle]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                goto .slab_pop_loop
            .slab_pop_done:

                addr @a0, server_state
                a1 := sid
                invoke srv.close_session

                if ch_h ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := ch_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            end
            ret
        end

    // patch_reply_error(arg0=err_code) — rewrites tx_frame_buf MessageHeader status & zeros payload
    align 4
    patch_reply_error:
        do
            let code @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            addr @t0, tx_frame_buf
            mem32[t0 + protocol.MessageHeader.status] = code:32
            t1 = 0
            mem32[t0 + protocol.MessageHeader.payload_bytes] = t1:32
            addr @t0, request_ctx
            t1 = protocol.MessageHeader.SIZE
            mem32[t0 + srv.RequestContext.out_reply_bytes] = t1:32
            ret
        end

    // handle_session_event(arg0=session_id, arg1=ready_signals) -> ret0=1 if shutdown requested, else 0
    align 4
    handle_session_event:
        do
            let sid @ abi.s0, ch_h @ abi.s1, sigs @ abi.s2, in_hnd @ abi.s3, out_vmo @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(map_va: u64, map_len: u64, bytes_rd: u64, shutdown_req: u64), align 16
                sid := a0
                sigs := a1
                t0 = 0
                mem64[stack + frame.shutdown_req] = t0

                addr @a0, server_state
                a1 := sid
                invoke srv.get_session_channel
                ch_h := r0
                if ch_h == 0 then
                    r0 = 0
                    goto .done
                end

                // Drain all queued messages on this client ChannelEnd until ERR_AGAIN or ERR_PEER_CLOSED
            .recv_loop:
                addr @t0, chan_desc_buf
                addr @t1, rx_frame_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr @t1, rx_handles_buf
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = ipc.CHAN_MAX_MSG_HANDLES
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                a1 := ch_h
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5

                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    t0 := sigs
                    t0 &= ipc.SIG_PEER_CLOSED
                    if t0 ~= 0 then
                        a0 := sid
                        invoke teardown_session
                    end
                    goto .finish
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    a0 := sid
                    invoke teardown_session
                    goto .finish
                end
                if r1 ~= err.OK then
                    goto .finish
                end

                // Unpack ret0 = msg_bytes | (handle_count << 32)
                t0 := r0
                movi @t1, 0xffffffff
                t0 &= t1                                // msg_bytes
                t1 := r0
                t1 >>= 32                               // handle_count

                in_hnd = 0
                if t1 ~= 0 then
                    addr @a0, rx_handles_buf
                    in_hnd = mem64[a0]
                    // Close any unexpected extra moved handles (index 1..handle_count-1)
                    a2 = 1
                    while a2 <u t1 do
                        mem64[stack + frame.map_len] = t0
                        mem64[stack + frame.map_va] = t1
                        mem64[stack + frame.bytes_rd] = a2
                        addr @a0, rx_handles_buf
                        a1 := a2
                        a1 <<= 3
                        a0 += a1
                        a1 = mem64[a0]
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        t0 = mem64[stack + frame.map_len]
                        t1 = mem64[stack + frame.map_va]
                        a2 = mem64[stack + frame.bytes_rd]
                        a2 += 1
                    end
                end

                // Populate RequestContext and dispatch into storage_server.handle_request
                addr @a0, request_ctx
                mem64[a0 + srv.RequestContext.session_id] = sid
                addr @t1, rx_frame_buf
                mem64[a0 + srv.RequestContext.request_buffer] = t1
                mem32[a0 + srv.RequestContext.request_bytes] = t0:32
                t1 = 0
                mem32[a0 + srv.RequestContext.reserved0] = t1:32
                mem64[a0 + srv.RequestContext.incoming_handle] = in_hnd
                addr @t1, tx_frame_buf
                mem64[a0 + srv.RequestContext.reply_buffer] = t1
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[a0 + srv.RequestContext.reply_capacity] = t1:32
                t1 = 0
                mem32[a0 + srv.RequestContext.out_reply_bytes] = t1:32

                addr @a0, server_state
                addr @a1, request_ctx
                addr @a2, dispatch_action
                invoke srv.handle_request

                // Execute any kernel handle action requested by storage_server
                out_vmo = 0
                addr @t0, dispatch_action
                t1:32 = mem32[t0 + srv.DispatchAction.flags]

                // Action 1: ACTION_DERIVE_CHANNEL -> verify OBJ_CHANNEL_END & bind derived ChannelEnd to service_port_h
                a0 := t1
                a0 &= srv.ACTION_DERIVE_CHANNEL
                if a0 ~= 0 then
                    in_hnd = 0                          // ownership moved into derived session
                    addr @t0, dispatch_action
                    a1 = mem64[t0 + srv.DispatchAction.derived_channel_handle]
                    a0 = sc.SYS_HANDLE_INSPECT
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        mem64[stack + frame.bytes_rd] = r1
                        addr @t0, dispatch_action
                        a0 = mem64[t0 + srv.DispatchAction.derived_session_id]
                        invoke teardown_session
                        a0 = mem64[stack + frame.bytes_rd]
                        invoke patch_reply_error
                        goto .actions_done
                    end
                    t0 := r0
                    movi @t1, 0xffff
                    t0 &= t1
                    if t0 ~= typ.OBJ_CHANNEL_END then
                        addr @t0, dispatch_action
                        a0 = mem64[t0 + srv.DispatchAction.derived_session_id]
                        invoke teardown_session
                        a0 = err.ERR_INVAL
                        invoke patch_reply_error
                        goto .actions_done
                    end

                    addr @t0, dispatch_action
                    a2 = mem64[t0 + srv.DispatchAction.derived_channel_handle]
                    a4 = mem64[t0 + srv.DispatchAction.derived_session_id]
                    movi @t1, KEY_SESSION_BASE
                    a4 += t1

                    a0 = sc.SYS_PORT_BIND
                    addr @t1, service_port_h
                    a1 = mem64[t1]
                    a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        // Roll back derived session and close handle
                        mem64[stack + frame.bytes_rd] = r1
                        addr @t0, dispatch_action
                        a0 = mem64[t0 + srv.DispatchAction.derived_session_id]
                        invoke teardown_session
                        a0 = mem64[stack + frame.bytes_rd]
                        invoke patch_reply_error
                    end
                    goto .actions_done
                end

                // Action 2: ACTION_REGISTER_SLAB -> map incoming VmObj into H_SELF_SPACE
                a0 := t1
                a0 &= srv.ACTION_REGISTER_SLAB
                if a0 ~= 0 then
                    in_hnd = 0                          // ownership taken here (either attached or closed on error)
                    addr @t0, dispatch_action
                    a0 = mem64[t0 + srv.DispatchAction.byte_count]
                    invoke align_up_page
                    mem64[stack + frame.map_len] = r0

                    // Try RW mapping first; if VmObj is RO, fall back to RO mapping
                    addr @t0, dispatch_action
                    a2 = mem64[t0 + srv.DispatchAction.slab_vmo_handle]
                    movi @a0, H_SELF_SPACE
                    a1 = 0
                    a3 = 0
                    a4 = mem64[stack + frame.map_len]
                    a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                    invoke usys.u_sys_vm_map
                    movi @t0, err.ERR_ACCESS
                    if r1 == t0 then
                        addr @t0, dispatch_action
                        a2 = mem64[t0 + srv.DispatchAction.slab_vmo_handle]
                        movi @a0, H_SELF_SPACE
                        a1 = 0
                        a3 = 0
                        a4 = mem64[stack + frame.map_len]
                        a5 = mm.VM_PROT_READ
                        invoke usys.u_sys_vm_map
                    end
                    if r1 ~= err.OK then
                        mem64[stack + frame.bytes_rd] = r1
                        addr @a0, server_state
                        a1 := sid
                        addr @t0, dispatch_action
                        a2:32 = mem32[t0 + srv.DispatchAction.slab_id]
                        invoke srv.remove_slab_entry
                        addr @t0, dispatch_action
                        a1 = mem64[t0 + srv.DispatchAction.slab_vmo_handle]
                        if a1 ~= 0 then
                            a0 = sc.SYS_HANDLE_CLOSE
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                        a0 = mem64[stack + frame.bytes_rd]
                        invoke patch_reply_error
                        goto .actions_done
                    end

                    // Attach mapped_va to session slab table
                    a3 := r0
                    addr @a0, server_state
                    a1 := sid
                    addr @t0, dispatch_action
                    a2:32 = mem32[t0 + srv.DispatchAction.slab_id]
                    a4 = mem64[t0 + srv.DispatchAction.byte_count]
                    invoke srv.attach_slab_mapping
                    goto .actions_done
                end

                // Action 3: ACTION_UNREGISTER_SLAB -> unmap & close slab VmObj
                a0 := t1
                a0 &= srv.ACTION_UNREGISTER_SLAB
                if a0 ~= 0 then
                    addr @t0, dispatch_action
                    a2 = mem64[t0 + srv.DispatchAction.mapped_ptr]
                    if a2 ~= 0 then
                        a0 = mem64[t0 + srv.DispatchAction.byte_count]
                        invoke align_up_page
                        a3 := r0
                        addr @t0, dispatch_action
                        a2 = mem64[t0 + srv.DispatchAction.mapped_ptr]
                        a0 = sc.SYS_VM_UNMAP
                        movi @a1, H_SELF_SPACE
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    addr @t0, dispatch_action
                    a1 = mem64[t0 + srv.DispatchAction.slab_vmo_handle]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .actions_done
                end

                // Action 4: ACTION_MAP_AS_MEMORY_VMO -> create VmObj, read file, unmap RW, seal RO, move!
                a0 := t1
                a0 &= srv.ACTION_MAP_AS_MEMORY_VMO
                if a0 ~= 0 then
                    addr @t0, dispatch_action
                    a0 = mem64[t0 + srv.DispatchAction.byte_count]
                    invoke align_up_page
                    mem64[stack + frame.map_len] = r0

                    a2 := r0
                    a0 = sc.SYS_VMOBJ_CREATE
                    movi @a1, H_SELF_JOB
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        a0 := r1
                        invoke patch_reply_error
                        goto .actions_done
                    end
                    out_vmo := r0

                    movi @a0, H_SELF_SPACE
                    a1 = 0
                    a2 := out_vmo
                    a3 = 0
                    a4 = mem64[stack + frame.map_len]
                    a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        mem64[stack + frame.bytes_rd] = r1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := out_vmo
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        out_vmo = 0
                        a0 = mem64[stack + frame.bytes_rd]
                        invoke patch_reply_error
                        goto .actions_done
                    end
                    mem64[stack + frame.map_va] = r0

                    // Populate VmObj directly from GFS file (zero-padded to page boundary by PMM!)
                    addr @t0, dispatch_action
                    a4 = mem64[t0 + srv.DispatchAction.byte_count]
                    if a4 ~= 0 then
                        addr @a0, server_state          // &server.volume (offset 0 inside StorageServer)
                        a1 = mem64[t0 + srv.DispatchAction.target_object_id]
                        a2 = 0
                        a3 = mem64[stack + frame.map_va]
                        addr_stack @a5, frame.bytes_rd
                        invoke volume.read_file
                        if r0 ~= format.STATUS_OK then
                            mem64[stack + frame.bytes_rd] = r0
                            a0 = sc.SYS_VM_UNMAP
                            movi @a1, H_SELF_SPACE
                            a2 = mem64[stack + frame.map_va]
                            a3 = mem64[stack + frame.map_len]
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                            a0 = sc.SYS_HANDLE_CLOSE
                            a1 := out_vmo
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                            out_vmo = 0
                            a0 = mem64[stack + frame.bytes_rd]
                            invoke patch_reply_error
                            goto .actions_done
                        end
                    end

                    // Unmap RW BEFORE sealing read-only (kernel requires write_maps == 0!)
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 = mem64[stack + frame.map_va]
                    a3 = mem64[stack + frame.map_len]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    a0 = sc.SYS_VMOBJ_SEAL_EXEC
                    a1 := out_vmo
                    a2 = mm.VMO_SEAL_FLAG_READ_ONLY
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        mem64[stack + frame.bytes_rd] = r1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := out_vmo
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        out_vmo = 0
                        a0 = mem64[stack + frame.bytes_rd]
                        invoke patch_reply_error
                        goto .actions_done
                    end
                    goto .actions_done
                end

                // Action 5: ACTION_SHUTDOWN -> exit loop cleanly after sending reply
                a0 := t1
                a0 &= srv.ACTION_SHUTDOWN
                if a0 ~= 0 then
                    t0 = 1
                    mem64[stack + frame.shutdown_req] = t0
                end

            .actions_done:
                // Close any unconsumed incoming handle (zero handle leaks!)
                if in_hnd ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := in_hnd
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    in_hnd = 0
                end

                // Send reply over client ChannelEnd (moving attenuated RO VmObj if out_vmo != 0)
                addr @t0, chan_desc_buf
                addr @t1, tx_frame_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr @a0, request_ctx
                a1:32 = mem32[a0 + srv.RequestContext.out_reply_bytes]
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = a1:32
                if out_vmo ~= 0 then
                    addr @a0, tx_grant_buf
                    mem64[a0 + st.HandleGrant.src_handle] = out_vmo
                    t1 = 0
                    mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                    movi @t1, MAP_AS_MEMORY_RO_RIGHTS
                    mem32[a0 + st.HandleGrant.rights_mask] = t1:32
                    t1 = st.GRANT_MOVE
                    mem32[a0 + st.HandleGrant.flags] = t1:32
                    t1 = 0
                    mem32[a0 + st.HandleGrant.pad] = t1:32
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                    t1 = 1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                else
                    t1 = 0
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                end
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := ch_h
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    // If send failed, GRANT_MOVE did not consume out_vmo -> close cleanly!
                    if out_vmo ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := out_vmo
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end

                t0 = mem64[stack + frame.shutdown_req]
                if t0 ~= 0 then
                    goto .finish
                end
                goto .recv_loop

            .finish:
                r0 = mem64[stack + frame.shutdown_req]
            .done:
            end
            ret
        end

    // ========================================================================
    // Live Handover Support (H_STORAGE_HANDOVER Slot 31, Handover v1)
    // ========================================================================

    // close_handle_array(arg0=arr_ptr, arg1=start_idx, arg2=count)
    align 4
    close_handle_array:
        do
            let arr @ abi.s0, idx @ abi.s1, cnt @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                arr := a0
                idx := a1
                cnt := a2
                while idx <u cnt do
                    t0 := idx
                    t0 <<= 3
                    t0 += arr
                    a1 = mem64[t0]
                    if a1 ~= 0 then
                        t1 = 0
                        mem64[t0] = t1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    idx += 1
                end
            end
            ret
        end

    // clear_pending_events() — discards queued client PortEvents prior to quiesce/rebind
    align 4
    clear_pending_events:
        do
            let t0 @ abi.t0, t1 @ abi.t1
            t1 = 0
            addr @t0, pending_events_head
            mem64[t0] = t1
            addr @t0, pending_events_tail
            mem64[t0] = t1
            ret
        end

    // compute_initial_session_rights(arg0=blk_rights)
    align 4
    compute_initial_session_rights:
        do
            let blk_r @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            t0 := blk_r
            t0 &= typ.RIGHT_WRITE
            addr @t1, server_state
            blk_r:32 = mem32[t1 + srv.StorageServer.volume + volume.VolumeState.read_only]
            if t0 ~= 0 then
                if blk_r:32 == 0 then
                    movi @t1, srv.DEFAULT_ROOT_RIGHTS_RW
                    goto .store
                end
            end
            movi @t1, srv.DEFAULT_ROOT_RIGHTS_RO
        .store:
            addr @t0, initial_session_rights
            mem32[t0] = t1:32
            ret
        end

    // validate_handover_ctrl_msg(arg0=buf, arg1=msg_bytes) -> ret0=err.OK or negative err
    align 4
    validate_handover_ctrl_msg:
        do
            let buf @ abi.arg0, mlen @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if mlen ~= handover.HandoverControlMsg.SIZE then
                r0 = err.ERR_INVAL
                ret
            end
            t0:32 = mem32[buf + handover.HandoverControlMsg.magic]
            movi @t1:32, handover.HANDOVER_MAGIC
            if t0:32 ~= t1:32 then
                r0 = err.ERR_INVAL
                ret
            end
            t0 = mem16[buf + handover.HandoverControlMsg.ver_major]
            if t0 ~= handover.HANDOVER_VER_MAJOR then
                r0 = err.ERR_UNSUPPORTED
                ret
            end
            r0 = err.OK
            ret
        end

    // recv_handover_msg() -> (ret0=msg_bytes|(handle_count<<32), ret1=err)
    align 4
    recv_handover_msg:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, handover_ctl_h
            a1 = mem64[t0]
            if a1 == 0 then
                r0 = 0
                r1 = err.ERR_BAD_HANDLE
                ret
            end

            frame save abi.lr, align 16
                addr @t0, chan_desc_buf
                addr @t1, rx_frame_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr @t1, rx_handles_buf
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = ipc.CHAN_MAX_MSG_HANDLES
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                addr @t1, handover_ctl_h
                a1 = mem64[t1]
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // send_handover_reply(arg0=op, arg1=epoch, arg2=aux, arg3=vmo_h) -> ret0=err
    // Always consumes vmo_h (moved on success via GRANT_MOVE, closed on error).
    align 4
    send_handover_reply:
        do
            let vmo_h @ abi.s0, send_err @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, align 16
                vmo_h := a3

                addr @t0, handover_ctl_h
                t0 = mem64[t0]
                if t0 == 0 then
                    if vmo_h ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := vmo_h
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    r0 = err.ERR_BAD_HANDLE
                    goto .done
                end

                addr @t0, ho_tx_buf
                movi @t1:32, handover.HANDOVER_MAGIC
                mem32[t0 + handover.HandoverControlMsg.magic] = t1:32
                t1 = handover.HANDOVER_VER_MAJOR
                mem16[t0 + handover.HandoverControlMsg.ver_major] = t1
                t1 = handover.HANDOVER_VER_MINOR
                mem16[t0 + handover.HandoverControlMsg.ver_minor] = t1
                mem32[t0 + handover.HandoverControlMsg.op] = a0:32
                t1 = 0
                mem32[t0 + handover.HandoverControlMsg.flags] = t1:32
                mem64[t0 + handover.HandoverControlMsg.epoch] = a1
                mem64[t0 + handover.HandoverControlMsg.aux] = a2

                addr @t0, chan_desc_buf
                addr @t1, ho_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = handover.HandoverControlMsg.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                if vmo_h ~= 0 then
                    addr @a0, tx_grant_buf
                    mem64[a0 + st.HandleGrant.src_handle] = vmo_h
                    t1 = 0
                    mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                    movi @t1, MAP_AS_MEMORY_RO_RIGHTS
                    mem32[a0 + st.HandleGrant.rights_mask] = t1:32
                    t1 = st.GRANT_MOVE
                    mem32[a0 + st.HandleGrant.flags] = t1:32
                    t1 = 0
                    mem32[a0 + st.HandleGrant.pad] = t1:32
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                    t1 = 1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                else
                    t1 = 0
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                end
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                addr @t1, handover_ctl_h
                a1 = mem64[t1]
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                send_err := r1
                if send_err ~= err.OK then
                    if vmo_h ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := vmo_h
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end
                r0 := send_err
            .done:
            end
            ret
        end

    // unbind_all_sessions() — unbinds every active client session channel (4..30 + derived)
    align 4
    unbind_all_sessions:
        do
            let ord @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, locals(sid: u64, ch_h: u64), align 16
                ord = 0
            .loop:
                addr @a0, server_state
                a1 := ord
                addr_stack @a2, frame.sid
                addr_stack @a3, frame.ch_h
                invoke srv.get_active_session_at
                if r0 ~= format.STATUS_OK then
                    goto .done
                end
                a2 = mem64[stack + frame.ch_h]
                if a2 ~= 0 then
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, service_port_h
                    a1 = mem64[t0]
                    a3 = 0                              // PORT_BIND_UNBIND requires signals == 0
                    a4 = 0
                    a5 = ipc.PORT_BIND_UNBIND
                    invoke usys.u_syscall5
                end
                ord += 1
                goto .loop
            .done:
            end
            ret
        end

    // rebind_all_sessions() — re-binds every active client session channel (4..30 + derived)
    align 4
    rebind_all_sessions:
        do
            let ord @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, locals(sid: u64, ch_h: u64), align 16
                ord = 0
            .loop:
                addr @a0, server_state
                a1 := ord
                addr_stack @a2, frame.sid
                addr_stack @a3, frame.ch_h
                invoke srv.get_active_session_at
                if r0 ~= format.STATUS_OK then
                    goto .done
                end
                a2 = mem64[stack + frame.ch_h]
                if a2 ~= 0 then
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, service_port_h
                    a1 = mem64[t0]
                    a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                    a4 = mem64[stack + frame.sid]
                    movi @t0, KEY_SESSION_BASE
                    a4 += t0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                ord += 1
                goto .loop
            .done:
            end
            ret
        end

    // execute_handover_prepare(arg0=req_epoch)
    // Quiesces client channels, flushes GeodeFS checkpoint, exports sealed RO HandoverBlob,
    // sends HO_OP_CHECKPOINT_OK, and waits for HO_OP_RESUME_LOCAL or HO_OP_RETIRE / peer close.
    align 4
    execute_handover_prepare:
        do
            let req_ep @ abi.s0, blob_vmo @ abi.s1, blob_va @ abi.s2, vmo_len @ abi.s3, total_len @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(sess_cnt: u64, out_cnt: u64, fail_err: u64), align 16
                req_ep := a0
                blob_vmo = 0
                blob_va = 0
                vmo_len = 0
                total_len = 0

                // 1. Unbind every active client session channel (4..30 + derived) & drop stale queued client events
                invoke unbind_all_sessions
                invoke clear_pending_events

                // 2. Flush crash-durable GeodeFS checkpoint barrier (keeps volume mounted for HO_OP_RESUME_LOCAL!)
                addr @a0, server_state
                invoke srv.flush_for_handover
                if r0 ~= format.STATUS_OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .prep_fail
                end

                // 3. Query active session count & size HandoverBlob VmObj
                addr @a0, server_state
                a1 = 0
                a2 = 0
                addr_stack @a3, frame.sess_cnt
                invoke srv.export_handover_sessions
                if r0 ~= format.STATUS_OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .prep_fail
                end

                t0 = mem64[stack + frame.sess_cnt]
                movi @t1, (HANDOVER_MAX_BLOB_BYTES - handover.HandoverBlobHeader.SIZE) >> 9
                if t0 >u t1 then
                    t1 = err.ERR_RANGE
                    mem64[stack + frame.fail_err] = t1
                    goto .prep_fail
                end
                t0 <<= 9                                // * StorageHandoverSession.SIZE (512)
                total_len := t0
                total_len += handover.HandoverBlobHeader.SIZE

                a0 := total_len
                invoke align_up_page
                vmo_len := r0

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                a2 := vmo_len
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_err] = r1
                    goto .prep_fail
                end
                blob_vmo := r0

                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := blob_vmo
                a3 = 0
                a4 := vmo_len
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_err] = r1
                    goto .prep_fail
                end
                blob_va := r0

                // 4. Populate HandoverBlobHeader + StorageHandoverSession[] + Castagnoli CRC32C
                movi @t1:32, handover.HANDOVER_BLOB_MAGIC
                mem32[blob_va + handover.HandoverBlobHeader.magic] = t1:32
                t1 = handover.HO_SVC_STORAGE
                mem16[blob_va + handover.HandoverBlobHeader.service_kind] = t1
                t1 = handover.HANDOVER_VER_MAJOR
                mem16[blob_va + handover.HandoverBlobHeader.ver_major] = t1
                t1 = handover.HANDOVER_VER_MINOR
                mem16[blob_va + handover.HandoverBlobHeader.ver_minor] = t1
                t1 = 0
                mem16[blob_va + handover.HandoverBlobHeader.flags] = t1
                mem32[blob_va + handover.HandoverBlobHeader._pad] = t1:32
                mem64[blob_va + handover.HandoverBlobHeader.epoch] = req_ep
                t0 := total_len
                t0 -= handover.HandoverBlobHeader.SIZE
                mem64[blob_va + handover.HandoverBlobHeader.payload_bytes] = t0
                t0 = mem64[stack + frame.sess_cnt]
                mem32[blob_va + handover.HandoverBlobHeader.entry_count] = t0:32
                mem32[blob_va + handover.HandoverBlobHeader.crc32c] = t1:32
                mem64[blob_va + handover.HandoverBlobHeader.reserved] = t1

                if t0 ~= 0 then
                    addr @a0, server_state
                    a1 := blob_va
                    a1 += handover.HandoverBlobHeader.SIZE
                    a2 := t0
                    addr_stack @a3, frame.out_cnt
                    invoke srv.export_handover_sessions
                    if r0 ~= format.STATUS_OK then
                        mem64[stack + frame.fail_err] = r0
                        goto .prep_fail
                    end
                end

                a0 := blob_va
                a1 := total_len
                invoke handover.finalize_blob_header
                if r0 ~= err.OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .prep_fail
                end

                // 5. Unmap RW BEFORE sealing RO (kernel requires write_maps == 0!)
                a0 = sc.SYS_VM_UNMAP
                movi @a1, H_SELF_SPACE
                a2 := blob_va
                a3 := vmo_len
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                blob_va = 0

                a0 = sc.SYS_VMOBJ_SEAL_EXEC
                a1 := blob_vmo
                a2 = mm.VMO_SEAL_FLAG_READ_ONLY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_err] = r1
                    goto .prep_fail
                end

                // 5b. If Slot 3 is a BLK1 channel, unbind before quiescing so standby v(N+1) owns it cleanly
                addr @t0, blk_is_channel
                t0 = mem64[t0]
                if t0 ~= 0 then
                    invoke blk_chan_unbind
                end

                // 6. Send HO_OP_CHECKPOINT_OK moving sealed RO HandoverBlob VmObj (aux = total_len)
                a0 = handover.HO_OP_CHECKPOINT_OK
                a1 := req_ep
                a2 := total_len
                a3 := blob_vmo
                blob_vmo = 0                            // ownership transferred to send_handover_reply
                invoke send_handover_reply
                if r0 ~= err.OK then
                    addr @t0, blk_is_channel
                    t0 = mem64[t0]
                    if t0 ~= 0 then
                        invoke blk_chan_bind_rx
                    end
                    invoke rebind_all_sessions
                    goto .done
                end

                // 7. Quiesced wait: block at 0% CPU for HO_OP_RESUME_LOCAL or HO_OP_RETIRE / peer close
            .quiesced_recv:
                invoke recv_handover_msg
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    // Peer closed while quiesced: exit cleanly WITHOUT writing to disk!
                    a0 = 0
                    invoke exit_service
                end
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                .quiesced_wait:
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, service_port_h
                    a1 = mem64[t0]
                    addr @a2, port_event_buf
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        goto .quiesced_wait
                    end
                    addr @t0, port_event_buf
                    t1 = mem16[t0 + ipc.PortEvent.kind]
                    if t1 ~= ipc.PORT_EV_READY then
                        goto .quiesced_wait
                    end
                    a0 = mem64[t0 + ipc.PortEvent.user_key]
                    movi @t1, KEY_HANDOVER
                    if a0 ~= t1 then
                        // Ignore stale pre-quiesce client readiness events; rebind triggers fresh level check!
                        goto .quiesced_wait
                    end
                    a1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 := a1
                    t1 &= ipc.SIG_READABLE
                    if t1 == 0 then
                        a1 &= ipc.SIG_PEER_CLOSED
                        if a1 ~= 0 then
                            a0 = 0
                            invoke exit_service
                        end
                        goto .quiesced_wait
                    end
                    goto .quiesced_recv
                end
                if r1 ~= err.OK then
                    goto .quiesced_wait
                end

                // Unpack msg_bytes & close any unexpected moved handles
                t0 := r0
                movi @t1, 0xffffffff
                t0 &= t1
                mem64[stack + frame.out_cnt] = t0       // save msg_bytes
                t1 := r0
                t1 >>= 32
                if t1 ~= 0 then
                    addr @a0, rx_handles_buf
                    a1 = 0
                    a2 := t1
                    invoke close_handle_array
                end

                addr @a0, rx_frame_buf
                a1 = mem64[stack + frame.out_cnt]
                invoke validate_handover_ctrl_msg
                if r0 ~= err.OK then
                    goto .quiesced_recv
                end

                addr @t0, rx_frame_buf
                a0:32 = mem32[t0 + handover.HandoverControlMsg.op]
                a1 = mem64[t0 + handover.HandoverControlMsg.epoch]
                if a0:32 == handover.HO_OP_RESUME_LOCAL then
                    mem64[stack + frame.out_cnt] = a1   // preserve epoch across helpers
                    addr @t0, blk_is_channel
                    t0 = mem64[t0]
                    if t0 ~= 0 then
                        invoke blk_chan_bind_rx
                    end
                    invoke clear_pending_events
                    invoke rebind_all_sessions
                    a0 = handover.HO_OP_READY
                    a1 = mem64[stack + frame.out_cnt]
                    a2 = 0
                    a3 = 0
                    invoke send_handover_reply
                    goto .done
                end
                if a0:32 == handover.HO_OP_RETIRE then
                    // v(N+1) now owns the disk: exit 0 cleanly WITHOUT writing a single byte to H_BLOCK_DEV!
                    a0 = 0
                    invoke exit_service
                end
                if a0:32 == handover.HO_OP_PING then
                    a0 = handover.HO_OP_PONG
                    a2 = 0
                    a3 = 0
                    invoke send_handover_reply
                    goto .quiesced_recv
                end
                goto .quiesced_recv

            .prep_fail:
                if blob_va ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := blob_va
                    a3 := vmo_len
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if blob_vmo ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := blob_vmo
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                invoke rebind_all_sessions
                a0 = handover.HO_OP_CHECKPOINT_FAIL
                a1 := req_ep
                a2 = mem64[stack + frame.fail_err]
                a3 = 0
                invoke send_handover_reply
            .done:
            end
            ret
        end

    // handle_handover_event(arg0=ready_signals) — dispatches messages on Slot 31 H_STORAGE_HANDOVER
    align 4
    handle_handover_event:
        do
            let sigs @ abi.s0, msg_len @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, align 16
                sigs := a0
            .recv_loop:
                invoke recv_handover_msg
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    t0 := sigs
                    t0 &= ipc.SIG_PEER_CLOSED
                    if t0 ~= 0 then
                        goto .detach_ctl
                    end
                    goto .done
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                .detach_ctl:
                    addr @t0, handover_ctl_h
                    a2 = mem64[t0]
                    if a2 ~= 0 then
                        t1 = 0
                        mem64[t0] = t1
                        a0 = sc.SYS_PORT_BIND
                        addr @t0, service_port_h
                        a1 = mem64[t0]
                        a3 = 0
                        a4 = 0
                        a5 = ipc.PORT_BIND_UNBIND
                        invoke usys.u_syscall5
                    end
                    goto .done
                end
                if r1 ~= err.OK then
                    goto .done
                end

                t0 := r0
                movi @t1, 0xffffffff
                t0 &= t1
                msg_len := t0
                t1 := r0
                t1 >>= 32
                if t1 ~= 0 then
                    addr @a0, rx_handles_buf
                    a1 = 0
                    a2 := t1
                    invoke close_handle_array
                end

                addr @a0, rx_frame_buf
                a1 := msg_len
                invoke validate_handover_ctrl_msg
                if r0 ~= err.OK then
                    goto .recv_loop
                end

                addr @t0, rx_frame_buf
                a0:32 = mem32[t0 + handover.HandoverControlMsg.op]
                a1 = mem64[t0 + handover.HandoverControlMsg.epoch]
                if a0:32 == handover.HO_OP_PING then
                    a0 = handover.HO_OP_PONG
                    a2 = 0
                    a3 = 0
                    invoke send_handover_reply
                    goto .recv_loop
                end
                if a0:32 == handover.HO_OP_PREPARE then
                    a0 := a1
                    invoke execute_handover_prepare
                    goto .recv_loop
                end
                if a0:32 == handover.HO_OP_RETIRE then
                    a0 = 0
                    invoke exit_service
                end
                goto .recv_loop
            .done:
            end
            ret
        end

    // is_blob_entry_used(arg0=entry_idx, arg1=disc_count) -> ret0=1 if already matched, else 0
    align 4
    is_blob_entry_used:
        do
            let target @ abi.arg0, cnt @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            let a2 @ abi.arg2, a3 @ abi.arg3
            a2 := target
            a2 += 1                                     // ho_disc_matched stores entry_idx + 1 (0 = unmatched)
            addr @t0, ho_disc_matched
            a3 = 0
            while a3 <u cnt do
                t1 = mem64[t0]
                if t1 == a2 then
                    r0 = 1
                    ret
                end
                t0 += 8
                a3 += 1
            end
            r0 = 0
            ret
        end

    // run_standby_activation(arg0=total_blks, arg1=blk_rights)
    // Standby handover target (entry_arg == 2): waits for HO_OP_ACTIVATE + sealed RO HandoverBlob,
    // validates blob, mounts H_BLOCK_DEV, restores & binds client sessions, and replies HO_OP_READY.
    align 4
    run_standby_activation:
        do
            let total_blks @ abi.s0, blk_rights @ abi.s1, blob_va @ abi.s2, blob_map_len @ abi.s3, req_ep @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(req_aux: u64, extra_cnt: u64, blob_vmo: u64, blob_val_len: u64, entry_cnt: u64, disc_cnt: u64, restored_cnt: u64, new_sid: u64, idx_j: u64, idx_i: u64, fail_err: u64, msg_len: u64), align 16
                total_blks := a0
                blk_rights := a1
                blob_va = 0
                blob_map_len = 0
                req_ep = 0
                t0 = 0
                mem64[stack + frame.extra_cnt] = t0
                mem64[stack + frame.blob_vmo] = t0

            .sb_recv:
                invoke recv_handover_msg
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    a0 = 1
                    invoke exit_service
                end
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                .sb_wait:
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, service_port_h
                    a1 = mem64[t0]
                    addr @a2, port_event_buf
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        goto .sb_wait
                    end
                    addr @t0, port_event_buf
                    t1 = mem16[t0 + ipc.PortEvent.kind]
                    if t1 ~= ipc.PORT_EV_READY then
                        goto .sb_wait
                    end
                    a0 = mem64[t0 + ipc.PortEvent.user_key]
                    movi @t1, KEY_HANDOVER
                    if a0 ~= t1 then
                        goto .sb_wait
                    end
                    a1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 := a1
                    t1 &= ipc.SIG_READABLE
                    if t1 == 0 then
                        a1 &= ipc.SIG_PEER_CLOSED
                        if a1 ~= 0 then
                            a0 = 1
                            invoke exit_service
                        end
                        goto .sb_wait
                    end
                    goto .sb_recv
                end
                if r1 ~= err.OK then
                    goto .sb_wait
                end

                // Unpack msg_bytes & copy received handles into ho_extra_handles[]
                t0 := r0
                movi @t1, 0xffffffff
                t0 &= t1
                mem64[stack + frame.msg_len] = t0
                t1 := r0
                t1 >>= 32
                if t1 >u ipc.CHAN_MAX_MSG_HANDLES then
                    t1 = ipc.CHAN_MAX_MSG_HANDLES
                end
                mem64[stack + frame.extra_cnt] = t1
                a0 = 0
                while a0 <u t1 do
                    addr @a1, rx_handles_buf
                    addr @a2, ho_extra_handles
                    a3 := a0
                    a3 <<= 3
                    a1 += a3
                    a2 += a3
                    a4 = mem64[a1]
                    mem64[a2] = a4
                    a0 += 1
                end

                addr @a0, rx_frame_buf
                a1 = mem64[stack + frame.msg_len]
                invoke validate_handover_ctrl_msg
                if r0 ~= err.OK then
                    addr @a0, ho_extra_handles
                    a1 = 0
                    a2 = mem64[stack + frame.extra_cnt]
                    invoke close_handle_array
                    goto .sb_recv
                end

                addr @t0, rx_frame_buf
                a0:32 = mem32[t0 + handover.HandoverControlMsg.op]
                req_ep = mem64[t0 + handover.HandoverControlMsg.epoch]
                t1 = mem64[t0 + handover.HandoverControlMsg.aux]
                mem64[stack + frame.req_aux] = t1

                if a0:32 == handover.HO_OP_PING then
                    addr @a0, ho_extra_handles
                    a1 = 0
                    a2 = mem64[stack + frame.extra_cnt]
                    invoke close_handle_array
                    a0 = handover.HO_OP_PONG
                    a1 := req_ep
                    a2 = 0
                    a3 = 0
                    invoke send_handover_reply
                    goto .sb_recv
                end
                if a0:32 == handover.HO_OP_RETIRE then
                    addr @a0, ho_extra_handles
                    a1 = 0
                    a2 = mem64[stack + frame.extra_cnt]
                    invoke close_handle_array
                    a0 = 0
                    invoke exit_service
                end
                if a0:32 ~= handover.HO_OP_ACTIVATE then
                    addr @a0, ho_extra_handles
                    a1 = 0
                    a2 = mem64[stack + frame.extra_cnt]
                    invoke close_handle_array
                    goto .sb_recv
                end

                // 1. Validate HandoverBlob VmObj handle (ho_extra_handles[0])
                t0 = mem64[stack + frame.extra_cnt]
                if t0 == 0 then
                    t1 = err.ERR_INVAL
                    mem64[stack + frame.fail_err] = t1
                    goto .sb_fail
                end
                addr @t0, ho_extra_handles
                a1 = mem64[t0]
                mem64[stack + frame.blob_vmo] = a1

                a0 = sc.SYS_HANDLE_INSPECT
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_err] = r1
                    goto .sb_fail
                end
                t0 := r0
                movi @t1, 0xffff
                t0 &= t1
                if t0 ~= typ.OBJ_VMOBJ then
                    t1 = err.ERR_INVAL
                    mem64[stack + frame.fail_err] = t1
                    goto .sb_fail
                end

                // 2. Map HandoverBlob VmObj RO (supports both aux == exact_len and aux == 0 auto-size!)
                t0 = mem64[stack + frame.req_aux]
                if t0 == 0 then
                    movi @blob_map_len, typ.PAGE_SIZE
                    movi @a0, H_SELF_SPACE
                    a1 = 0
                    a2 = mem64[stack + frame.blob_vmo]
                    a3 = 0
                    a4 := blob_map_len
                    a5 = mm.VM_PROT_READ
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        mem64[stack + frame.fail_err] = r1
                        goto .sb_fail
                    end
                    blob_va := r0

                    t0 = mem64[blob_va + handover.HandoverBlobHeader.payload_bytes]
                    t1 := t0
                    t1 += handover.HandoverBlobHeader.SIZE
                    if t1 <u handover.HandoverBlobHeader.SIZE then
                        t0 = err.ERR_RANGE
                        mem64[stack + frame.fail_err] = t0
                        goto .sb_fail
                    end
                    movi @t0, HANDOVER_MAX_BLOB_BYTES
                    if t1 >u t0 then
                        t0 = err.ERR_RANGE
                        mem64[stack + frame.fail_err] = t0
                        goto .sb_fail
                    end
                    mem64[stack + frame.blob_val_len] = t1
                    movi @t0, typ.PAGE_SIZE
                    if t1 >u t0 then
                        a0 = sc.SYS_VM_UNMAP
                        movi @a1, H_SELF_SPACE
                        a2 := blob_va
                        a3 := blob_map_len
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        blob_va = 0

                        a0 = mem64[stack + frame.blob_val_len]
                        invoke align_up_page
                        blob_map_len := r0

                        movi @a0, H_SELF_SPACE
                        a1 = 0
                        a2 = mem64[stack + frame.blob_vmo]
                        a3 = 0
                        a4 := blob_map_len
                        a5 = mm.VM_PROT_READ
                        invoke usys.u_sys_vm_map
                        if r1 ~= err.OK then
                            mem64[stack + frame.fail_err] = r1
                            goto .sb_fail
                        end
                        blob_va := r0
                    end
                else
                    if t0 <u handover.HandoverBlobHeader.SIZE then
                        t1 = err.ERR_INVAL
                        mem64[stack + frame.fail_err] = t1
                        goto .sb_fail
                    end
                    movi @t1, HANDOVER_MAX_BLOB_BYTES
                    if t0 >u t1 then
                        t1 = err.ERR_RANGE
                        mem64[stack + frame.fail_err] = t1
                        goto .sb_fail
                    end
                    mem64[stack + frame.blob_val_len] = t0
                    a0 := t0
                    invoke align_up_page
                    blob_map_len := r0

                    movi @a0, H_SELF_SPACE
                    a1 = 0
                    a2 = mem64[stack + frame.blob_vmo]
                    a3 = 0
                    a4 := blob_map_len
                    a5 = mm.VM_PROT_READ
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        mem64[stack + frame.fail_err] = r1
                        goto .sb_fail
                    end
                    blob_va := r0
                end

                // 3. Validate HandoverBlobHeader + Castagnoli CRC32C for HO_SVC_STORAGE
                a0 := blob_va
                a1 = mem64[stack + frame.blob_val_len]
                a2 = handover.HO_SVC_STORAGE
                invoke handover.validate_blob_header
                if r0 ~= err.OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .sb_fail
                end

                // Verify entry_count fits within payload_bytes and every entry has non-zero root_object_id
                t0:32 = mem32[blob_va + handover.HandoverBlobHeader.entry_count]
                mem64[stack + frame.entry_cnt] = t0
                t1 = mem64[blob_va + handover.HandoverBlobHeader.payload_bytes]
                t1 >>= 9                                // payload_bytes / StorageHandoverSession.SIZE (512)
                if t0 >u t1 then
                    t1 = err.ERR_INVAL
                    mem64[stack + frame.fail_err] = t1
                    goto .sb_fail
                end
                a0 = 0
                while a0 <u t0 do
                    a1 := a0
                    a1 <<= 9
                    a1 += blob_va
                    a1 += handover.HandoverBlobHeader.SIZE
                    a2 = mem64[a1 + handover.StorageHandoverSession.root_object_id]
                    if a2 == format.INVALID_OBJECT_ID then
                        t1 = err.ERR_INVAL
                        mem64[stack + frame.fail_err] = t1
                        goto .sb_fail
                    end
                    a0 += 1
                end

                // 3b. If Slot 3 is a BLK1 microdriver ChannelEnd, bind & query capacity now that v(N) is quiesced!
                addr @t0, blk_is_channel
                t0 = mem64[t0]
                if t0 ~= 0 then
                    invoke blk_chan_bind_and_query_info
                    if r1 ~= err.OK then
                        mem64[stack + frame.fail_err] = r1
                        goto .sb_fail
                    end
                    total_blks := r0
                end

                // 4. Mount GeodeFS volume from Slot 3 (H_BLOCK_DEV) in read-write mode
                addr @a0, server_state
                addr @a1, storage_backend
                a2 := total_blks
                movi @a3, DEFAULT_BLOCK_BYTES
                invoke srv.mount_and_start
                if r0 ~= format.STATUS_OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .sb_fail
                end

                a0 := blk_rights
                invoke compute_initial_session_rights

                // 5. Collect client ChannelEnds: pre-wired Slots 4..30 + any moved ChannelEnds outside 4..30
                addr @a0, ho_disc_matched
                movi @a1, HANDOVER_MAX_DISCOVERED * 8
                invoke mem.zero

                t0 = 0
                mem64[stack + frame.disc_cnt] = t0
                mem64[stack + frame.restored_cnt] = t0

                a0 = DISCOVER_SLOT_FIRST
                mem64[stack + frame.idx_j] = a0
            .sb_scan_slots:
                a0 = mem64[stack + frame.idx_j]
                if a0 >=u DISCOVER_SLOT_END then
                    goto .sb_scan_extra
                end
                movi @t0, 1 << 16
                t0 |= a0
                mem64[stack + frame.new_sid] = t0       // temp save candidate handle
                a0 = sc.SYS_HANDLE_INSPECT
                a1 := t0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    t0 := r0
                    movi @t1, 0xffff
                    t0 &= t1
                    if t0 == typ.OBJ_CHANNEL_END then
                        a0 = mem64[stack + frame.disc_cnt]
                        if a0 <u HANDOVER_MAX_DISCOVERED then
                            addr @t0, ho_disc_handles
                            t1 := a0
                            t1 <<= 3
                            t0 += t1
                            t1 = mem64[stack + frame.new_sid]
                            mem64[t0] = t1
                            a0 += 1
                            mem64[stack + frame.disc_cnt] = a0
                        end
                    end
                end
                a0 = mem64[stack + frame.idx_j]
                a0 += 1
                mem64[stack + frame.idx_j] = a0
                goto .sb_scan_slots

            .sb_scan_extra:
                a0 = 1
                mem64[stack + frame.idx_j] = a0
            .sb_extra_loop:
                a0 = mem64[stack + frame.idx_j]
                a1 = mem64[stack + frame.extra_cnt]
                if a0 >=u a1 then
                    goto .sb_restore_pass1
                end
                addr @t0, ho_extra_handles
                t1 := a0
                t1 <<= 3
                t0 += t1
                a1 = mem64[t0]
                if a1 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1                      // take ownership from ho_extra_handles
                    mem64[stack + frame.new_sid] = a1
                    a0 = sc.SYS_HANDLE_INSPECT
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        t0 := r0
                        movi @t1, 0xffff
                        t0 &= t1
                        if t0 == typ.OBJ_CHANNEL_END then
                            t0 = mem64[stack + frame.new_sid]
                            t0 &= t1                    // slot number
                            if t0 <u DISCOVER_SLOT_FIRST then
                                goto .sb_add_extra_ch
                            end
                            if t0 >=u DISCOVER_SLOT_END then
                            .sb_add_extra_ch:
                                a0 = mem64[stack + frame.disc_cnt]
                                if a0 <u HANDOVER_MAX_DISCOVERED then
                                    addr @t0, ho_disc_handles
                                    t1 := a0
                                    t1 <<= 3
                                    t0 += t1
                                    t1 = mem64[stack + frame.new_sid]
                                    mem64[t0] = t1
                                    a0 += 1
                                    mem64[stack + frame.disc_cnt] = a0
                                end
                            end
                            goto .sb_extra_next
                        end
                    end
                    // Unexpected non-ChannelEnd handle: close immediately (zero leaks!)
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 = mem64[stack + frame.new_sid]
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            .sb_extra_next:
                a0 = mem64[stack + frame.idx_j]
                a0 += 1
                mem64[stack + frame.idx_j] = a0
                goto .sb_extra_loop

                // 6a. Pass 1: exact pre-wired slot match for entries carrying HANDOVER_SESSION_FLAG_PREWIRED_SLOT
            .sb_restore_pass1:
                t0 = 0
                mem64[stack + frame.idx_j] = t0
            .sb_p1_outer:
                a0 = mem64[stack + frame.idx_j]
                a1 = mem64[stack + frame.disc_cnt]
                if a0 >=u a1 then
                    goto .sb_restore_pass2
                end
                t0 = 0
                mem64[stack + frame.idx_i] = t0
            .sb_p1_inner:
                a0 = mem64[stack + frame.idx_i]
                a1 = mem64[stack + frame.entry_cnt]
                if a0 >=u a1 then
                    goto .sb_p1_next_j
                end
                a1 = mem64[stack + frame.disc_cnt]
                invoke is_blob_entry_used
                if r0 ~= 0 then
                    goto .sb_p1_next_i
                end

                a0 = mem64[stack + frame.idx_i]
                a0 <<= 9
                a0 += blob_va
                a0 += handover.HandoverBlobHeader.SIZE
                t0 = mem64[a0 + handover.StorageHandoverSession.flags]
                movi @t1, srv.HANDOVER_SESSION_FLAG_PREWIRED_SLOT
                t1 &= t0
                if t1 == 0 then
                    goto .sb_p1_next_i
                end
                movi @t1, 0xffff
                t0 &= t1                                // entry slot

                addr @a1, ho_disc_handles
                a2 = mem64[stack + frame.idx_j]
                a2 <<= 3
                a1 += a2
                a1 = mem64[a1]                          // channel_handle
                a2 := a1
                a2 &= t1                                // discovered slot
                if a2 ~= t0 then
                    goto .sb_p1_next_i
                end

                // Exact slot match! Mark matched and restore session with attenuated rights
                addr @t0, ho_disc_matched
                t1 = mem64[stack + frame.idx_j]
                t1 <<= 3
                t0 += t1
                t1 = mem64[stack + frame.idx_i]
                t1 += 1
                mem64[t0] = t1

                a2 := a0                                // entry_ptr (*const HandoverSessionEntry)
                addr @a0, server_state
                addr @t0, initial_session_rights
                a3:32 = mem32[t0]                       // max_rights
                a4 = 1                                  // is_prewired = 1 (Pass 1)
                addr_stack @a5, frame.new_sid
                invoke srv.restore_session_entry
                if r0 ~= format.STATUS_OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .sb_fail
                end

                addr @t0, ho_disc_handles
                t1 = mem64[stack + frame.idx_j]
                t1 <<= 3
                t0 += t1
                a2 = mem64[t0]
                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = mem64[stack + frame.new_sid]
                movi @t0, KEY_SESSION_BASE
                a4 += t0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_err] = r1
                    goto .sb_fail
                end
                t0 = mem64[stack + frame.restored_cnt]
                t0 += 1
                mem64[stack + frame.restored_cnt] = t0
                goto .sb_p1_next_j

            .sb_p1_next_i:
                a0 = mem64[stack + frame.idx_i]
                a0 += 1
                mem64[stack + frame.idx_i] = a0
                goto .sb_p1_inner
            .sb_p1_next_j:
                a0 = mem64[stack + frame.idx_j]
                a0 += 1
                mem64[stack + frame.idx_j] = a0
                goto .sb_p1_outer

                // 6b. Pass 2: match remaining channels to next unused blob entry, or safe root fallback
            .sb_restore_pass2:
                t0 = 0
                mem64[stack + frame.idx_j] = t0
            .sb_p2_outer:
                a0 = mem64[stack + frame.idx_j]
                a1 = mem64[stack + frame.disc_cnt]
                if a0 >=u a1 then
                    goto .sb_restore_done
                end
                addr @t0, ho_disc_matched
                t1 := a0
                t1 <<= 3
                t0 += t1
                t1 = mem64[t0]
                if t1 ~= 0 then
                    goto .sb_p2_next_j
                end

                // Find first unused blob entry
                t0 = 0
                mem64[stack + frame.idx_i] = t0
            .sb_p2_find:
                a0 = mem64[stack + frame.idx_i]
                a1 = mem64[stack + frame.entry_cnt]
                if a0 >=u a1 then
                    goto .sb_p2_fallback_root
                end
                a1 = mem64[stack + frame.disc_cnt]
                invoke is_blob_entry_used
                if r0 == 0 then
                    goto .sb_p2_use_entry
                end
                a0 = mem64[stack + frame.idx_i]
                a0 += 1
                mem64[stack + frame.idx_i] = a0
                goto .sb_p2_find

            .sb_p2_use_entry:
                addr @t0, ho_disc_matched
                t1 = mem64[stack + frame.idx_j]
                t1 <<= 3
                t0 += t1
                t1 = mem64[stack + frame.idx_i]
                t1 += 1
                mem64[t0] = t1

                a0 = mem64[stack + frame.idx_i]
                a0 <<= 9
                a0 += blob_va
                a0 += handover.HandoverBlobHeader.SIZE

                addr @t0, ho_disc_handles
                t1 = mem64[stack + frame.idx_j]
                t1 <<= 3
                t0 += t1
                a1 = mem64[t0]
                a2 := a0                                // entry_ptr (*const HandoverSessionEntry)
                addr @a0, server_state
                addr @t0, initial_session_rights
                a3:32 = mem32[t0]                       // max_rights
                a4 = 0                                  // is_prewired = 0 (Pass 2: derived sessions)
                addr_stack @a5, frame.new_sid
                invoke srv.restore_session_entry
                if r0 ~= format.STATUS_OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .sb_fail
                end
                goto .sb_p2_bind

            .sb_p2_fallback_root:
                // Safe fallback to root session (e.g. when entry_count == 0)
                addr @t0, ho_disc_handles
                t1 = mem64[stack + frame.idx_j]
                t1 <<= 3
                t0 += t1
                a1 = mem64[t0]
                addr @a0, server_state
                a2 = format.ROOT_DIRECTORY_ID
                addr @t0, initial_session_rights
                a3:32 = mem32[t0]
                addr_stack @a4, frame.new_sid
                invoke srv.register_session
                if r0 ~= format.STATUS_OK then
                    mem64[stack + frame.fail_err] = r0
                    goto .sb_fail
                end

            .sb_p2_bind:
                addr @t0, ho_disc_handles
                t1 = mem64[stack + frame.idx_j]
                t1 <<= 3
                t0 += t1
                a2 = mem64[t0]
                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = mem64[stack + frame.new_sid]
                movi @t0, KEY_SESSION_BASE
                a4 += t0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_err] = r1
                    goto .sb_fail
                end
                t0 = mem64[stack + frame.restored_cnt]
                t0 += 1
                mem64[stack + frame.restored_cnt] = t0

            .sb_p2_next_j:
                a0 = mem64[stack + frame.idx_j]
                a0 += 1
                mem64[stack + frame.idx_j] = a0
                goto .sb_p2_outer

                // 7. Release HandoverBlob mapping & handle, reply HO_OP_READY, and start serving!
            .sb_restore_done:
                a0 = sc.SYS_VM_UNMAP
                movi @a1, H_SELF_SPACE
                a2 := blob_va
                a3 := blob_map_len
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                blob_va = 0

                a0 = sc.SYS_HANDLE_CLOSE
                a1 = mem64[stack + frame.blob_vmo]
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                t0 = 0
                mem64[stack + frame.blob_vmo] = t0

                a0 = handover.HO_OP_READY
                a1 := req_ep
                a2 = mem64[stack + frame.restored_cnt]
                a3 = 0
                invoke send_handover_reply
                goto .done

            .sb_fail:
                if blob_va ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := blob_va
                    a3 := blob_map_len
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @a0, ho_extra_handles
                a1 = 0
                a2 = mem64[stack + frame.extra_cnt]
                invoke close_handle_array
                a0 = handover.HO_OP_CHECKPOINT_FAIL
                a1 := req_ep
                a2 = mem64[stack + frame.fail_err]
                a3 = 0
                invoke send_handover_reply
                a0 = 1
                invoke exit_service
            .done:
            end
            ret
        end

    // ========================================================================
    // Service Entry Point (_start(arg0 = entry_arg))
    // ========================================================================

    align 4
    _start:
        do
            let entry_arg @ abi.s0, blk_rights @ abi.s1, slot_i @ abi.s2, total_blks @ abi.s3, ch_count @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(new_sid: u64, h_cand: u64), align 16
                entry_arg := a0

                // 1. Inspect H_BLOCK_DEV (Slot 3): auto-detect kernel OBJ_DEVICE vs BLK1 OBJ_CHANNEL_END
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_BLOCK_DEV
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end
                blk_rights := r0
                blk_rights >>= 16
                t0 := r0
                movi @t1, 0xffff
                t0 &= t1
                if t0 == typ.OBJ_CHANNEL_END then
                    t1 = 1
                    addr @a0, blk_is_channel
                    mem64[a0] = t1
                    goto .init_blk_channel
                end
                if t0 ~= typ.OBJ_DEVICE then
                    a0 = 1
                    invoke exit_service
                end
                t1 = 0
                addr @a0, blk_is_channel
                mem64[a0] = t1

                a0 = sc.SYS_DEV_QUERY
                movi @a1, H_BLOCK_DEV
                addr @a2, dev_info_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end

                addr @t0, dev_info_buf
                t1:32 = mem32[t0 + devt.DevInfo.kind]
                if t1:32 ~= devt.DEV_KIND_BLK then
                    a0 = 1
                    invoke exit_service
                end

                t1 = mem64[t0 + devt.DevInfo.cap_bytes]
                addr @a0, device_total_bytes
                mem64[a0] = t1
                movi @a0, DEFAULT_BLOCK_BYTES
                addr @a1, device_block_bytes
                mem64[a1] = a0
                a0 = DEFAULT_BLOCK_SHIFT
                addr @a1, device_block_shift
                mem64[a1] = a0

                total_blks := t1
                total_blks >>= DEFAULT_BLOCK_SHIFT
                if total_blks <u 6 then
                    a0 = 1
                    invoke exit_service
                end

                // 2. Create single service Port (capacity 64) + 128 KiB reusable DmaBuf bounce pool
                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end
                addr @t0, service_port_h
                mem64[t0] = r0

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                movi @a2, IO_BOUNCE_BYTES
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end
                addr @t0, io_bounce_vmo_h
                mem64[t0] = r0

                a2 := r0
                movi @a0, H_SELF_SPACE
                a1 = 0
                a3 = 0
                movi @a4, IO_BOUNCE_BYTES
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end
                addr @t0, io_bounce_va
                mem64[t0] = r0

                a0 = sc.SYS_DMABUF_CREATE
                addr @t0, io_bounce_vmo_h
                a1 = mem64[t0]
                a2 = 0
                movi @a3, IO_BOUNCE_BYTES
                a4 = devt.DMA_DIR_BIDIR
                movi @a5, H_BLOCK_DEV
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end
                addr @t0, io_bounce_dma_h
                mem64[t0] = r0
                goto .init_backend

            .init_blk_channel:
                // 2-channel. Create single service Port (capacity 64) + dedicated 2-slot BLK1 reply Port
                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end
                addr @t0, service_port_h
                mem64[t0] = r0

                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = BLK_CHAN_PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end
                addr @t0, blk_chan_port_h
                mem64[t0] = r0

                // In standby mode (entry_arg == 2), defer Slot 3 bind & DRV_BLK_OP_INFO until HO_OP_ACTIVATE!
                total_blks = 0
                if entry_arg ~= 2 then
                    invoke blk_chan_bind_and_query_info
                    if r1 ~= err.OK then
                        a0 = 1
                        invoke exit_service
                    end
                    total_blks := r0
                end

            .init_backend:

                // 3. Wire up StorageBackend with DMA block I/O + unbounded VmObj allocator + monotonic clock
                addr @t0, storage_backend
                t1 = 0
                mem64[t0 + storage_io.StorageBackend.context] = t1
                addr @t1, blk_read_blocks
                mem64[t0 + storage_io.StorageBackend.read_blocks_fn] = t1
                addr @t1, blk_write_blocks
                mem64[t0 + storage_io.StorageBackend.write_blocks_fn] = t1
                addr @t1, blk_flush_media
                mem64[t0 + storage_io.StorageBackend.flush_media_fn] = t1
                addr @t1, blk_discard_blocks
                mem64[t0 + storage_io.StorageBackend.discard_blocks_fn] = t1
                addr @t1, service_allocate_memory
                mem64[t0 + storage_io.StorageBackend.allocate_memory_fn] = t1
                addr @t1, service_free_memory
                mem64[t0 + storage_io.StorageBackend.free_memory_fn] = t1
                addr @t1, blk_now_nanoseconds
                mem64[t0 + storage_io.StorageBackend.now_nanoseconds_fn] = t1

                // 3b. Inspect optional Slot 31 (H_STORAGE_HANDOVER) and bind to service_port_h with KEY_HANDOVER
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_STORAGE_HANDOVER
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    t0 := r0
                    movi @t1, 0xffff
                    t0 &= t1
                    if t0 == typ.OBJ_CHANNEL_END then
                        movi @t0, H_STORAGE_HANDOVER
                        addr @t1, handover_ctl_h
                        mem64[t1] = t0

                        a0 = sc.SYS_PORT_BIND
                        addr @t1, service_port_h
                        a1 = mem64[t1]
                        a2 := t0
                        a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                        movi @a4, KEY_HANDOVER
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 ~= err.OK then
                            t1 = 0
                            addr @t0, handover_ctl_h
                            mem64[t0] = t1
                            if entry_arg == 2 then
                                a0 = 1
                                invoke exit_service
                            end
                        end
                    end
                end

                // 4. Standby Handover Mode (entry_arg == 2): defer mount & session binding until HO_OP_ACTIVATE!
                if entry_arg == 2 then
                    addr @t0, handover_ctl_h
                    t0 = mem64[t0]
                    if t0 == 0 then
                        a0 = 1
                        invoke exit_service
                    end
                    a0 := total_blks
                    a1 := blk_rights
                    invoke run_standby_activation
                    goto .main_loop
                end

                // 4b. Startup Format (entry_arg == 1) or Read-Only Probe & Mount (entry_arg == 0)
                if entry_arg == 1 then
                    addr @a0, format_options
                    a1 = volume.FormatOptions.SIZE
                    invoke mem.zero
                    addr @t0, format_options
                    mem64[t0 + volume.FormatOptions.total_blocks] = total_blks
                    movi @t1, DEFAULT_BLOCK_BYTES
                    mem32[t0 + volume.FormatOptions.block_bytes] = t1:32
                    movi @t1, DEFAULT_METADATA_BYTES
                    mem32[t0 + volume.FormatOptions.metadata_page_bytes] = t1:32

                    addr @a0, server_state
                    addr @a1, storage_backend
                    addr @a2, format_options
                    invoke srv.format_and_start
                    if r0 ~= format.STATUS_OK then
                        a0 = 1
                        invoke exit_service
                    end
                else
                    // Strictly read-only mount probe: if blank/non-GFS, exits 1 WITHOUT writing a byte!
                    addr @a0, server_state
                    addr @a1, storage_backend
                    a2 := total_blks
                    movi @a3, DEFAULT_BLOCK_BYTES
                    invoke srv.mount_and_start
                    if r0 ~= format.STATUS_OK then
                        a0 = 1
                        invoke exit_service
                    end
                end

                // Compute initial rights ceiling for pre-wired root client channels
                a0 := blk_rights
                invoke compute_initial_session_rights

                // 5. Discover all pre-wired OBJ_CHANNEL_END handles in slots 4..30 and bind them to service_port_h
                ch_count = 0
                slot_i = DISCOVER_SLOT_FIRST
                while slot_i <u DISCOVER_SLOT_END do
                    movi @t0, 1 << 16
                    t0 |= slot_i
                    mem64[stack + frame.h_cand] = t0

                    a0 = sc.SYS_HANDLE_INSPECT
                    a1 := t0
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        t0 := r0
                        movi @t1, 0xffff
                        t0 &= t1
                        if t0 == typ.OBJ_CHANNEL_END then
                            addr @a0, server_state
                            a1 = mem64[stack + frame.h_cand]
                            a2 = format.ROOT_DIRECTORY_ID
                            addr @t0, initial_session_rights
                            a3:32 = mem32[t0]
                            addr_stack @a4, frame.new_sid
                            invoke srv.register_session
                            if r0 == format.STATUS_OK then
                                addr @a0, server_state
                                a1 = mem64[stack + frame.new_sid]
                                a2 := slot_i
                                invoke srv.set_session_prewired_slot

                                a0 = sc.SYS_PORT_BIND
                                addr @t0, service_port_h
                                a1 = mem64[t0]
                                a2 = mem64[stack + frame.h_cand]
                                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                                a4 = mem64[stack + frame.new_sid]
                                movi @t0, KEY_SESSION_BASE
                                a4 += t0
                                a5 = 0
                                invoke usys.u_syscall5
                                if r1 == err.OK then
                                    ch_count += 1
                                else
                                    a0 = mem64[stack + frame.new_sid]
                                    invoke teardown_session
                                end
                            end
                        end
                    end
                    slot_i += 1
                end

                // If invoked in standalone format mode (entry_arg == 1) with no client channels, unmount & exit 0 cleanly!
                if ch_count == 0 then
                    if entry_arg == 1 then
                        addr @a0, server_state
                        invoke volume.unmount_volume
                        addr @a0, server_state
                        invoke srv.destroy_server
                        a0 = 0
                        invoke exit_service
                    end
                end

                // 6. Main 0%-Idle-CPU Event Loop (SYS_PORT_WAIT)
            .main_loop:
                // First drain any client event deferred during a synchronous block I/O wait
                addr @a0, port_event_buf
                invoke pop_pending_event
                if r0 ~= 0 then
                    goto .dispatch_event
                end

                a0 = sc.SYS_PORT_WAIT
                addr @t0, service_port_h
                a1 = mem64[t0]
                addr @a2, port_event_buf
                a3 = 1
                a4 = 0                                  // infinite timeout (0% idle CPU!)
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .main_loop
                end

            .dispatch_event:
                addr @t0, port_event_buf
                t1 = mem16[t0 + ipc.PortEvent.kind]
                if t1 ~= ipc.PORT_EV_READY then
                    goto .main_loop
                end
                a0 = mem64[t0 + ipc.PortEvent.user_key]
                movi @t1, KEY_HANDOVER
                if a0 == t1 then
                    a0 = mem64[t0 + ipc.PortEvent.result0]
                    invoke handle_handover_event
                    goto .main_loop
                end
                movi @t1, KEY_SESSION_BASE
                if a0 <u t1 then
                    goto .main_loop
                end
                a0 -= t1                                // session_id
                a1 = mem64[t0 + ipc.PortEvent.result0]  // ready signal mask
                invoke handle_session_event
                if r0 ~= 0 then
                    goto .clean_shutdown
                end
                goto .main_loop

            .clean_shutdown:
                // Teardown all remaining active client sessions (unmap slabs, close handles)
            .shutdown_loop:
                addr @a0, server_state
                addr_stack @a1, frame.new_sid
                invoke srv.pop_any_active_session
                if r0 ~= format.STATUS_OK then
                    goto .shutdown_done
                end
                a0 = mem64[stack + frame.new_sid]
                invoke teardown_session
                goto .shutdown_loop
            .shutdown_done:
                addr @a0, server_state
                invoke srv.destroy_server
                a0 = 0
                invoke exit_service
            end
        end

    // Emit all imported library code regions into W^X SEG_RX
    emit blake3.text
    emit aead.text
    emit lz4.text
    emit crc.text
    emit mem.text
    emit usys.text
    emit handover.text
    emit crypto.text
    emit storage_io.text
    emit format.text
    emit tree.text
    emit allocator.text
    emit volume.text
    emit protocol.text
    emit client.text
    emit shim_sdk.text
    emit srv.text
end

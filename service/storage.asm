// user/gfs/service/storage.asm — Ruby Bare-Metal Userspace GeodeFS (GFS v1) Service (storage.exe)
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, W^X `GEX_KIND_USER` (0 RWX pages).
// Plain English inside and out. Zero C-isms. Zero arbitrary limits.
//
// Pre-wired Handle Slots (matching src/l3_core/core.asm & user/lib/console_messages.asm):
//   Slot 0 = H_SELF_PROC  (OBJ_PROC)
//   Slot 1 = H_SELF_SPACE (OBJ_VMSPACE)
//   Slot 2 = H_SELF_JOB   (OBJ_JOB)
//   Slot 3 = H_BLOCK_DEV  (DEV_KIND_BLK BlockVolume)
//   Slot 4..31 = Pre-wired client ChannelEnds (auto-discovered via SYS_HANDLE_INSPECT)
//
// Entry Argument (`entry_arg` in abi.arg0):
//   0 = Mount existing GFS v1 volume (exits with status 1 without writing a byte if blank/non-GFS!)
//   1 = Format a fresh GFS v1 volume on H_BLOCK_DEV, then serve (or exit 0 if no client channels)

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
import "std/mem.asm" as mem
import "user/lib/system_calls.asm" as usys
import "user/lib/console_messages.asm" as pcon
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

DISCOVER_SLOT_FIRST       = 4
DISCOVER_SLOT_END         = 32

PORT_CAPACITY             = ipc.PORT_MAX_CQ         // 64
IO_BOUNCE_BYTES           = 131072                  // 128 KiB (32 pages <= 61-desc VirtIO-Blk SG limit & NVMe MDTS)
DEFAULT_BLOCK_BYTES       = 4096
DEFAULT_BLOCK_SHIFT       = 12
DEFAULT_METADATA_BYTES    = 16384

// Port user_key ranges (disjoint, zero ambiguity)
KEY_BLOCK_IO              = 1
KEY_SESSION_BASE          = 0x10000

// Dynamic VmObj-backed memory allocator geometry (zero fixed heap cap!)
LARGE_ALLOC_THRESHOLD     = 32768                   // >= 32 KiB: direct SYS_VMOBJ_CREATE + SYS_VM_MAP
LARGE_HEADER_BYTES        = 16                      // [0]=vmo_handle, [8]=aligned_bytes
SLAB_CLASS_COUNT          = 12                      // 16B .. 32768B power-of-two size classes
SLAB_INITIAL_CHUNK_BYTES  = 65536                   // 64 KiB initial slab chunk
SLAB_MAX_CHUNK_BYTES      = 1048576                 // grows dynamically up to 1 MiB per VmObj chunk

MAP_AS_MEMORY_RO_RIGHTS   = typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_INSPECT | typ.RIGHT_DUP | typ.RIGHT_TRANSFER

// ============================================================================
// Service BSS State (Zero-Initialized, W^X SEG_RW)
// ============================================================================

region bss, write, nobits, align=16
    service_port_h:         reserve u64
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
    chan_desc_buf:          reserve u8[ipc.ChanMsgDesc.SIZE]
    tx_grant_buf:           reserve u8[st.HandleGrant.SIZE]
    rx_frame_buf:           reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    tx_frame_buf:           reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    rx_handles_buf:         reserve u64[ipc.CHAN_MAX_MSG_HANDLES]

    storage_backend:        reserve u8[storage_io.StorageBackend.SIZE]
    format_options:         reserve u8[volume.FormatOptions.SIZE]
    server_state:           reserve u8[srv.StorageServer.SIZE]
    request_ctx:            reserve u8[srv.RequestContext.SIZE]
    dispatch_action:        reserve u8[srv.DispatchAction.SIZE]
    slab_tmp:               reserve u8[srv.SlabEntry.SIZE]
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

                // Action 1: ACTION_DERIVE_CHANNEL -> bind derived ChannelEnd to service_port_h
                a0 := t1
                a0 &= srv.ACTION_DERIVE_CHANNEL
                if a0 ~= 0 then
                    in_hnd = 0                          // ownership moved into derived session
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

                // 1. Inspect H_BLOCK_DEV (Slot 3) and query geometry via SYS_DEV_QUERY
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
                t0 := r0
                movi @t1, 0xffff
                t0 &= t1
                if t0 ~= typ.OBJ_DEVICE then
                    a0 = 1
                    invoke exit_service
                end
                blk_rights := r0
                blk_rights >>= 16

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

                // 2. Create single service Port (capacity 64) + 1 MiB reusable DmaBuf bounce pool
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

                // 4. Startup Format (entry_arg == 1) or Read-Only Probe & Mount (entry_arg != 1)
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
                t0 := blk_rights
                t0 &= typ.RIGHT_WRITE
                addr @t1, server_state
                a0:32 = mem32[t1 + srv.StorageServer.volume + volume.VolumeState.read_only]
                if t0 ~= 0 then
                    if a0:32 == 0 then
                        movi @t1, srv.DEFAULT_ROOT_RIGHTS_RW
                        goto .store_init_rights
                    end
                end
                movi @t1, srv.DEFAULT_ROOT_RIGHTS_RO
            .store_init_rights:
                addr @t0, initial_session_rights
                mem32[t0] = t1:32

                // 5. Discover all pre-wired OBJ_CHANNEL_END handles in slots 4..31 and bind them to service_port_h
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
    emit mem.text
    emit usys.text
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

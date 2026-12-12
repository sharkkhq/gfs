// user/gfs/shim/examples/fat32.shim/main.asm — Sandboxed Native OSP v1 FAT32 Filesystem Shim (main.exe)
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, pure integer (`--no-simd`), W^X EXE1 (0 RWX pages).
// Matches user/gfs/shim/examples/fat32.shim/shim.toml (`runtime = "native"`, `entry = "main.exe"`).
//
// Pre-wired Handle Slots:
//   Slot 0 = H_SELF_PROC   (OBJ_PROC)
//   Slot 1 = H_SELF_SPACE  (OBJ_VMSPACE)
//   Slot 2 = H_SELF_JOB    (OBJ_JOB)
//   Slot 3 = H_BLOCK_SRC   (OBJ_DEVICE DEV_KIND_BLK BlockVolume OR BLK1 OBJ_CHANNEL_END)
//   Slot 4 = H_OSP_CLIENT  (OBJ_CHANNEL_END speaking OSP v1 "GSTOR001")

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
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
import "user/lib/driver.asm" as drv
import "user/gfs/core/format.asm" as format
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/protocol/storage_protocol.asm" as protocol
import "user/gfs/shim/shim_sdk.asm" as shim_sdk
import "user/gfs/shim/fat32_core.asm" as fat32

if_arch x86
    bits 64
end

export _start

// ============================================================================
// Handle Slots & Service Constants
// ============================================================================

H_SELF_PROC            = pcon.H_SLOT_SELF_PROC   // Slot 0
H_SELF_SPACE           = pcon.H_SLOT_SELF_SPACE  // Slot 1
H_SELF_JOB             = pcon.H_SLOT_SELF_JOB    // Slot 2
H_BLOCK_SRC            = (1 << 16) | 3           // Slot 3 = BlockVolume or BLK1 ChannelEnd
H_OSP_CLIENT           = (1 << 16) | 4           // Slot 4 = OSP v1 client ChannelEnd

PORT_CAPACITY          = 16
BLK_PORT_CAPACITY      = 4
IO_BOUNCE_BYTES        = 16384                   // 16 KiB DMA bounce buffer (4 pages)

KEY_BLOCK_IO           = 1
KEY_BLK_CHAN_RX        = 2
KEY_OSP_CLIENT         = 3

// ============================================================================
// Zero-Initialized BSS State (W^X SEG_RW)
// ============================================================================

region bss, write, nobits, align=16
    service_port_h:      reserve u64
    blk_port_h:          reserve u64
    blk_is_channel:      reserve u64
    blk_cap_bytes:       reserve u64
    blk_cap_sectors:     reserve u64
    hw_block_bytes:      reserve u32
    session_rights:      reserve u32
    blk_rpc_seq:         reserve u64
    io_bounce_vmo_h:     reserve u64
    io_bounce_dma_h:     reserve u64
    io_bounce_va:        reserve u64

    dev_info_buf:        reserve u8[devt.DevInfo.SIZE]
    io_submit_buf:       reserve u8[ipc.IoSubmitEntry.SIZE]
    port_event_buf:      reserve u8[ipc.PortEvent.SIZE]
    blk_port_event_buf:  reserve u8[ipc.PortEvent.SIZE]
    blk_chan_desc_buf:   reserve u8[ipc.ChanMsgDesc.SIZE]
    blk_req_buf:         reserve u8[drv.DrvBlkReq.SIZE + devt.BLOCK_SECTOR_BYTES]
    blk_resp_buf:        reserve u8[drv.DrvBlkResp.SIZE + devt.BLOCK_SECTOR_BYTES]
    blk_rx_handles_buf:  reserve u64[ipc.CHAN_MAX_MSG_HANDLES]

    osp_desc_buf:        reserve u8[ipc.ChanMsgDesc.SIZE]
    osp_rx_buf:          reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    osp_tx_buf:          reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    osp_rx_handles:      reserve u64[ipc.CHAN_MAX_MSG_HANDLES]

    storage_backend:     reserve u8[storage_io.StorageBackend.SIZE]
    fat32_vol:           reserve u8[fat32.Fat32Volume.SIZE]
    dispatch_ctx:        reserve u8[fat32.DispatchContext.SIZE]
end

// ============================================================================
// Machine-Checked Dual-Arch Contracts
// ============================================================================

contract logical_sector_bytes
    inputs    none
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, flags
    stack_max 0
    stack_net 0
end

contract wait_block_io_done
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

contract blk_chan_rpc
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 160
    stack_net 0
end

contract blk_read_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 224
    stack_net 0
end

contract blk_write_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 224
    stack_net 0
end

contract blk_flush_media
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract send_osp_reply
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// ============================================================================
// Executable Code (W^X SEG_RX)
// ============================================================================

region text, exec, align=16

    // exit_shim(arg0=exit_code) — never returns
    align 4
    exit_shim:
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
            .hang:
                a0 = sc.SYS_THREAD_YIELD
                a1 = 0
                invoke usys.u_syscall5
                goto .hang
        end

    // logical_sector_bytes() -> ret0 = fat32_vol.bytes_per_sector (or hw_block_bytes before mount)
    align 4
    logical_sector_bytes:
        do
            let r0 @ abi.ret0, t0 @ abi.t0
            addr @t0, fat32_vol
            r0:32 = mem32[t0 + fat32.Fat32Volume.bytes_per_sector]
            if r0 == 0 then
                addr @t0, hw_block_bytes
                r0:32 = mem32[t0]
            end
            if r0 == 0 then
                r0 = devt.BLOCK_SECTOR_BYTES
            end
            ret
        end

    // wait_block_io_done() -> ret0 = err.OK or negative error (propagates ERR_DEVICE_LOST!)
    align 4
    wait_block_io_done:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, align 16
                a0 = sc.SYS_PORT_WAIT
                addr @t0, blk_port_h
                a1 = mem64[t0]
                addr @a2, blk_port_event_buf
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                addr @t0, blk_port_event_buf
                r0 = mem64[t0 + ipc.PortEvent.status]
                // Sign-extend 32-bit status if negative
                r0:32 = mem32[t0 + ipc.PortEvent.status]
                t0 := r0
                t0 >>= 31
                if t0 ~= 0 then
                    movi @t0, -4294967296
                    r0 |= t0
                end
            .done:
            end
            ret
        end

    // blk_chan_rpc(arg0=op, arg1=lba, arg2=data_ptr) -> ret0 = err.OK or negative (ERR_DEVICE_LOST on unplug!)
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

            .send_try:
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
                movi @a1, H_BLOCK_SRC
                addr @a2, blk_chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    goto .recv_try
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    movi @r0, err.ERR_DEVICE_LOST
                    goto .done
                end
                r0 := r1
                goto .done

            .recv_try:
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
                movi @a1, H_BLOCK_SRC
                addr @a2, blk_chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    goto .got_resp
                end
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, blk_port_h
                    a1 = mem64[t0]
                    addr @a2, blk_port_event_buf
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    addr @t0, blk_port_event_buf
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 &= ipc.SIG_PEER_CLOSED
                    if t1 ~= 0 then
                        movi @r0, err.ERR_DEVICE_LOST
                        goto .done
                    end
                    goto .recv_try
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    movi @r0, err.ERR_DEVICE_LOST
                    goto .done
                end
                r0 := r1
                goto .done

            .got_resp:
                addr @t0, blk_resp_buf
                t1:32 = mem32[t0 + drv.DrvBlkResp.magic]
                movi @a0, drv.DRV_BLK_MAGIC
                if t1:32 ~= a0:32 then
                    movi @r0, err.ERR_IO
                    goto .done
                end
                t1 = mem64[t0 + drv.DrvBlkResp.seq]
                if t1 ~= seq_s then
                    movi @r0, err.ERR_IO
                    goto .done
                end
                r0:32 = mem32[t0 + drv.DrvBlkResp.status]
                t1 := r0
                t1 >>= 31
                if t1 ~= 0 then
                    movi @t1, -4294967296
                    r0 |= t1
                    goto .done
                end
                if op_s == drv.DRV_BLK_OP_READ then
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

    // blk_read_blocks(ctx=arg0, logical_sector=arg1, count=arg2, dst=arg3) -> ret0=i32
    align 4
    blk_read_blocks:
        do
            let cur_sec @ abi.s0, rem_secs @ abi.s1, dst_ptr @ abi.s2, sec_bytes @ abi.s3, sub_i @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a2 == 0 then
                r0 = err.OK
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cur_sec := a1
                rem_secs := a2
                dst_ptr := a3
                invoke logical_sector_bytes
                sec_bytes := r0

                addr @t0, blk_is_channel
                t0 = mem64[t0]
                if t0 ~= 0 then
                    // BLK1 ChannelEnd path: translate logical sector to 512B hardware sectors
                    while rem_secs ~= 0 do
                        // Compute hw_lba = cur_sec * (sec_bytes / 512)
                        t0 := sec_bytes
                        t0 >>= 9
                        sub_i = 0
                        while sub_i <u t0 do
                            a1 := cur_sec
                            a1 *= t0
                            a1 += sub_i
                            a0 = drv.DRV_BLK_OP_READ
                            a2 := dst_ptr
                            invoke blk_chan_rpc
                            if r0 ~= err.OK then
                                goto .done
                            end
                            dst_ptr += devt.BLOCK_SECTOR_BYTES
                            sub_i += 1
                            t0 := sec_bytes
                            t0 >>= 9
                        end
                        cur_sec += 1
                        rem_secs -= 1
                    end
                    r0 = err.OK
                    goto .done
                end

                // Direct kernel OBJ_DEVICE BlockVolume path (DMA bounce buffer)
                while rem_secs ~= 0 do
                    addr @t0, io_submit_buf
                    t1 = KEY_BLOCK_IO
                    mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                    movi @t1, H_BLOCK_SRC
                    mem64[t0 + ipc.IoSubmitEntry.target] = t1
                    addr @t1, io_bounce_dma_h
                    t1 = mem64[t1]
                    mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                    t1 = ipc.IO_OP_READ
                    mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                    t1 = 0
                    mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                    mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                    a0 := cur_sec
                    a0 *= sec_bytes
                    mem64[t0 + ipc.IoSubmitEntry.target_off] = a0
                    mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                    mem64[t0 + ipc.IoSubmitEntry.len] = sec_bytes
                    mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                    a0 = sc.SYS_PORT_SUBMIT_BATCH
                    addr @t1, blk_port_h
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

                    invoke wait_block_io_done
                    if r0 ~= err.OK then
                        goto .done
                    end

                    a0 = sc.SYS_DMABUF_SYNC
                    addr @t1, io_bounce_dma_h
                    a1 = mem64[t1]
                    a2 = 0
                    a3 := sec_bytes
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
                    a2 := sec_bytes
                    invoke mem.copy

                    cur_sec += 1
                    rem_secs -= 1
                    dst_ptr += sec_bytes
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // blk_write_blocks(ctx=arg0, logical_sector=arg1, count=arg2, src=arg3, flags=arg4) -> ret0=i32
    align 4
    blk_write_blocks:
        do
            let cur_sec @ abi.s0, rem_secs @ abi.s1, src_ptr @ abi.s2, sec_bytes @ abi.s3, sub_i @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a2 == 0 then
                r0 = err.OK
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cur_sec := a1
                rem_secs := a2
                src_ptr := a3
                invoke logical_sector_bytes
                sec_bytes := r0

                addr @t0, blk_is_channel
                t0 = mem64[t0]
                if t0 ~= 0 then
                    while rem_secs ~= 0 do
                        t0 := sec_bytes
                        t0 >>= 9
                        sub_i = 0
                        while sub_i <u t0 do
                            a1 := cur_sec
                            a1 *= t0
                            a1 += sub_i
                            a0 = drv.DRV_BLK_OP_WRITE
                            a2 := src_ptr
                            invoke blk_chan_rpc
                            if r0 ~= err.OK then
                                goto .done
                            end
                            src_ptr += devt.BLOCK_SECTOR_BYTES
                            sub_i += 1
                            t0 := sec_bytes
                            t0 >>= 9
                        end
                        cur_sec += 1
                        rem_secs -= 1
                    end
                    r0 = err.OK
                    goto .done
                end

                while rem_secs ~= 0 do
                    addr @t1, io_bounce_va
                    a0 = mem64[t1]
                    a1 := src_ptr
                    a2 := sec_bytes
                    invoke mem.copy

                    a0 = sc.SYS_DMABUF_SYNC
                    addr @t1, io_bounce_dma_h
                    a1 = mem64[t1]
                    a2 = 0
                    a3 := sec_bytes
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
                    movi @t1, H_BLOCK_SRC
                    mem64[t0 + ipc.IoSubmitEntry.target] = t1
                    addr @t1, io_bounce_dma_h
                    t1 = mem64[t1]
                    mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                    t1 = ipc.IO_OP_WRITE
                    mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                    t1 = 0
                    mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                    mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                    a0 := cur_sec
                    a0 *= sec_bytes
                    mem64[t0 + ipc.IoSubmitEntry.target_off] = a0
                    mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                    mem64[t0 + ipc.IoSubmitEntry.len] = sec_bytes
                    mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                    a0 = sc.SYS_PORT_SUBMIT_BATCH
                    addr @t1, blk_port_h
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

                    invoke wait_block_io_done
                    if r0 ~= err.OK then
                        goto .done
                    end

                    cur_sec += 1
                    rem_secs -= 1
                    src_ptr += sec_bytes
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // blk_flush_media(ctx=arg0) -> ret0=i32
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
                movi @t1, H_BLOCK_SRC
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
                addr @t1, blk_port_h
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
                invoke wait_block_io_done
            .done:
            end
            ret
        end

    // send_osp_reply(arg0=byte_count) -> ret0=err.OK or negative
    align 4
    send_osp_reply:
        do
            let nbytes @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, align 16
                nbytes := a0
                addr @t0, osp_desc_buf
                addr @t1, osp_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = nbytes:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_OSP_CLIENT
                addr @a2, osp_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                r0 := r1
            end
            ret
        end

    // ========================================================================
    // Main Entrypoint & Single Port-Blocked 0% Idle CPU Event Loop
    // ========================================================================

    align 4
    _start:
        do
            let blk_rights @ abi.s0, read_only @ abi.s1, rx_len @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                // 1. Inspect Slot 3 (H_BLOCK_SRC): detect OBJ_DEVICE vs BLK1 OBJ_CHANNEL_END
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_BLOCK_SRC
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end

                blk_rights := r0
                blk_rights >>= 16
                // Determine read-only policy from Slot 3 rights (noexec ALWAYS enforced!)
                read_only = 1
                movi @t0, fat32.DEFAULT_SHIM_RIGHTS_RO
                t1 := blk_rights
                t1 &= typ.RIGHT_WRITE
                if t1 ~= 0 then
                    read_only = 0
                    movi @t0, fat32.DEFAULT_SHIM_RIGHTS_RW
                end
                addr @t1, session_rights
                mem32[t1] = t0:32

                t0 := r0
                movi @t1, 0xFFFF
                t0 &= t1
                if t0 == typ.OBJ_CHANNEL_END then
                    t1 = 1
                    addr @a0, blk_is_channel
                    mem64[a0] = t1
                    goto .init_blk_chan
                end
                if t0 ~= typ.OBJ_DEVICE then
                    a0 = 1
                    invoke exit_shim
                end

                // Direct kernel BlockVolume setup
                a0 = sc.SYS_DEV_QUERY
                movi @a1, H_BLOCK_SRC
                addr @a2, dev_info_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end
                addr @t0, dev_info_buf
                t1:32 = mem32[t0 + devt.DevInfo.kind]
                if t1:32 ~= devt.DEV_KIND_BLK then
                    a0 = 1
                    invoke exit_shim
                end
                t1 = mem64[t0 + devt.DevInfo.cap_bytes]
                addr @a0, blk_cap_bytes
                mem64[a0] = t1
                t1 = devt.BLOCK_SECTOR_BYTES
                addr @a0, hw_block_bytes
                mem32[a0] = t1:32

                // Create block completion Port + 16 KiB DMA bounce buffer
                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = BLK_PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end
                addr @t0, blk_port_h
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
                    invoke exit_shim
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
                    invoke exit_shim
                end
                addr @t0, io_bounce_va
                mem64[t0] = r0

                a0 = sc.SYS_DMABUF_CREATE
                addr @t0, io_bounce_vmo_h
                a1 = mem64[t0]
                a2 = 0
                movi @a3, IO_BOUNCE_BYTES
                a4 = devt.DMA_DIR_BIDIR
                movi @a5, H_BLOCK_SRC
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end
                addr @t0, io_bounce_dma_h
                mem64[t0] = r0
                goto .mount_volume

            .init_blk_chan:
                // Create dedicated Port for synchronous BLK1 replies and bind H_BLOCK_SRC
                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = BLK_PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end
                addr @t0, blk_port_h
                mem64[t0] = r0

                a1 := r0
                a0 = sc.SYS_PORT_BIND
                movi @a2, H_BLOCK_SRC
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_BLK_CHAN_RX
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end

                // Query BLK1 capacity via DRV_BLK_OP_INFO
                a0 = drv.DRV_BLK_OP_INFO
                a1 = 0
                a2 = 0
                invoke blk_chan_rpc
                if r0 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end
                addr @t0, blk_resp_buf
                t1 = mem64[t0 + drv.DrvBlkResp.cap_sectors]
                addr @a0, blk_cap_sectors
                mem64[a0] = t1
                t1 <<= 9
                addr @a0, blk_cap_bytes
                mem64[a0] = t1
                t1 = devt.BLOCK_SECTOR_BYTES
                addr @a0, hw_block_bytes
                mem32[a0] = t1:32

            .mount_volume:
                // 2. Wire StorageBackend and mount FAT32 with strict hostile-BPB validation
                addr @t0, storage_backend
                t1 = 0
                mem64[t0 + storage_io.StorageBackend.context] = t1
                addr @t1, blk_read_blocks
                mem64[t0 + storage_io.StorageBackend.read_blocks_fn] = t1
                addr @t1, blk_write_blocks
                mem64[t0 + storage_io.StorageBackend.write_blocks_fn] = t1
                addr @t1, blk_flush_media
                mem64[t0 + storage_io.StorageBackend.flush_media_fn] = t1
                t1 = 0
                mem64[t0 + storage_io.StorageBackend.discard_blocks_fn] = t1
                mem64[t0 + storage_io.StorageBackend.allocate_memory_fn] = t1
                mem64[t0 + storage_io.StorageBackend.free_memory_fn] = t1
                mem64[t0 + storage_io.StorageBackend.now_nanoseconds_fn] = t1

                addr @a0, fat32_vol
                addr @a1, storage_backend
                addr @t0, hw_block_bytes
                a2:32 = mem32[t0]
                addr @t0, blk_cap_bytes
                a3 = mem64[t0]
                a4 := read_only
                invoke fat32.fat32_mount_bpb
                if r0 ~= format.STATUS_OK then
                    a0 = 2
                    invoke exit_shim
                end

                // 3. Create OSP v1 event Port and bind Slot 4 (H_OSP_CLIENT)
                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end
                addr @t0, service_port_h
                mem64[t0] = r0

                a1 := r0
                a0 = sc.SYS_PORT_BIND
                movi @a2, H_OSP_CLIENT
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_OSP_CLIENT
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end

                // 4. Single Port-blocked 0% idle CPU event loop
            .serve_loop:
                // Drain any pending OSP v1 request before sleeping on Port
                addr @t0, osp_desc_buf
                addr @t1, osp_rx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr @t1, osp_rx_handles
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = ipc.CHAN_MAX_MSG_HANDLES
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_OSP_CLIENT
                addr @a2, osp_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    goto .dispatch_req
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    a0 = 0
                    invoke exit_shim
                end
                movi @t0, err.ERR_AGAIN
                if r1 ~= t0 then
                    a0 = 1
                    invoke exit_shim
                end

                // Block with infinite timeout (0% idle CPU!)
                a0 = sc.SYS_PORT_WAIT
                addr @t0, service_port_h
                a1 = mem64[t0]
                addr @a2, port_event_buf
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_shim
                end
                addr @t0, port_event_buf
                t1 = mem64[t0 + ipc.PortEvent.result0]
                t1 &= ipc.SIG_PEER_CLOSED
                if t1 ~= 0 then
                    // Drain any final queued message before exiting
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 &= ipc.SIG_READABLE
                    if t1 == 0 then
                        a0 = 0
                        invoke exit_shim
                    end
                end
                goto .serve_loop

            .dispatch_req:
                addr @t0, osp_desc_buf
                rx_len:32 = mem32[t0 + ipc.ChanMsgDesc.bytes_len]

                addr @t0, dispatch_ctx
                addr @t1, session_rights
                t1:32 = mem32[t1]
                mem32[t0 + fat32.DispatchContext.session_rights] = t1:32
                t1 = 0
                mem32[t0 + fat32.DispatchContext.unmount_flag] = t1:32
                addr @t1, osp_rx_buf
                mem64[t0 + fat32.DispatchContext.request_buffer] = t1
                mem32[t0 + fat32.DispatchContext.request_bytes] = rx_len:32
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[t0 + fat32.DispatchContext.reply_capacity] = t1:32
                addr @t1, osp_tx_buf
                mem64[t0 + fat32.DispatchContext.reply_buffer] = t1
                t1 = 0
                mem32[t0 + fat32.DispatchContext.out_reply_bytes] = t1:32
                mem32[t0 + fat32.DispatchContext.reserved] = t1:32

                addr @a0, fat32_vol
                addr @a1, dispatch_ctx
                invoke fat32.fat32_handle_request

                addr @t0, dispatch_ctx
                a0:32 = mem32[t0 + fat32.DispatchContext.out_reply_bytes]
                if a0 ~= 0 then
                    invoke send_osp_reply
                end

                addr @t0, dispatch_ctx
                t1:32 = mem32[t0 + fat32.DispatchContext.unmount_flag]
                if t1 ~= 0 then
                    a0 = 0
                    invoke exit_shim
                end
                goto .serve_loop
            end
        end

    emit usys.text
    emit blake3.text
    emit aead.text
    emit lz4.text
    emit mem.text
    emit crypto.text
    emit storage_io.text
    emit format.text
    emit protocol.text
    emit shim_sdk.text
    emit fat32.text
end

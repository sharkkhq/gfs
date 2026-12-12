// user/gfs/service/volumes.asm — Ruby Zero-Trust External Volume Supervisor & /Volumes OSP v1 Router (volumes.exe)
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, pure integer (`--no-simd`), W^X EXE1 (0 RWX pages).
// Plain English inside and out. Zero C-isms. 0% idle CPU (single SYS_PORT_WAIT event loop).
//
// Pre-wired Handle Slots:
//   Slot 0 = H_SELF_PROC   (OBJ_PROC)
//   Slot 1 = H_SELF_SPACE  (OBJ_VMSPACE)
//   Slot 2 = H_SELF_JOB    (OBJ_JOB)
//   Slot 3 = H_VOL_SYSTEM  (optional RO Storage ChannelEnd anchored to /System)
//   Slot 4 = H_VOL_OSP     (OSP v1 "GSTOR001" client/broker ChannelEnd serving /Volumes)
//   Slot 5 = H_VOL_BLK     (optional secondary DEV_KIND_BLK or xhci.exe INP1 ChannelEnd)
//   Slot 6 = H_VOL_LOG     (optional serial log ByteStream)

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
import "user/lib/driver.asm" as drv
import "user/gfs/core/format.asm" as format
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/protocol/storage_protocol.asm" as protocol
import "user/gfs/shim/shim_sdk.asm" as shim_sdk
import "user/gfs/service/volumes_core.asm" as volumes

if_arch x86
    bits 64
end

export _start

// ============================================================================
// Handle Slots, Quotas & Wire Constants
// ============================================================================

H_SELF_PROC               = pcon.H_SLOT_SELF_PROC       // Slot 0
H_SELF_SPACE              = pcon.H_SLOT_SELF_SPACE      // Slot 1
H_SELF_JOB                = pcon.H_SLOT_SELF_JOB        // Slot 2
H_VOL_SYSTEM              = (1 << 16) | 3               // Slot 3 = optional /System RO OSP v1 ChannelEnd
H_VOL_OSP                 = (1 << 16) | 4               // Slot 4 = /Volumes OSP v1 ChannelEnd
H_VOL_BLK                 = (1 << 16) | 5               // Slot 5 = optional DEV_KIND_BLK or xhci INP1 ChannelEnd
H_VOL_LOG                 = (1 << 16) | 6               // Slot 6 = optional serial log ByteStream

MAX_OSP_CLIENTS           = 16
MAX_PROBE_PARTITIONS      = 16
PORT_CAPACITY             = ipc.PORT_MAX_CQ             // 64
SYNC_PORT_CAPACITY        = 4
IO_BOUNCE_BYTES           = 16384                       // 16 KiB DMA bounce buffer
SHIM_JOB_MEM_LIMIT        = 16777216                    // 16 MiB confined shim Job memory cap
SHIM_JOB_MAX_HANDLES      = 16                          // 16 handle cap per shim Job
SHIM_MAX_EXE_BYTES        = 1048576                     // 1 MiB ceiling for fat32.shim/main.exe
SYS_READ_CHUNK_BYTES      = 3072                        // Inline OSP READ_BYTES chunk (< 3840)

BLK_KIND_NONE             = 0
BLK_KIND_DEV              = 1
BLK_KIND_XHCI             = 2

// Disjoint Port correlation keys
KEY_BLK_HOTPLUG           = 1
KEY_OSP_CLIENT_BASE       = 0x100                       // +0..15
KEY_BLK_PROXY_BASE        = 0x200                       // +0..15
KEY_SHIM_PROC_BASE        = 0x300                       // +0..15
KEY_SHIM_OSP_BASE         = 0x400                       // +0..15

// xHCI INP1 wire protocol (matching user/drivers/xhci/xhci.asm)
DRV_XHCI_MAGIC            = 0x31504E49                  // "INP1" LE
DRV_XHCI_OP_INFO          = 1
DRV_XHCI_OP_ENUMERATE     = 3
DRV_XHCI_OP_MSC_READ      = 4
DRV_XHCI_OP_MSC_WRITE     = 5
DRV_XHCI_OP_MSC_FLUSH     = 6
DRV_XHCI_OP_HOTPLUG_POLL  = 7

struct DrvXhciReq, layout=c
    magic:      u32
    op:         u16
    flags:      u16
    seq:        u64
end
assert DrvXhciReq.SIZE == 16

struct DrvXhciResp, layout=c
    magic:            u32
    status:           i32
    max_slots:        u16
    max_ports:        u16
    connected_ports:  u16
    last_cc:          u16
    gen:              u32
    noop_completions: u32
    seq:              u64
end
assert DrvXhciResp.SIZE == 32

struct DrvXhciEnumSummary, layout=c
    dev_count:        u32
    hid_count:        u32
    msc_count:        u32
    total_hid_fields: u32
    msc_blocks:       u64
    msc_block_bytes:  u32
    hid_flags:        u32
end
assert DrvXhciEnumSummary.SIZE == 32

struct OspClientSlot, layout=c
    chan_h:     u64
    rights:     u32
    active:     u32
    reserved:   u64
end
assert OspClientSlot.SIZE == 24

// ============================================================================
// Read-Only Data (W^X SEG_RO)
// ============================================================================

region rodata, alloc, align=8
    str_banner:       byte "[volumes] zero-trust /Volumes OSP v1 supervisor online\n"
    STR_BANNER_LEN    = 55
    str_mounted:      byte "[volumes] mounted external FAT32 volume\n"
    STR_MOUNTED_LEN   = 40
    str_unmounted:    byte "[volumes] unmounted volume & killed shim job\n"
    STR_UNMOUNTED_LEN = 45
    str_shims:        byte "Shims"
    str_fat32_shim:   byte "fat32.shim"
    str_main_exe:     byte "main.exe"
    str_fat32_name:   byte "fat32.shim"
    str_default_lbl:  byte "FAT32"
end

// ============================================================================
// Zero-Initialized BSS State (W^X SEG_RW)
// ============================================================================

region bss, write, nobits, align=16
    service_port_h:     reserve u64
    blk_port_h:         reserve u64
    sys_port_h:         reserve u64
    has_log:            reserve u64
    has_system_chan:    reserve u64
    blk_kind:           reserve u64
    blk_read_only:      reserve u64
    blk_total_sectors:  reserve u64
    hw_block_bytes:     reserve u32
    _pad_hw:            reserve u32
    io_bounce_vmo_h:    reserve u64
    io_bounce_dma_h:    reserve u64
    io_bounce_va:       reserve u64
    fat32_shim_vmo_h:   reserve u64
    rpc_seq:            reserve u64
    osp_req_seq:        reserve u64

    dev_info_buf:       reserve u8[devt.DevInfo.SIZE]
    io_submit_buf:      reserve u8[ipc.IoSubmitEntry.SIZE]
    port_event_buf:     reserve u8[ipc.PortEvent.SIZE]
    sync_event_buf:     reserve u8[ipc.PortEvent.SIZE]
    chan_desc_buf:      reserve u8[ipc.ChanMsgDesc.SIZE]
    rx_handles_buf:     reserve u64[ipc.CHAN_MAX_MSG_HANDLES]
    tx_handles_buf:     reserve u64[ipc.CHAN_MAX_MSG_HANDLES]

    xhci_req_buf:       reserve u8[DrvXhciReq.SIZE + 4096]
    xhci_resp_buf:      reserve u8[DrvXhciResp.SIZE + 4096]

    blk_proxy_req_buf:  reserve u8[drv.DrvBlkReq.SIZE + devt.BLOCK_SECTOR_BYTES]
    blk_proxy_resp_buf: reserve u8[drv.DrvBlkResp.SIZE + devt.BLOCK_SECTOR_BYTES]

    osp_rx_buf:         reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    osp_tx_buf:         reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    sys_tx_buf:         reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    sys_rx_buf:         reserve u8[ipc.CHAN_MAX_MSG_BYTES]

    sector0_buf:        reserve u8[4096]
    gpt_header_buf:     reserve u8[4096]
    gpt_entries_buf:    reserve u8[16384]
    gpt_info_buf:       reserve u8[volumes.GptHeaderInfo.SIZE]
    probe_head_buf:     reserve u8[4096]
    probe_window_buf:   reserve u8[volumes.ProbeWindow.SIZE]
    part_descs_buf:     reserve u8[volumes.PartitionDescriptor.SIZE * MAX_PROBE_PARTITIONS]
    label_scratch:      reserve u8[64]

    quota_buf:          reserve u8[st.JobQuotaDesc.SIZE]
    grants_buf:         reserve u8[st.HandleGrant.SIZE * 2]
    spawn_desc_buf:     reserve u8[st.ProcSpawnDesc.SIZE]

    router_state:       reserve u8[volumes.VolumesRouter.SIZE]
    dispatch_ctx:       reserve u8[volumes.RouterDispatchContext.SIZE]
    osp_clients:        reserve u8[OspClientSlot.SIZE * MAX_OSP_CLIENTS]
end

// ============================================================================
// Machine-Checked Dual-Arch Contracts
// ============================================================================

contract log_msg
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

contract close_handle_if_valid
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

contract make_chan_pair
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

contract wait_blk_port_io
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

contract xhci_inp1_rpc
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract raw_blk_read_sector
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract raw_blk_write_sector
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract raw_blk_flush
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 160
    stack_net 0
end

contract sys_osp_rpc
    inputs    abi.arg0
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

contract sys_open_child
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract load_fat32_shim_vmo
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 320
    stack_net 0
end

contract service_blk_proxy_slot
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 288
    stack_net 0
end

contract teardown_volume
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract teardown_all_volumes
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract forward_osp_to_shim
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 384
    stack_net 0
end

contract spawn_and_mount_fat32_slice
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract probe_and_mount_device
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

contract handle_osp_client
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

// ============================================================================
// Executable Code (W^X SEG_RX)
// ============================================================================

region text, exec, align=16

    // exit_service(arg0=code) — never returns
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
            .hang:
                a0 = sc.SYS_THREAD_YIELD
                a1 = 0
                invoke usys.u_syscall5
                goto .hang
        end

    // log_msg(arg0=ptr, arg1=len)
    align 4
    log_msg:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0
            addr @t0, has_log
            t0 = mem64[t0]
            if t0 == 0 then
                ret
            end
            frame save abi.lr, align 16
                a3 := a1
                a2 := a0
                a0 = sc.SYS_STREAM_WRITE
                movi @a1, H_VOL_LOG
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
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

    // make_chan_pair(arg0=out_end0_p, arg1=out_end1_p) -> ret0=err
    align 4
    make_chan_pair:
        do
            let p0 @ abi.s0, p1 @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, locals(ends: u64[2]), align 16
                p0 := a0
                p1 := a1
                a0 = sc.SYS_CHAN_CREATE
                movi @a1, H_SELF_JOB
                a2 = 32
                a3 = 0
                addr_stack @a4, frame.ends
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    addr_stack @t0, frame.ends
                    a0 = mem64[t0 + 0]
                    mem64[p0] = a0
                    a0 = mem64[t0 + 8]
                    mem64[p1] = a0
                end
                r0 := r1
            end
            ret
        end

    // wait_blk_port_io() -> ret0=err (sign-extended PortEvent.status)
    align 4
    wait_blk_port_io:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, align 16
                a0 = sc.SYS_PORT_WAIT
                addr @t0, blk_port_h
                a1 = mem64[t0]
                addr @a2, sync_event_buf
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                addr @t0, sync_event_buf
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

    // xhci_inp1_rpc(arg0=op, arg1=seq_or_lba, arg2=wr_ptr, arg3=rd_ptr) -> ret0=err
    align 4
    xhci_inp1_rpc:
        do
            let op_s @ abi.s0, seq_s @ abi.s1, wr_s @ abi.s2, rd_s @ abi.s3, rlen_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                op_s := a0
                seq_s := a1
                wr_s := a2
                rd_s := a3

                addr @t0, xhci_req_buf
                movi @t1, DRV_XHCI_MAGIC
                mem32[t0 + DrvXhciReq.magic] = t1:32
                mem16[t0 + DrvXhciReq.op] = op_s
                t1 = 0
                mem16[t0 + DrvXhciReq.flags] = t1
                mem64[t0 + DrvXhciReq.seq] = seq_s

                rlen_s = DrvXhciReq.SIZE
                if op_s == DRV_XHCI_OP_MSC_WRITE then
                    addr @a0, xhci_req_buf
                    a0 += DrvXhciReq.SIZE
                    a1 := wr_s
                    addr @t0, hw_block_bytes
                    a2:32 = mem32[t0]
                    invoke mem.copy
                    addr @t0, hw_block_bytes
                    t1:32 = mem32[t0]
                    rlen_s += t1
                end

                addr @t0, chan_desc_buf
                addr @t1, xhci_req_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = rlen_s:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_VOL_BLK
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    movi @t0, err.ERR_PEER_CLOSED
                    if r1 == t0 then
                        movi @r0, err.ERR_DEVICE_LOST
                    else
                        r0 := r1
                    end
                    goto .done
                end

            .recv_loop:
                addr @t0, chan_desc_buf
                addr @t1, xhci_resp_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr @t1, rx_handles_buf
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                movi @t1, DrvXhciResp.SIZE + 4096
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = ipc.CHAN_MAX_MSG_HANDLES
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_VOL_BLK
                addr @a2, chan_desc_buf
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
                    addr @a2, sync_event_buf
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    addr @t0, sync_event_buf
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 &= ipc.SIG_PEER_CLOSED
                    if t1 ~= 0 then
                        movi @r0, err.ERR_DEVICE_LOST
                        goto .done
                    end
                    goto .recv_loop
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    movi @r0, err.ERR_DEVICE_LOST
                else
                    r0 := r1
                end
                goto .done

            .got_resp:
                addr @t0, xhci_resp_buf
                t1:32 = mem32[t0 + DrvXhciResp.magic]
                movi @a0, DRV_XHCI_MAGIC
                if t1:32 ~= a0:32 then
                    movi @r0, err.ERR_IO
                    goto .done
                end
                r0:32 = mem32[t0 + DrvXhciResp.status]
                t1 := r0
                t1 >>= 31
                if t1 ~= 0 then
                    movi @t1, -4294967296
                    r0 |= t1
                    goto .done
                end
                if op_s == DRV_XHCI_OP_MSC_READ then
                    if rd_s ~= 0 then
                        a0 := rd_s
                        addr @a1, xhci_resp_buf
                        a1 += DrvXhciResp.SIZE
                        addr @t0, hw_block_bytes
                        a2:32 = mem32[t0]
                        invoke mem.copy
                    end
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // raw_blk_read_sector(arg0=lba, arg1=dst_ptr) -> ret0=err
    align 4
    raw_blk_read_sector:
        do
            let lba_s @ abi.s0, dst_s @ abi.s1, bsz_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                lba_s := a0
                dst_s := a1
                addr @t0, hw_block_bytes
                bsz_s:32 = mem32[t0]
                if bsz_s == 0 then
                    bsz_s = devt.BLOCK_SECTOR_BYTES
                end

                addr @t0, blk_kind
                t0 = mem64[t0]
                if t0 == BLK_KIND_XHCI then
                    a0 = DRV_XHCI_OP_MSC_READ
                    a1 := lba_s
                    a2 = 0
                    a3 := dst_s
                    invoke xhci_inp1_rpc
                    goto .done
                end
                if t0 ~= BLK_KIND_DEV then
                    movi @r0, err.ERR_DEVICE_LOST
                    goto .done
                end

                addr @t0, io_submit_buf
                t1 = 1
                mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                movi @t1, H_VOL_BLK
                mem64[t0 + ipc.IoSubmitEntry.target] = t1
                addr @t1, io_bounce_dma_h
                t1 = mem64[t1]
                mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                t1 = ipc.IO_OP_READ
                mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                t1 = 0
                mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                a0 := lba_s
                a0 *= bsz_s
                mem64[t0 + ipc.IoSubmitEntry.target_off] = a0
                mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                mem64[t0 + ipc.IoSubmitEntry.len] = bsz_s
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

                invoke wait_blk_port_io
                if r0 ~= err.OK then
                    goto .done
                end

                a0 = sc.SYS_DMABUF_SYNC
                addr @t1, io_bounce_dma_h
                a1 = mem64[t1]
                a2 = 0
                a3 := bsz_s
                a4 = devt.DMA_SYNC_FOR_CPU
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end

                a0 := dst_s
                addr @t1, io_bounce_va
                a1 = mem64[t1]
                a2 := bsz_s
                invoke mem.copy
                r0 = err.OK
            .done:
            end
            ret
        end

    // raw_blk_write_sector(arg0=lba, arg1=src_ptr) -> ret0=err
    align 4
    raw_blk_write_sector:
        do
            let lba_s @ abi.s0, src_s @ abi.s1, bsz_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                lba_s := a0
                src_s := a1
                addr @t0, hw_block_bytes
                bsz_s:32 = mem32[t0]
                if bsz_s == 0 then
                    bsz_s = devt.BLOCK_SECTOR_BYTES
                end

                addr @t0, blk_kind
                t0 = mem64[t0]
                if t0 == BLK_KIND_XHCI then
                    a0 = DRV_XHCI_OP_MSC_WRITE
                    a1 := lba_s
                    a2 := src_s
                    a3 = 0
                    invoke xhci_inp1_rpc
                    goto .done
                end
                if t0 ~= BLK_KIND_DEV then
                    movi @r0, err.ERR_DEVICE_LOST
                    goto .done
                end

                addr @t1, io_bounce_va
                a0 = mem64[t1]
                a1 := src_s
                a2 := bsz_s
                invoke mem.copy

                a0 = sc.SYS_DMABUF_SYNC
                addr @t1, io_bounce_dma_h
                a1 = mem64[t1]
                a2 = 0
                a3 := bsz_s
                a4 = devt.DMA_SYNC_FOR_DEV
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end

                addr @t0, io_submit_buf
                t1 = 1
                mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                movi @t1, H_VOL_BLK
                mem64[t0 + ipc.IoSubmitEntry.target] = t1
                addr @t1, io_bounce_dma_h
                t1 = mem64[t1]
                mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                t1 = ipc.IO_OP_WRITE
                mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                t1 = 0
                mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                a0 := lba_s
                a0 *= bsz_s
                mem64[t0 + ipc.IoSubmitEntry.target_off] = a0
                mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                mem64[t0 + ipc.IoSubmitEntry.len] = bsz_s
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

                invoke wait_blk_port_io
            .done:
            end
            ret
        end

    // raw_blk_flush() -> ret0=err
    align 4
    raw_blk_flush:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
                addr @t0, blk_kind
                t0 = mem64[t0]
                if t0 == BLK_KIND_XHCI then
                    a0 = DRV_XHCI_OP_MSC_FLUSH
                    a1 = 0
                    a2 = 0
                    a3 = 0
                    invoke xhci_inp1_rpc
                    goto .done
                end
                if t0 ~= BLK_KIND_DEV then
                    movi @r0, err.ERR_DEVICE_LOST
                    goto .done
                end

                addr @t0, io_submit_buf
                t1 = 1
                mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                movi @t1, H_VOL_BLK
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
                invoke wait_blk_port_io
            .done:
            end
            ret
        end

    // sys_osp_rpc(arg0=req_bytes) -> (ret0=rx_bytes, ret1=err)
    align 4
    sys_osp_rpc:
        do
            let req_len @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, align 16
                req_len := a0
                addr @t0, chan_desc_buf
                addr @t1, sys_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = req_len:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_VOL_SYSTEM
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = 0
                    goto .done
                end

            .rx_loop:
                addr @t0, chan_desc_buf
                addr @t1, sys_rx_buf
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
                movi @a1, H_VOL_SYSTEM
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    movi @t0, 0xFFFFFFFF
                    r0 &= t0
                    r1 = err.OK
                    goto .done
                end
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, sys_port_h
                    a1 = mem64[t0]
                    addr @a2, sync_event_buf
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 = 0
                        goto .done
                    end
                    addr @t0, sync_event_buf
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 &= ipc.SIG_PEER_CLOSED
                    if t1 ~= 0 then
                        r0 = 0
                        movi @r1, err.ERR_PEER_CLOSED
                        goto .done
                    end
                    goto .rx_loop
                end
                r0 = 0
            .done:
            end
            ret
        end

    // sys_open_child(arg0=parent_id, arg1=name_ptr, arg2=name_len) -> (ret0=child_id, ret1=err)
    align 4
    sys_open_child:
        do
            let parent_s @ abi.s0, nptr_s @ abi.s1, nlen_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                parent_s := a0
                nptr_s := a1
                nlen_s := a2

                addr @a0, sys_tx_buf
                a1 = protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE
                invoke mem.zero

                addr @a0, sys_tx_buf
                invoke protocol.write_protocol_magic

                addr @t0, osp_req_seq
                t1 = mem64[t0]
                t1 += 1
                mem64[t0] = t1

                addr @t0, sys_tx_buf
                mem64[t0 + protocol.MessageHeader.request_id] = t1
                mem64[t0 + protocol.MessageHeader.object_id] = parent_s
                t1 = protocol.OPERATION_OPEN_CHILD
                mem16[t0 + protocol.MessageHeader.operation] = t1
                t1 = protocol.MESSAGE_FLAG_INLINE_DATA
                mem16[t0 + protocol.MessageHeader.flags] = t1
                t1 = protocol.OpenChildRequest.SIZE
                t1 += nlen_s
                mem32[t0 + protocol.MessageHeader.payload_bytes] = t1:32

                // OpenChildRequest at +48
                t0 += protocol.MessageHeader.SIZE
                movi @t1, volumes.DEFAULT_VOLUMES_RIGHTS_RO
                mem32[t0 + protocol.OpenChildRequest.requested_rights] = t1:32
                mem64[t0 + protocol.OpenChildRequest.name + protocol.NameSpan.byte_count] = nlen_s

                a0 := t0
                a0 += protocol.OpenChildRequest.SIZE
                a1 := nptr_s
                a2 := nlen_s
                invoke mem.copy

                a0 = protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE
                a0 += nlen_s
                invoke sys_osp_rpc
                if r1 ~= err.OK then
                    r0 = 0
                    goto .done
                end
                if r0 <u protocol.MessageHeader.SIZE then
                    r0 = 0
                    movi @r1, err.ERR_IO
                    goto .done
                end
                addr @t0, sys_rx_buf
                t1:32 = mem32[t0 + protocol.MessageHeader.status]
                if t1:32 ~= 0 then
                    r0 = 0
                    movi @r1, err.ERR_NOT_FOUND
                    goto .done
                end
                r0 = mem64[t0 + protocol.MessageHeader.object_id]
                r1 = err.OK
            .done:
            end
            ret
        end

    // load_fat32_shim_vmo() -> ret0=err (loads /System/Shims/fat32.shim/main.exe into sealed executable VmObj)
    align 4
    load_fat32_shim_vmo:
        do
            let file_id @ abi.s0, file_sz @ abi.s1, vmo_h @ abi.s2, map_va @ abi.s3, cur_off @ abi.s4, psz @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                vmo_h = 0
                map_va = 0
                psz = 0

                addr @t0, has_system_chan
                t0 = mem64[t0]
                if t0 == 0 then
                    movi @r0, err.ERR_NOT_FOUND
                    goto .done
                end

                // Open Shims -> fat32.shim -> main.exe
                a0 = 0
                addr @a1, str_shims
                a2 = 5
                invoke sys_open_child
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end

                a0 := r0
                addr @a1, str_fat32_shim
                a2 = 10
                invoke sys_open_child
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end

                a0 := r0
                addr @a1, str_main_exe
                a2 = 8
                invoke sys_open_child
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                file_id := r0

                // GET_OBJECT_INFO to obtain exact main.exe size_bytes
                addr @a0, sys_tx_buf
                a1 = protocol.MessageHeader.SIZE
                invoke mem.zero
                addr @a0, sys_tx_buf
                invoke protocol.write_protocol_magic
                addr @t0, sys_tx_buf
                t1 = 1
                mem64[t0 + protocol.MessageHeader.request_id] = t1
                mem64[t0 + protocol.MessageHeader.object_id] = file_id
                t1 = protocol.OPERATION_GET_OBJECT_INFO
                mem16[t0 + protocol.MessageHeader.operation] = t1

                a0 = protocol.MessageHeader.SIZE
                invoke sys_osp_rpc
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                if r0 <u protocol.MessageHeader.SIZE + protocol.ObjectInfo.SIZE then
                    movi @r0, err.ERR_IO
                    goto .done
                end
                addr @t0, sys_rx_buf
                t1:32 = mem32[t0 + protocol.MessageHeader.status]
                if t1:32 ~= 0 then
                    movi @r0, err.ERR_IO
                    goto .done
                end
                file_sz = mem64[t0 + protocol.MessageHeader.SIZE + protocol.ObjectInfo.size_bytes]
                if file_sz == 0 then
                    movi @r0, err.ERR_INVAL
                    goto .done
                end
                movi @t0, SHIM_MAX_EXE_BYTES
                if file_sz >u t0 then
                    movi @r0, err.ERR_RANGE
                    goto .done
                end

                // Page-align VmObj size
                psz := file_sz
                psz += 4095
                movi @t0, -4096
                psz &= t0

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                a2 := psz
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                vmo_h := r0

                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := vmo_h
                a3 = 0
                a4 := psz
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    r0 := r1
                    goto .fail_cleanup
                end
                map_va := r0

                // Stream file bytes via inline READ_BYTES chunks
                cur_off = 0
                while cur_off <u file_sz do
                    addr @a0, sys_tx_buf
                    a1 = protocol.MessageHeader.SIZE + protocol.TransferRequest.SIZE
                    invoke mem.zero
                    addr @a0, sys_tx_buf
                    invoke protocol.write_protocol_magic
                    addr @t0, sys_tx_buf
                    t1 = 2
                    mem64[t0 + protocol.MessageHeader.request_id] = t1
                    mem64[t0 + protocol.MessageHeader.object_id] = file_id
                    t1 = protocol.OPERATION_READ_BYTES
                    mem16[t0 + protocol.MessageHeader.operation] = t1
                    t1 = protocol.MESSAGE_FLAG_INLINE_DATA
                    mem16[t0 + protocol.MessageHeader.flags] = t1
                    t1 = protocol.TransferRequest.SIZE
                    mem32[t0 + protocol.MessageHeader.payload_bytes] = t1:32

                    // TransferRequest at +48
                    t0 += protocol.MessageHeader.SIZE
                    mem64[t0 + protocol.TransferRequest.object_id] = file_id
                    mem64[t0 + protocol.TransferRequest.file_offset] = cur_off
                    t1 := file_sz
                    t1 -= cur_off
                    movi @a0, SYS_READ_CHUNK_BYTES
                    if t1 >u a0 then
                        t1 := a0
                    end
                    mem64[t0 + protocol.TransferRequest.byte_count] = t1

                    a0 = protocol.MessageHeader.SIZE + protocol.TransferRequest.SIZE
                    invoke sys_osp_rpc
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .fail_cleanup
                    end
                    if r0 <u protocol.MessageHeader.SIZE + protocol.TransferReply.SIZE then
                        movi @r0, err.ERR_IO
                        goto .fail_cleanup
                    end
                    addr @t0, sys_rx_buf
                    t1:32 = mem32[t0 + protocol.MessageHeader.status]
                    if t1:32 ~= 0 then
                        movi @r0, err.ERR_IO
                        goto .fail_cleanup
                    end
                    a2 = mem64[t0 + protocol.MessageHeader.SIZE + protocol.TransferReply.bytes_transferred]
                    if a2 == 0 then
                        movi @r0, err.ERR_IO
                        goto .fail_cleanup
                    end
                    t1 := cur_off
                    t1 += a2
                    if t1 >u file_sz then
                        movi @r0, err.ERR_IO
                        goto .fail_cleanup
                    end
                    a0 := map_va
                    a0 += cur_off
                    addr @a1, sys_rx_buf
                    a1 += protocol.MessageHeader.SIZE + protocol.TransferReply.SIZE
                    invoke mem.copy
                    addr @t0, sys_rx_buf
                    t1 = mem64[t0 + protocol.MessageHeader.SIZE + protocol.TransferReply.bytes_transferred]
                    cur_off += t1
                end

                // Unmap RW view before sealing executable (strict W^X!)
                a0 = sc.SYS_VM_UNMAP
                movi @a1, H_SELF_SPACE
                a2 := map_va
                a3 := psz
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                map_va = 0

                a0 = sc.SYS_VMOBJ_SEAL_EXEC
                a1 := vmo_h
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .fail_cleanup
                end

                addr @t0, fat32_shim_vmo_h
                mem64[t0] = vmo_h
                r0 = err.OK
                goto .done

            .fail_cleanup:
                a0 := map_va
                if a0 ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := map_va
                    a3 := psz
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                a0 := vmo_h
                invoke close_handle_if_valid
                movi @r0, err.ERR_IO
            .done:
            end
            ret
        end

    // service_blk_proxy_slot(arg0=vol_idx 0..15) -> ret0=err (ERR_AGAIN if no msg, ERR_DEVICE_LOST on unplug)
    align 4
    service_blk_proxy_slot:
        do
            let slot_p @ abi.s0, blk_h @ abi.s1, op_s @ abi.s2, lba_s @ abi.s3, seq_s @ abi.s4, resp_len @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                a1 := a0
                a1 += 1
                addr @a0, router_state
                invoke volumes.volumes_router_get_slot
                if r0 == 0 then
                    movi @r0, err.ERR_AGAIN
                    goto .done
                end
                slot_p := r0
                blk_h = mem64[slot_p + volumes.MountedVolume.blk_proxy_chan_h]
                if blk_h == 0 then
                    movi @r0, err.ERR_AGAIN
                    goto .done
                end

                addr @t0, chan_desc_buf
                addr @t1, blk_proxy_req_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr @t1, rx_handles_buf
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                t1 = drv.DrvBlkReq.SIZE + devt.BLOCK_SECTOR_BYTES
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = ipc.CHAN_MAX_MSG_HANDLES
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                a1 := blk_h
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end

                addr @t0, blk_proxy_req_buf
                t1:32 = mem32[t0 + drv.DrvBlkReq.magic]
                movi @a0, drv.DRV_BLK_MAGIC
                if t1:32 ~= a0:32 then
                    r0 = err.OK
                    goto .done
                end
                op_s = mem16[t0 + drv.DrvBlkReq.op]
                lba_s = mem64[t0 + drv.DrvBlkReq.lba]
                seq_s = mem64[t0 + drv.DrvBlkReq.seq]

                // Prepare DrvBlkResp header
                addr @t0, blk_proxy_resp_buf
                movi @t1, drv.DRV_BLK_MAGIC
                mem32[t0 + drv.DrvBlkResp.magic] = t1:32
                t1 = 0
                mem32[t0 + drv.DrvBlkResp.status] = t1:32
                mem32[t0 + drv.DrvBlkResp.out_bytes] = t1:32
                mem32[t0 + drv.DrvBlkResp.gen] = t1:32
                mem64[t0 + drv.DrvBlkResp.seq] = seq_s
                t1 = mem64[slot_p + volumes.MountedVolume.sector_count]
                mem64[t0 + drv.DrvBlkResp.cap_sectors] = t1
                resp_len = drv.DrvBlkResp.SIZE

                if op_s == drv.DRV_BLK_OP_INFO then
                    r0 = err.OK
                    goto .send_resp
                elseif op_s == drv.DRV_BLK_OP_FLUSH then
                    invoke raw_blk_flush
                    goto .store_status
                elseif op_s == drv.DRV_BLK_OP_READ then
                    t1 = mem64[slot_p + volumes.MountedVolume.sector_count]
                    if lba_s >=u t1 then
                        movi @r0, err.ERR_RANGE
                        goto .store_status
                    end
                    a0 = mem64[slot_p + volumes.MountedVolume.start_sector]
                    a0 += lba_s
                    addr @a1, blk_proxy_resp_buf
                    a1 += drv.DrvBlkResp.SIZE
                    invoke raw_blk_read_sector
                    if r0 == err.OK then
                        addr @t0, blk_proxy_resp_buf
                        t1 = devt.BLOCK_SECTOR_BYTES
                        mem32[t0 + drv.DrvBlkResp.out_bytes] = t1:32
                        resp_len = drv.DrvBlkResp.SIZE + devt.BLOCK_SECTOR_BYTES
                    end
                    goto .store_status
                elseif op_s == drv.DRV_BLK_OP_WRITE then
                    t1 = mem8[slot_p + volumes.MountedVolume.read_only]
                    if t1 ~= 0 then
                        movi @r0, err.ERR_ACCESS
                        goto .store_status
                    end
                    t1 = mem64[slot_p + volumes.MountedVolume.sector_count]
                    if lba_s >=u t1 then
                        movi @r0, err.ERR_RANGE
                        goto .store_status
                    end
                    a0 = mem64[slot_p + volumes.MountedVolume.start_sector]
                    a0 += lba_s
                    addr @a1, blk_proxy_req_buf
                    a1 += drv.DrvBlkReq.SIZE
                    invoke raw_blk_write_sector
                    goto .store_status
                else
                    movi @r0, err.ERR_UNSUPPORTED
                end

            .store_status:
                addr @t0, blk_proxy_resp_buf
                mem32[t0 + drv.DrvBlkResp.status] = r0:32
                op_s := r0

            .send_resp:
                addr @t0, chan_desc_buf
                addr @t1, blk_proxy_resp_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = resp_len:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := blk_h
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                r0 := op_s
            .done:
            end
            ret
        end

    // teardown_volume(arg0=vol_id 1..16) — unmounts, kills shim_job_h, closes all handles (zero leaks!)
    align 4
    teardown_volume:
        do
            let vid_s @ abi.s0, chan_s @ abi.s1, job_s @ abi.s2, proc_s @ abi.s3, blk_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                vid_s := a0
                addr @a0, router_state
                a1 := vid_s
                invoke volumes.volumes_router_get_slot
                if r0 == 0 then
                    goto .done
                end
                chan_s = mem64[r0 + volumes.MountedVolume.shim_chan_h]
                job_s  = mem64[r0 + volumes.MountedVolume.shim_job_h]
                proc_s = mem64[r0 + volumes.MountedVolume.shim_proc_h]
                blk_s  = mem64[r0 + volumes.MountedVolume.blk_proxy_chan_h]

                addr @a0, router_state
                a1 := vid_s
                invoke volumes.volumes_router_unmount

                if job_s ~= 0 then
                    a0 = sc.SYS_JOB_KILL
                    a1 := job_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                a0 := chan_s
                invoke close_handle_if_valid
                a0 := blk_s
                invoke close_handle_if_valid
                a0 := proc_s
                invoke close_handle_if_valid
                a0 := job_s
                invoke close_handle_if_valid

                addr @a0, str_unmounted
                a1 = STR_UNMOUNTED_LEN
                invoke log_msg
            .done:
            end
            ret
        end

    // teardown_all_volumes()
    align 4
    teardown_all_volumes:
        do
            let vid @ abi.s0
            let a0 @ abi.arg0

            frame save abi.lr, abi.s0, align 16
                vid = 1
                while vid <=u volumes.MAX_MOUNTED_VOLUMES do
                    a0 := vid
                    invoke teardown_volume
                    vid += 1
                end
            end
            ret
        end

    // forward_osp_to_shim(arg0=vol_id, arg1=shim_chan_h, arg2=req_bytes) -> (ret0=rep_bytes, ret1=err)
    // Sends osp_rx_buf to shim_chan_h and pumps BLK1 proxy requests for vol_id until shim replies in osp_tx_buf.
    align 4
    forward_osp_to_shim:
        do
            let vid_s @ abi.s0, shim_h @ abi.s1, req_len @ abi.s2, tries_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                vid_s := a0
                shim_h := a1
                req_len := a2

                addr @t0, chan_desc_buf
                addr @t1, osp_rx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = req_len:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := shim_h
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = 0
                    goto .done
                end

                tries_s = 0
            .wait_reply:
                // 1. Check for shim OSP reply
                addr @t0, chan_desc_buf
                addr @t1, osp_tx_buf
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
                a1 := shim_h
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    movi @t0, 0xFFFFFFFF
                    r0 &= t0
                    r1 = err.OK
                    goto .done
                end
                movi @t0, err.ERR_AGAIN
                if r1 ~= t0 then
                    r0 = 0
                    goto .done
                end

                // 2. Pump any pending BLK1 proxy request from this shim so it can complete its I/O
                a0 := vid_s
                a0 -= 1
                invoke service_blk_proxy_slot
                movi @t0, err.ERR_DEVICE_LOST
                if r0 == t0 then
                    r0 = 0
                    movi @r1, err.ERR_DEVICE_LOST
                    goto .done
                end
                if r0 == err.OK then
                    goto .wait_reply
                end

                tries_s += 1
                movi @t0, 10000
                if tries_s >=u t0 then
                    r0 = 0
                    movi @r1, err.ERR_TIMED_OUT
                    goto .done
                end

                a0 = sc.SYS_THREAD_YIELD
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                goto .wait_reply
            .done:
            end
            ret
        end

    // spawn_and_mount_fat32_slice(arg0=start_sec, arg1=sec_cnt, arg2=lbl_p, arg3=lbl_len, arg4=ro) -> ret0=err
    align 4
    spawn_and_mount_fat32_slice:
        do
            let start_s @ abi.s0, cnt_s @ abi.s1, lbl_p @ abi.s2, lbl_l @ abi.s3, ro_s @ abi.s4, vid_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(job_h: u64, proc_h: u64, osp_sup: u64, osp_shim: u64, blk_sup: u64, blk_shim: u64), align 16
                start_s := a0
                cnt_s := a1
                lbl_p := a2
                lbl_l := a3
                ro_s := a4
                vid_s = 0

                t0 = 0
                mem64[stack + frame.job_h] = t0
                mem64[stack + frame.proc_h] = t0
                mem64[stack + frame.osp_sup] = t0
                mem64[stack + frame.osp_shim] = t0
                mem64[stack + frame.blk_sup] = t0
                mem64[stack + frame.blk_shim] = t0

                addr @t0, fat32_shim_vmo_h
                t0 = mem64[t0]
                if t0 == 0 then
                    movi @r0, err.ERR_NOT_FOUND
                    goto .done
                end

                // 1. Create confined Job (16 MiB memory cap, 16 handles)
                a0 = sc.SYS_JOB_CREATE
                movi @a1, H_SELF_JOB
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .fail
                end
                mem64[stack + frame.job_h] = r0

                addr @t0, quota_buf
                movi @t1, SHIM_JOB_MEM_LIMIT
                mem64[t0 + st.JobQuotaDesc.mem_limit] = t1
                t1 = 100
                mem32[t0 + st.JobQuotaDesc.cpu_weight] = t1:32
                t1 = SHIM_JOB_MAX_HANDLES
                mem32[t0 + st.JobQuotaDesc.max_handles] = t1:32
                t1 = 0
                mem64[t0 + st.JobQuotaDesc.cpu_mask] = t1
                mem64[t0 + st.JobQuotaDesc.flags] = t1

                a0 = sc.SYS_JOB_SET_QUOTA
                a1 = mem64[stack + frame.job_h]
                addr @a2, quota_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .fail
                end

                // 2. Create OSP v1 channel pair + BLK1 partition-proxy channel pair
                addr_stack @a0, frame.osp_sup
                addr_stack @a1, frame.osp_shim
                invoke make_chan_pair
                if r0 ~= err.OK then
                    goto .fail
                end
                addr_stack @a0, frame.blk_sup
                addr_stack @a1, frame.blk_shim
                invoke make_chan_pair
                if r0 ~= err.OK then
                    goto .fail
                end

                // 3. Populate HandleGrant[2]: Slot 3 = blk_shim (noexec, RO if ro_s), Slot 4 = osp_shim
                addr @a0, grants_buf
                a1 = st.HandleGrant.SIZE * 2
                invoke mem.zero
                addr @a0, spawn_desc_buf
                a1 = st.ProcSpawnDesc.SIZE
                invoke mem.zero

                addr @t0, grants_buf
                t1 = mem64[stack + frame.blk_shim]
                mem64[t0 + st.HandleGrant.src_handle] = t1
                t1 = 3
                mem32[t0 + st.HandleGrant.dst_slot] = t1:32
                if ro_s ~= 0 then
                    movi @t1, typ.RIGHT_READ | typ.RIGHT_INSPECT | typ.RIGHT_WAIT
                else
                    movi @t1, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_INSPECT | typ.RIGHT_WAIT | typ.RIGHT_FLUSH
                end
                mem32[t0 + st.HandleGrant.rights_mask] = t1:32
                t1 = st.GRANT_MOVE
                mem32[t0 + st.HandleGrant.flags] = t1:32

                t0 += st.HandleGrant.SIZE
                t1 = mem64[stack + frame.osp_shim]
                mem64[t0 + st.HandleGrant.src_handle] = t1
                t1 = 4
                mem32[t0 + st.HandleGrant.dst_slot] = t1:32
                movi @t1, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_INSPECT | typ.RIGHT_WAIT
                mem32[t0 + st.HandleGrant.rights_mask] = t1:32
                t1 = st.GRANT_MOVE
                mem32[t0 + st.HandleGrant.flags] = t1:32

                addr @t0, spawn_desc_buf
                addr @t1, grants_buf
                mem64[t0 + st.ProcSpawnDesc.grants_ptr] = t1
                t1 = 2
                mem32[t0 + st.ProcSpawnDesc.grants_len] = t1:32
                t1 = st.SPAWN_SUSPENDED
                mem32[t0 + st.ProcSpawnDesc.flags] = t1:32
                movi @t1, 65536
                mem64[t0 + st.ProcSpawnDesc.stack_bytes] = t1
                addr @t1, str_fat32_name
                mem64[t0 + st.ProcSpawnDesc.name_ptr] = t1
                t1 = 10
                mem32[t0 + st.ProcSpawnDesc.name_len] = t1:32

                a0 = sc.SYS_PROC_SPAWN
                a1 = mem64[stack + frame.job_h]
                addr @t1, fat32_shim_vmo_h
                a2 = mem64[t1]
                addr @a3, spawn_desc_buf
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .fail
                end
                mem64[stack + frame.proc_h] = r0
                // Child endpoints moved into child process on successful spawn
                t0 = 0
                mem64[stack + frame.blk_shim] = t0
                mem64[stack + frame.osp_shim] = t0

                // 4. Pre-register volume in VolumesRouter so BLK1 proxy works during fat32_mount_bpb
                addr @a0, router_state
                a1 := lbl_p
                a2 := lbl_l
                a3 = volumes.FILESYSTEM_FAT32
                a4 := ro_s
                a5 = mem64[stack + frame.osp_sup]
                invoke volumes.volumes_router_mount
                t0 := r0
                t0 >>= 31
                if t0 ~= 0 then
                    goto .fail
                end
                vid_s := r0

                addr @a0, router_state
                a1 := vid_s
                a2 = mem64[stack + frame.job_h]
                a3 = mem64[stack + frame.proc_h]
                a4 = mem64[stack + frame.blk_sup]
                invoke volumes.volumes_router_set_handles

                addr @a0, router_state
                a1 := vid_s
                a2 := start_s
                a3 := cnt_s
                invoke volumes.volumes_router_set_slice

                // 5. Start shim process & verify GET_VOLUME_INFO mount handshake
                a0 = sc.SYS_PROC_START
                a1 = mem64[stack + frame.proc_h]
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .fail
                end

                addr @a0, osp_rx_buf
                a1 = protocol.MessageHeader.SIZE
                invoke mem.zero
                addr @a0, osp_rx_buf
                invoke protocol.write_protocol_magic
                addr @t0, osp_rx_buf
                t1 = 1
                mem64[t0 + protocol.MessageHeader.request_id] = t1
                mem64[t0 + protocol.MessageHeader.object_id] = t1
                t1 = protocol.OPERATION_GET_VOLUME_INFO
                mem16[t0 + protocol.MessageHeader.operation] = t1

                a0 := vid_s
                a1 = mem64[stack + frame.osp_sup]
                a2 = protocol.MessageHeader.SIZE
                invoke forward_osp_to_shim
                if r1 ~= err.OK then
                    r0 := r1
                    goto .fail
                end
                if r0 <u protocol.MessageHeader.SIZE + protocol.VolumeInfo.SIZE then
                    movi @r0, err.ERR_IO
                    goto .fail
                end
                addr @t0, osp_tx_buf
                t1:32 = mem32[t0 + protocol.MessageHeader.status]
                if t1:32 ~= 0 then
                    movi @r0, err.ERR_IO
                    goto .fail
                end

                // 6. Bind blk_sup, shim proc termination, and shim OSP peer-closed to service_port_h
                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                a2 = mem64[stack + frame.blk_sup]
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 := vid_s
                a4 -= 1
                a4 += KEY_BLK_PROXY_BASE
                a5 = 0
                invoke usys.u_syscall5

                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                a2 = mem64[stack + frame.proc_h]
                a3 = ipc.SIG_PROC_TERMINATED
                a4 := vid_s
                a4 -= 1
                a4 += KEY_SHIM_PROC_BASE
                a5 = 0
                invoke usys.u_syscall5

                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                a2 = mem64[stack + frame.osp_sup]
                a3 = ipc.SIG_PEER_CLOSED
                a4 := vid_s
                a4 -= 1
                a4 += KEY_SHIM_OSP_BASE
                a5 = 0
                invoke usys.u_syscall5

                addr @a0, str_mounted
                a1 = STR_MOUNTED_LEN
                invoke log_msg
                r0 = err.OK
                goto .done

            .fail:
                if vid_s ~= 0 then
                    a0 := vid_s
                    invoke teardown_volume
                else
                    a0 = mem64[stack + frame.job_h]
                    if a0 ~= 0 then
                        a1 := a0
                        a0 = sc.SYS_JOB_KILL
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    a0 = mem64[stack + frame.osp_sup]
                    invoke close_handle_if_valid
                    a0 = mem64[stack + frame.osp_shim]
                    invoke close_handle_if_valid
                    a0 = mem64[stack + frame.blk_sup]
                    invoke close_handle_if_valid
                    a0 = mem64[stack + frame.blk_shim]
                    invoke close_handle_if_valid
                    a0 = mem64[stack + frame.proc_h]
                    invoke close_handle_if_valid
                    a0 = mem64[stack + frame.job_h]
                    invoke close_handle_if_valid
                end
                movi @r0, err.ERR_IO
            .done:
            end
            ret
        end

    // probe_and_mount_device() -> ret0=err
    // Scans LBA 0 (+ LBA 1 + GPT entries if Protective MBR), rejects overlapping slices,
    // identifies each partition's filesystem, and mounts FAT32 slices via sandboxed fat32.shim/main.exe!
    align 4
    probe_and_mount_device:
        do
            let part_cnt @ abi.s0, idx_s @ abi.s1, desc_p @ abi.s2, start_s @ abi.s3, sec_cnt @ abi.s4, s_i @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                part_cnt = 0

                addr @t0, blk_total_sectors
                t0 = mem64[t0]
                if t0 == 0 then
                    r0 = err.OK
                    goto .done
                end

                // 1. Read LBA 0 at true hw_block_bytes
                a0 = 0
                addr @a1, sector0_buf
                invoke raw_blk_read_sector
                if r0 ~= err.OK then
                    goto .done
                end

                // 2. Superfloppy VBR + MBR + Protective GPT detection (with pairwise overlap rejection)
                addr @a0, sector0_buf
                addr @t0, hw_block_bytes
                a1:32 = mem32[t0]
                addr @t0, blk_total_sectors
                a2 = mem64[t0]
                addr @a3, part_descs_buf
                a4 = MAX_PROBE_PARTITIONS
                invoke volumes.parse_mbr_partitions
                if r0 == volumes.MBR_RESULT_OK then
                    part_cnt := r1
                    goto .probe_slices
                end
                if r0 ~= volumes.MBR_RESULT_PROTECTIVE_GPT then
                    r0 = err.OK
                    goto .done
                end

                // 3. Protective MBR detected: read LBA 1 (GPT header at true hw_block_bytes!) + GPT entries
                a0 = volumes.GPT_PRIMARY_HEADER_LBA
                addr @a1, gpt_header_buf
                invoke raw_blk_read_sector
                if r0 ~= err.OK then
                    goto .done
                end

                // Read up to 16 KiB of GPT partition entries starting at LBA 2
                s_i = 0
                addr @t0, hw_block_bytes
                t1:32 = mem32[t0]
                if t1 == 0 then
                    t1 = 512
                end
            .gpt_rd_loop:
                movi @t0, 16384
                if s_i >=u t0 then
                    goto .gpt_rd_done
                end
                a0 := s_i
                // Compute LBA = 2 + (s_i / hw_block_bytes) via shift (512->9, 4096->12)
                movi @t0, 4096
                if t1 == t0 then
                    a0 >>= 12
                else
                    a0 >>= 9
                end
                a0 += 2
                addr @a1, gpt_entries_buf
                a1 += s_i
                invoke raw_blk_read_sector
                if r0 ~= err.OK then
                    goto .done
                end
                addr @t0, hw_block_bytes
                t1:32 = mem32[t0]
                if t1 == 0 then
                    t1 = 512
                end
                s_i += t1
                goto .gpt_rd_loop
            .gpt_rd_done:

                addr @a0, gpt_header_buf
                addr @t0, hw_block_bytes
                a1:32 = mem32[t0]
                addr @t0, blk_total_sectors
                a2 = mem64[t0]
                addr @a3, gpt_entries_buf
                movi @a4, 16384
                addr @a5, gpt_info_buf
                invoke volumes.validate_gpt_header
                if r0 ~= format.STATUS_OK then
                    r0 = err.OK
                    goto .done
                end

                // Parse up to MAX_PROBE_PARTITIONS valid GPT entries
                idx_s = 0
                part_cnt = 0
                while idx_s <u 128 do
                    addr @t0, gpt_info_buf
                    t1:32 = mem32[t0 + volumes.GptHeaderInfo.partition_entry_count]
                    if idx_s >=u t1 then
                        break
                    end
                    if part_cnt >=u MAX_PROBE_PARTITIONS then
                        break
                    end
                    addr @a0, gpt_info_buf
                    addr @a1, gpt_entries_buf
                    movi @a2, 16384
                    a3 := idx_s
                    a4 := part_cnt
                    t0 = volumes.PartitionDescriptor.SIZE
                    a4 *= t0
                    addr @t0, part_descs_buf
                    a4 += t0
                    invoke volumes.parse_gpt_partition_entry
                    if r0 == volumes.PARTITION_ENTRY_VALID then
                        part_cnt += 1
                    elseif r0 <s 0 then
                        r0 = err.OK
                        goto .done
                    end
                    idx_s += 1
                end

                // Reject any pairwise overlapping GPT slices before mounting anything!
                addr @a0, part_descs_buf
                a1 := part_cnt
                invoke volumes.reject_overlapping_partitions
                if r0 ~= format.STATUS_OK then
                    r0 = err.OK
                    goto .done
                end

            .probe_slices:
                idx_s = 0
                while idx_s <u part_cnt do
                    desc_p := idx_s
                    t0 = volumes.PartitionDescriptor.SIZE
                    desc_p *= t0
                    addr @t0, part_descs_buf
                    desc_p += t0

                    start_s = mem64[desc_p + volumes.PartitionDescriptor.start_sector]
                    sec_cnt = mem64[desc_p + volumes.PartitionDescriptor.sector_count]

                    // Read first sector of slice into probe_head_buf (zero rest of 4 KiB)
                    addr @a0, probe_head_buf
                    movi @a1, 4096
                    invoke mem.zero

                    a0 := start_s
                    addr @a1, probe_head_buf
                    invoke raw_blk_read_sector
                    if r0 ~= err.OK then
                        goto .next_slice
                    end

                    addr @t0, probe_window_buf
                    addr @t1, probe_head_buf
                    mem64[t0 + volumes.ProbeWindow.head_bytes] = t1
                    addr @t1, hw_block_bytes
                    t1:32 = mem32[t1]
                    mem64[t0 + volumes.ProbeWindow.head_length] = t1
                    t1 = 0
                    mem64[t0 + volumes.ProbeWindow.tail_bytes] = t1
                    mem64[t0 + volumes.ProbeWindow.tail_length] = t1
                    t1 := sec_cnt
                    addr @a0, hw_block_bytes
                    a0:32 = mem32[a0]
                    t1 *= a0
                    mem64[t0 + volumes.ProbeWindow.volume_bytes] = t1

                    addr @a0, probe_window_buf
                    invoke volumes.identify_builtin_filesystem
                    if r0 == volumes.FILESYSTEM_FAT32 then
                        // Extract 11-byte FAT32 VBR label at +71 (fallback "FAT32")
                        addr @a0, label_scratch
                        addr @a1, probe_head_buf
                        a1 += 71
                        a2 = 11
                        invoke mem.copy

                        a0 := start_s
                        a1 := sec_cnt
                        addr @a2, label_scratch
                        a3 = 11
                        addr @t0, blk_read_only
                        a4 = mem64[t0]
                        invoke spawn_and_mount_fat32_slice
                    end

                .next_slice:
                    idx_s += 1
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // handle_osp_client(arg0=client_idx 0..15)
    align 4
    handle_osp_client:
        do
            let cidx @ abi.s0, cslot_p @ abi.s1, cchan @ abi.s2, crights @ abi.s3, rx_len @ abi.s4, act_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(new_srv: u64, new_cli: u64, free_i: u64), align 16
                cidx := a0
                cslot_p := cidx
                t0 = OspClientSlot.SIZE
                cslot_p *= t0
                addr @t0, osp_clients
                cslot_p += t0

                t0:32 = mem32[cslot_p + OspClientSlot.active]
                if t0 == 0 then
                    goto .done
                end
                cchan = mem64[cslot_p + OspClientSlot.chan_h]
                crights:32 = mem32[cslot_p + OspClientSlot.rights]

            .drain_loop:
                addr @t0, chan_desc_buf
                addr @t1, osp_rx_buf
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
                a1 := cchan
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    goto .got_msg
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    // Retire disconnected derived client slot (keep Slot 0 H_VOL_OSP alive if broker reconnects)
                    if cidx ~= 0 then
                        t0 = 0
                        mem32[cslot_p + OspClientSlot.active] = t0:32
                        mem64[cslot_p + OspClientSlot.chan_h] = t0
                        a0 := cchan
                        invoke close_handle_if_valid
                    end
                end
                goto .done

            .got_msg:
                // SYS_CHAN_RECV returns ret0 = rx_bytes | (rx_hcnt << 32)
                rx_len := r0
                movi @t0, 0xFFFFFFFF
                rx_len &= t0
                t1 := r0
                t1 >>= 32
                mem64[stack + frame.new_cli] = t1

                // Intercept OPERATION_DERIVE_ROOT locally to support up to MAX_OSP_CLIENTS = 16 derived clients
                if rx_len >=u protocol.MessageHeader.SIZE then
                    addr @t0, osp_rx_buf
                    t1 = mem16[t0 + protocol.MessageHeader.operation]
                    if t1 == protocol.OPERATION_DERIVE_ROOT then
                        goto .handle_derive_root
                    end
                end

                // Dispatch through volumes_core.volumes_router_handle_request
                addr @t0, dispatch_ctx
                addr @t1, osp_rx_buf
                mem64[t0 + volumes.RouterDispatchContext.request_buffer] = t1
                addr @t1, osp_tx_buf
                mem64[t0 + volumes.RouterDispatchContext.reply_buffer] = t1
                mem32[t0 + volumes.RouterDispatchContext.request_bytes] = rx_len:32
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[t0 + volumes.RouterDispatchContext.reply_capacity] = t1:32
                mem32[t0 + volumes.RouterDispatchContext.session_rights] = crights:32
                t1 = 0
                mem32[t0 + volumes.RouterDispatchContext.out_reply_bytes] = t1:32

                addr @a0, router_state
                addr @a1, dispatch_ctx
                invoke volumes.volumes_router_handle_request
                act_s := r0

                if act_s == volumes.ROUTER_ACTION_REPLY_LOCAL then
                    addr @t0, dispatch_ctx
                    a0:32 = mem32[t0 + volumes.RouterDispatchContext.out_reply_bytes]
                    if a0 ~= 0 then
                        addr @t0, chan_desc_buf
                        addr @t1, osp_tx_buf
                        mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                        t1 = 0
                        mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                        mem32[t0 + ipc.ChanMsgDesc.bytes_len] = a0:32
                        mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                        mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                        mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                        a0 = sc.SYS_CHAN_SEND
                        a1 := cchan
                        addr @a2, chan_desc_buf
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .drain_loop
                end

                // ROUTER_ACTION_FORWARD_SHIM: forward rewritten request to target shim!
                addr @t0, dispatch_ctx
                a0:32 = mem32[t0 + volumes.RouterDispatchContext.out_target_vol_id]
                a1 = mem64[t0 + volumes.RouterDispatchContext.out_shim_chan_h]
                a2 := rx_len
                invoke forward_osp_to_shim
                if r1 ~= err.OK then
                    // Shim died or device lost -> tear down volume & reply STATUS_DEVICE_LOST!
                    addr @t0, dispatch_ctx
                    a0:32 = mem32[t0 + volumes.RouterDispatchContext.out_target_vol_id]
                    invoke teardown_volume

                    addr @a0, osp_tx_buf
                    addr @a1, osp_rx_buf
                    movi @a2, format.STATUS_DEVICE_LOST
                    a3 = 0
                    a4 = 0
                    invoke shim_sdk.write_reply_header

                    addr @t0, chan_desc_buf
                    addr @t1, osp_tx_buf
                    mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                    t1 = 0
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                    t1 = protocol.MessageHeader.SIZE
                    mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                    t1 = 0
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                    mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                    mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                    a0 = sc.SYS_CHAN_SEND
                    a1 := cchan
                    addr @a2, chan_desc_buf
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    goto .drain_loop
                end

                // Rewrite shim reply with composite (vol_id << 48) object_ids + strip RIGHT_EXEC
                act_s := r0
                addr @t0, dispatch_ctx
                a0:32 = mem32[t0 + volumes.RouterDispatchContext.out_target_vol_id]
                a1 = mem16[t0 + volumes.RouterDispatchContext.out_original_op]
                addr @a2, osp_tx_buf
                a3 := act_s
                invoke volumes.volumes_router_rewrite_shim_reply

                addr @t0, chan_desc_buf
                addr @t1, osp_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = act_s:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := cchan
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                goto .drain_loop

            .handle_derive_root:
                // Canonical OSP v1 OPERATION_DERIVE_ROOT: client creates (cli_end, srv_end)
                // and transfers srv_end in the request (rx_hcnt >= 1); server replies with 0 handles.
                t0 = mem64[stack + frame.new_cli]
                if t0 == 0 then
                    addr @a0, osp_tx_buf
                    addr @a1, osp_rx_buf
                    movi @a2, format.STATUS_INVALID
                    a3 = 0
                    a4 = 0
                    invoke shim_sdk.write_reply_header
                    goto .send_derive_reply
                end
                addr @t0, rx_handles_buf
                t1 = mem64[t0]
                mem64[stack + frame.new_srv] = t1

                // Validate incoming handle is an OBJ_CHANNEL_END
                a0 = sc.SYS_HANDLE_INSPECT
                a1 := t1
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = mem64[stack + frame.new_srv]
                    invoke close_handle_if_valid
                    addr @a0, osp_tx_buf
                    addr @a1, osp_rx_buf
                    movi @a2, format.STATUS_INVALID
                    a3 = 0
                    a4 = 0
                    invoke shim_sdk.write_reply_header
                    goto .send_derive_reply
                end
                t0 := r0
                movi @t1, 0xFFFF
                t0 &= t1
                if t0 ~= typ.OBJ_CHANNEL_END then
                    a0 = mem64[stack + frame.new_srv]
                    invoke close_handle_if_valid
                    addr @a0, osp_tx_buf
                    addr @a1, osp_rx_buf
                    movi @a2, format.STATUS_INVALID
                    a3 = 0
                    a4 = 0
                    invoke shim_sdk.write_reply_header
                    goto .send_derive_reply
                end

                // Find free slot in osp_clients[1..15]
                t0 = 1
                mem64[stack + frame.free_i] = t0
                while t0 <u MAX_OSP_CLIENTS do
                    a0 := t0
                    t1 = OspClientSlot.SIZE
                    a0 *= t1
                    addr @t1, osp_clients
                    a0 += t1
                    t1:32 = mem32[a0 + OspClientSlot.active]
                    if t1 == 0 then
                        mem64[stack + frame.free_i] = t0
                        break
                    end
                    t0 += 1
                    mem64[stack + frame.free_i] = t0
                end
                t0 = mem64[stack + frame.free_i]
                if t0 >=u MAX_OSP_CLIENTS then
                    a0 = mem64[stack + frame.new_srv]
                    invoke close_handle_if_valid
                    addr @a0, osp_tx_buf
                    addr @a1, osp_rx_buf
                    movi @a2, format.STATUS_QUOTA
                    a3 = 0
                    a4 = 0
                    invoke shim_sdk.write_reply_header
                    goto .send_derive_reply
                end

                // Monotonically attenuate rights with auxiliary requested_rights & strip RIGHT_EXEC
                addr @t0, osp_rx_buf
                t1:32 = mem32[t0 + protocol.MessageHeader.auxiliary]
                if t1 == 0 then
                    t1 := crights
                else
                    t1 &= crights
                end
                movi @a0, volumes.RIGHTS_NOEXEC_MASK
                t1 &= a0

                // Register derived client slot & bind to service_port_h
                a0 = mem64[stack + frame.free_i]
                a1 = OspClientSlot.SIZE
                a0 *= a1
                addr @a1, osp_clients
                a0 += a1
                a2 = mem64[stack + frame.new_srv]
                mem64[a0 + OspClientSlot.chan_h] = a2
                mem32[a0 + OspClientSlot.rights] = t1:32
                t1 = 1
                mem32[a0 + OspClientSlot.active] = t1:32

                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                a2 = mem64[stack + frame.new_srv]
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = mem64[stack + frame.free_i]
                a4 += KEY_OSP_CLIENT_BASE
                a5 = 0
                invoke usys.u_syscall5

                addr @a0, osp_tx_buf
                addr @a1, osp_rx_buf
                a2 = format.STATUS_OK
                a3 = 0
                a4 = 0
                invoke shim_sdk.write_reply_header

            .send_derive_reply:
                addr @t0, chan_desc_buf
                addr @a0, osp_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = a0
                a0 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                a0 = protocol.MessageHeader.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = a0:32
                a0 = 0
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = a0:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = a0:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = a0:32

                a0 = sc.SYS_CHAN_SEND
                a1 := cchan
                addr @a2, chan_desc_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                goto .drain_loop

            .done:
            end
            ret
        end

    // ========================================================================
    // Main Entrypoint & Single Port-Blocked 0% Idle CPU Event Loop
    // ========================================================================

    align 4
    _start:
        do
            let ev_key @ abi.s0, ev_sig @ abi.s1, blk_rights @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                // 1. Initialize VolumesRouter state
                addr @a0, router_state
                invoke volumes.volumes_router_init

                // 2. Create main event Port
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

                // 3. Inspect Slot 6 (optional serial log ByteStream)
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_VOL_LOG
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    t0 = 1
                    addr @t1, has_log
                    mem64[t1] = t0
                    addr @a0, str_banner
                    a1 = STR_BANNER_LEN
                    invoke log_msg
                end

                // 4. Inspect Slot 4 (H_VOL_OSP): register as primary client slot 0 & bind to service_port_h
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_VOL_OSP
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end

                addr @t0, osp_clients
                movi @t1, H_VOL_OSP
                mem64[t0 + OspClientSlot.chan_h] = t1
                movi @t1, volumes.DEFAULT_VOLUMES_RIGHTS_RW
                mem32[t0 + OspClientSlot.rights] = t1:32
                t1 = 1
                mem32[t0 + OspClientSlot.active] = t1:32

                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                movi @a2, H_VOL_OSP
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_OSP_CLIENT_BASE
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = 1
                    invoke exit_service
                end

                // 5. Inspect Slot 3 (optional H_VOL_SYSTEM): load /System/Shims/fat32.shim/main.exe
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_VOL_SYSTEM
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    t0 := r0
                    movi @t1, 0xFFFF
                    t0 &= t1
                    if t0 == typ.OBJ_CHANNEL_END then
                        a0 = sc.SYS_PORT_CREATE
                        movi @a1, H_SELF_JOB
                        a2 = SYNC_PORT_CAPACITY
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 == err.OK then
                            addr @t0, sys_port_h
                            mem64[t0] = r0
                            a1 := r0
                            a0 = sc.SYS_PORT_BIND
                            movi @a2, H_VOL_SYSTEM
                            a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                            a4 = 1
                            a5 = 0
                            invoke usys.u_syscall5
                            if r1 == err.OK then
                                t0 = 1
                                addr @t1, has_system_chan
                                mem64[t1] = t0
                                invoke load_fat32_shim_vmo
                            end
                        end
                    end
                end

                // 6. Inspect Slot 5 (optional H_VOL_BLK: DEV_KIND_BLK or xhci.exe INP1 ChannelEnd)
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_VOL_BLK
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .event_loop
                end

                blk_rights := r0
                blk_rights >>= 16
                t0 = 1
                t1 := blk_rights
                t1 &= typ.RIGHT_WRITE
                if t1 ~= 0 then
                    t0 = 0
                end
                addr @t1, blk_read_only
                mem64[t1] = t0

                t0 := r0
                movi @t1, 0xFFFF
                t0 &= t1
                if t0 == typ.OBJ_CHANNEL_END then
                    goto .init_xhci_blk
                end
                if t0 ~= typ.OBJ_DEVICE then
                    goto .event_loop
                end

                // 6a. Direct kernel DEV_KIND_BLK setup
                a0 = sc.SYS_DEV_QUERY
                movi @a1, H_VOL_BLK
                addr @a2, dev_info_buf
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .event_loop
                end
                addr @t0, dev_info_buf
                t1:32 = mem32[t0 + devt.DevInfo.kind]
                if t1:32 ~= devt.DEV_KIND_BLK then
                    goto .event_loop
                end
                t1 = mem64[t0 + devt.DevInfo.cap_bytes]
                t1 >>= 9
                addr @a0, blk_total_sectors
                mem64[a0] = t1
                t1 = devt.BLOCK_SECTOR_BYTES
                addr @a0, hw_block_bytes
                mem32[a0] = t1:32

                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = SYNC_PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .event_loop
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
                    goto .event_loop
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
                    goto .event_loop
                end
                addr @t0, io_bounce_va
                mem64[t0] = r0

                a0 = sc.SYS_DMABUF_CREATE
                addr @t0, io_bounce_vmo_h
                a1 = mem64[t0]
                a2 = 0
                movi @a3, IO_BOUNCE_BYTES
                a4 = devt.DMA_DIR_BIDIR
                movi @a5, H_VOL_BLK
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .event_loop
                end
                addr @t0, io_bounce_dma_h
                mem64[t0] = r0

                t0 = BLK_KIND_DEV
                addr @t1, blk_kind
                mem64[t1] = t0
                invoke probe_and_mount_device
                goto .event_loop

            .init_xhci_blk:
                // 6b. xhci.exe INP1 USB Mass Storage setup
                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = SYNC_PORT_CAPACITY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .event_loop
                end
                addr @t0, blk_port_h
                mem64[t0] = r0

                a1 := r0
                a0 = sc.SYS_PORT_BIND
                movi @a2, H_VOL_BLK
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = 1
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .event_loop
                end

                t0 = BLK_KIND_XHCI
                addr @t1, blk_kind
                mem64[t1] = t0

                // Enumerate connected USB MSC block device
                a0 = DRV_XHCI_OP_ENUMERATE
                a1 = 1
                a2 = 0
                a3 = 0
                invoke xhci_inp1_rpc
                if r0 == err.OK then
                    addr @t0, xhci_resp_buf
                    t0 += DrvXhciResp.SIZE
                    t1:32 = mem32[t0 + DrvXhciEnumSummary.msc_count]
                    if t1 ~= 0 then
                        a0 = mem64[t0 + DrvXhciEnumSummary.msc_blocks]
                        addr @a1, blk_total_sectors
                        mem64[a1] = a0
                        a0:32 = mem32[t0 + DrvXhciEnumSummary.msc_block_bytes]
                        if a0 == 0 then
                            a0 = devt.BLOCK_SECTOR_BYTES
                        end
                        addr @a1, hw_block_bytes
                        mem32[a1] = a0:32
                        invoke probe_and_mount_device
                    end
                end

                // Bind H_VOL_BLK to main service_port_h for hotplug / peer-closed notifications
                a0 = sc.SYS_PORT_BIND
                addr @t0, service_port_h
                a1 = mem64[t0]
                movi @a2, H_VOL_BLK
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_BLK_HOTPLUG
                a5 = 0
                invoke usys.u_syscall5

                // 7. Single Port-Blocked 0% Idle CPU Event Loop
            .event_loop:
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
                    invoke exit_service
                end

                addr @t0, port_event_buf
                ev_key = mem64[t0 + ipc.PortEvent.user_key]
                ev_sig = mem64[t0 + ipc.PortEvent.result0]

                // Dispatch OSP client events (KEY_OSP_CLIENT_BASE .. +15)
                movi @t0, KEY_OSP_CLIENT_BASE
                if ev_key >=u t0 then
                    movi @t1, KEY_OSP_CLIENT_BASE + MAX_OSP_CLIENTS
                    if ev_key <u t1 then
                        a0 := ev_key
                        a0 -= t0
                        invoke handle_osp_client
                        goto .event_loop
                    end
                end

                // Dispatch BLK1 partition-proxy events (KEY_BLK_PROXY_BASE .. +15)
                movi @t0, KEY_BLK_PROXY_BASE
                if ev_key >=u t0 then
                    movi @t1, KEY_BLK_PROXY_BASE + volumes.MAX_MOUNTED_VOLUMES
                    if ev_key <u t1 then
                        a0 := ev_key
                        a0 -= t0
                        invoke service_blk_proxy_slot
                        movi @t1, err.ERR_DEVICE_LOST
                        if r0 == t1 then
                            a0 := ev_key
                            movi @t0, KEY_BLK_PROXY_BASE
                            a0 -= t0
                            a0 += 1
                            invoke teardown_volume
                        end
                        goto .event_loop
                    end
                end

                // Dispatch shim process termination (KEY_SHIM_PROC_BASE .. +15)
                movi @t0, KEY_SHIM_PROC_BASE
                if ev_key >=u t0 then
                    movi @t1, KEY_SHIM_PROC_BASE + volumes.MAX_MOUNTED_VOLUMES
                    if ev_key <u t1 then
                        a0 := ev_key
                        a0 -= t0
                        a0 += 1
                        invoke teardown_volume
                        goto .event_loop
                    end
                end

                // Dispatch shim OSP peer-closed (KEY_SHIM_OSP_BASE .. +15)
                movi @t0, KEY_SHIM_OSP_BASE
                if ev_key >=u t0 then
                    movi @t1, KEY_SHIM_OSP_BASE + volumes.MAX_MOUNTED_VOLUMES
                    if ev_key <u t1 then
                        a0 := ev_key
                        a0 -= t0
                        a0 += 1
                        invoke teardown_volume
                        goto .event_loop
                    end
                end

                // Dispatch xHCI hotplug / unplug event (KEY_BLK_HOTPLUG)
                if ev_key == KEY_BLK_HOTPLUG then
                    t0 := ev_sig
                    t0 &= ipc.SIG_PEER_CLOSED
                    if t0 ~= 0 then
                        invoke teardown_all_volumes
                        t0 = BLK_KIND_NONE
                        addr @t1, blk_kind
                        mem64[t1] = t0
                        goto .event_loop
                    end
                    // Re-enumerate USB MSC on hotplug notification
                    a0 = DRV_XHCI_OP_ENUMERATE
                    a1 = 2
                    a2 = 0
                    a3 = 0
                    invoke xhci_inp1_rpc
                    if r0 ~= err.OK then
                        invoke teardown_all_volumes
                        goto .event_loop
                    end
                    addr @t0, xhci_resp_buf
                    t0 += DrvXhciResp.SIZE
                    t1:32 = mem32[t0 + DrvXhciEnumSummary.msc_count]
                    if t1 == 0 then
                        invoke teardown_all_volumes
                    else
                        a0 = mem64[t0 + DrvXhciEnumSummary.msc_blocks]
                        addr @a1, blk_total_sectors
                        mem64[a1] = a0
                        a0:32 = mem32[t0 + DrvXhciEnumSummary.msc_block_bytes]
                        if a0 == 0 then
                            a0 = devt.BLOCK_SECTOR_BYTES
                        end
                        addr @a1, hw_block_bytes
                        mem32[a1] = a0:32
                        invoke probe_and_mount_device
                    end
                end

                goto .event_loop
            end
        end

    emit usys.text
    emit blake3.text
    emit aead.text
    emit lz4.text
    emit mem.text
    emit crypto.text
    emit format.text
    emit protocol.text
    emit shim_sdk.text
    emit volumes.text
end

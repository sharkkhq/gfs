// user/gfs/tests/storage_server_host_test.asm — Native Zero-Libc Linux x86_64 Storage Protocol v1 Server Host Test
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o /tmp/opencode/storage_server_host_test.o user/gfs/tests/storage_server_host_test.asm
//        ld -o /tmp/opencode/storage_server_host_test /tmp/opencode/storage_server_host_test.o
// Run:   /tmp/opencode/storage_server_host_test

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/core/format.asm" as format
import "user/gfs/core/tree.asm" as tree
import "user/gfs/core/allocator.asm" as allocator
import "user/gfs/core/volume.asm" as volume
import "user/gfs/protocol/storage_protocol.asm" as protocol
import "user/gfs/protocol/client.asm" as client
import "user/gfs/shim/shim_sdk.asm" as shim_sdk
import "user/gfs/service/storage_server.asm" as srv

bits 64
export _start

// ============================================================================
// Constants & Linux x86_64 Syscalls
// ============================================================================

DISK_BLOCK_BYTES  = 4096
DISK_PAGE_BYTES   = 16384
DISK_TOTAL_BLOCKS = 4096                // 16 MiB RAM disk
DISK_TOTAL_BYTES  = DISK_TOTAL_BLOCKS * DISK_BLOCK_BYTES

BIG_FILE_BYTES    = 1572864             // 1.5 MiB (2 extents: 1 MiB + 512 KiB)
SLAB_BYTES        = 2097152             // 2 MiB registered transfer slab
LONG_NAME_BYTES   = 300                 // > small inline listing cap -> triggers truncation & READ_DIRECTORY_ENTRY_NAME
EXT_ATTR_BYTES    = 6000                // > metadata_page_bytes / 4 -> external attribute via slab
ARCHIVE_COUNT     = 25                  // multi-page cursor pagination test

SYS_WRITE         = 1
SYS_MMAP          = 9
SYS_MUNMAP        = 11
SYS_EXIT          = 60

PROT_READ_WRITE   = 3
MAP_PRIVATE_ANON  = 0x22

struct RamDiskState, layout=c
    image_ptr:        u64               // +0x00 backing RAM disk image
    total_blocks:     u64               // +0x08
    block_bytes:      u64               // +0x10
    write_count:      u64               // +0x18 counts write_blocks calls (must be 0 on failed mount!)
    live_alloc_count: u64               // +0x20 active heap allocations (must return to 0!)
    live_alloc_bytes: u64               // +0x28 active heap bytes (must return to 0!)
    clock_ns:         u64               // +0x30 monotonic test clock
end

region rodata, alloc, align=8
    str_gfs:          byte "gfs"
    str_docs:         byte "docs"
    str_sub:          byte "sub"
    str_archive:      byte "archive"
    str_hello:        byte "hello.txt"
    str_big:          byte "big.bin"
    str_cloned:       byte "cloned.bin"
    str_moved_hello:  byte "moved_hello.txt"
    str_tx_file:      byte "tx_staged.txt"
    str_tx_abort_f:   byte "tx_other.txt"
    str_rel_path:     byte "docs/sub/hello.txt"
    str_esc_dotdot:   byte ".."
    str_esc_deep:     byte "sub/../../archive"
    str_esc_abs:      byte "/docs"
    str_hello_body:   byte "Hello from Storage Protocol v1 inline transfer!"
    STR_HELLO_BODY_LEN = 47
    str_tx_body:      byte "Committed inside MVCC transaction!"
    STR_TX_BODY_LEN   = 34
    str_attr_short_n: byte "user.author"
    str_attr_short_v: byte "Ruby-GFS-v1"
    str_attr_big_n:   byte "user.slab_blob"

    // Wave 2 Suite 10 strings
    str_w2_system:    byte "System"
    str_w2_home:      byte "Home"
    str_w2_app:       byte "app.exe"
    str_w2_staged:    byte "staged.exe"
    str_w2_aborted:   byte "aborted.txt"
    str_w2_notes:     byte "notes.txt"
    str_w2_unrelated: byte "unrelated.txt"
    str_w2_sys_app:   byte "System/app.exe"
    str_w2_home_n:    byte "Home/notes.txt"
    str_w2_v1:        byte "v1"
    str_w2_v2:        byte "v2"
    str_w2_bad_tx:    byte "bad-tx"
    str_w2_before:    byte "before"
    str_w2_after_wr:  byte "after-concurrent-write"
    str_w2_snap_name: byte "pre-update"

    msg_s1: byte "[STORAGE SERVER TEST] 1/10 PASS: Blank-disk read-only probe (0 writes), format & GET_VOLUME_INFO (+ATOMIC_OBJECT_REPLACE)\n"
    MSG_S1_LEN = 122
    msg_s2: byte "[STORAGE SERVER TEST] 2/10 PASS: CREATE_OBJECT, multi-component & slab OPEN_CHILD, recursive DirectoryStatistics\n"
    MSG_S2_LEN = 113
    msg_s3: byte "[STORAGE SERVER TEST] 3/10 PASS: REGISTER_SLAB, inline & 1.5MiB multi-extent slab WRITE/READ, SET_FILE_SIZE & MAP_AS_MEMORY\n"
    MSG_S3_LEN = 124
    msg_s4: byte "[STORAGE SERVER TEST] 4/10 PASS: LIST_DIRECTORY cursor pagination (25+ entries) & READ_DIRECTORY_ENTRY_NAME (inline + slab)\n"
    MSG_S4_LEN = 124
    msg_s5: byte "[STORAGE SERVER TEST] 5/10 PASS: Cross-directory atomic RENAME_CHILD & ancestor DirectoryStatistics update\n"
    MSG_S5_LEN = 107
    msg_s6: byte "[STORAGE SERVER TEST] 6/10 PASS: SET_OBJECT_INFO (IMMUTABLE -> STATUS_ACCESS_DENIED on write/resize/delete/rename, LZ4, quota, timestamps)\n"
    MSG_S6_LEN = 139
    msg_s7: byte "[STORAGE SERVER TEST] 7/10 PASS: Extended attributes (inline + 6000B slab GET/SET/DELETE)\n"
    MSG_S7_LEN = 90
    msg_s8: byte "[STORAGE SERVER TEST] 8/10 PASS: MVCC TRANSACTION_BEGIN/COMMIT/ABORT + close_session auto-abort & DERIVE_ROOT confinement\n"
    MSG_S8_LEN = 122
    msg_s9: byte "[STORAGE SERVER TEST] 9/10 PASS: CLONE_RANGE (1.5MiB), SNAPSHOT_CONTROL, VERIFY_INTEGRITY & FLUSH\n"
    MSG_S9_LEN = 98
    msg_s10: byte "[STORAGE SERVER TEST] 10/10 PASS: Wave 2 RENAME_FLAG_REPLACE, real TX_ABORT rollback, SNAPSHOT_OP_LIST/ROLLBACK_SUBTREE & 0 leaks\n"
    MSG_S10_LEN = 130
    msg_s11: byte "[STORAGE SERVER TEST] 11/11 PASS: Wave 5A-2 handover export/flush/restore_session, root confinement & 0 leaks\n"
    MSG_S11_LEN = 110
    msg_all: byte "[STORAGE SERVER HOST TEST] ALL 11 SUITES PASSED (0 memory leaks)\n"
    MSG_ALL_LEN = 65
    msg_fail: byte "[STORAGE SERVER HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 41
end

region bss, alloc, write, nobits, align=16
    disk_state:       reserve u8[RamDiskState.SIZE]
    backend:          reserve u8[storage_io.StorageBackend.SIZE]
    fmt_opts:         reserve u8[volume.FormatOptions.SIZE]
    server:           reserve u8[srv.StorageServer.SIZE]
    req_ctx:          reserve u8[srv.RequestContext.SIZE]
    action:           reserve u8[srv.DispatchAction.SIZE]

    req_buf:          reserve u8[4096]
    rep_buf:          reserve u8[4096]
    vol_info:         reserve u8[protocol.VolumeInfo.SIZE]
    fmt_span:         reserve u8[client.ByteSpan.SIZE]
    obj_info:         reserve u8[protocol.ObjectInfo.SIZE]
    xfer_rep:         reserve u8[protocol.TransferReply.SIZE]
    rep_hdr:          reserve u8[protocol.MessageHeader.SIZE]
    rep_pay:          reserve u8[client.ByteSpan.SIZE]
    list_walker:      reserve u8[client.DirectoryListWalker.SIZE]
    parsed_entry:     reserve u8[client.ParsedListEntry.SIZE]

    // Client request parameter structs
    open_params:      reserve u8[client.OpenChildParams.SIZE]
    create_params:    reserve u8[client.CreateObjectParams.SIZE]
    rename_params:    reserve u8[client.RenameChildParams.SIZE]
    list_params:      reserve u8[client.ListDirectoryParams.SIZE]
    xfer_params:      reserve u8[client.TransferParams.SIZE]
    clone_params:     reserve u8[client.CloneRangeParams.SIZE]
    setinfo_params:   reserve u8[client.SetObjectInfoParams.SIZE]

    // Saved IDs & mock slabs
    root_sid:         reserve u64
    derived_ro_sid:   reserve u64
    derived_rw_sid:   reserve u64
    next_req_id:      reserve u64
    write_slab_id:    reserve u32
    read_slab_id:     reserve u32
    write_slab_ptr:   reserve u64
    read_slab_ptr:    reserve u64

    id_docs:          reserve u64
    id_sub:           reserve u64
    id_archive:       reserve u64
    id_hello:         reserve u64
    id_big:           reserve u64
    id_cloned:        reserve u64
    id_tx_file:       reserve u64
    id_long_entry:    reserve u64
    long_entry_cookie: reserve u64
    snap1_id:         reserve u64
    snap2_id:         reserve u64
    tx1_id:           reserve u64
    tx2_id:           reserve u64
    tx3_id:           reserve u64
    tx4_id:           reserve u64
    id_w2_sys:        reserve u64
    id_w2_home:       reserve u64
    id_w2_app:        reserve u64
    id_w2_staged:     reserve u64
    id_w2_notes:      reserve u64
    server2:          reserve u8[srv.StorageServer.SIZE]
    ho_entries:       reserve u8[srv.HandoverSessionEntry.SIZE * 4]
    ho_cnt:           reserve u64
    ho_sid:           reserve u64
    ho_ch:            reserve u64
    ho_sid2:          reserve u64
    id_w2_aborted:    reserve u64

    long_name_buf:    reserve u8[LONG_NAME_BYTES]
    name_scratch:     reserve u8[64]
    seen_archive_cnt: reserve u64
    seen_long_flag:   reserve u64
    fail_buf:         reserve u8[8]
end

region text, alloc, exec, align=16

    // ========================================================================
    // Diagnostic, Memory & RAM Disk Helpers
    // ========================================================================

    write_stdout:
        mov rdx, rsi
        mov rsi, rdi
        mov edi, 1
        mov eax, SYS_WRITE
        syscall
        ret

    fail_step:
        lea rsi, [rip + fail_buf]
        mov word [rsi], di
        mov byte [rsi + 2], 10
        mov eax, SYS_WRITE
        mov edi, 2
        lea rsi, [rip + msg_fail]
        mov edx, MSG_FAIL_LEN
        syscall
        mov eax, SYS_WRITE
        mov edi, 2
        lea rsi, [rip + fail_buf]
        mov edx, 3
        syscall
        mov eax, SYS_EXIT
        mov edi, 1
        syscall

    mmap_anon:
        mov rsi, rdi
        xor edi, edi
        mov edx, PROT_READ_WRITE
        mov r10d, MAP_PRIVATE_ANON
        mov r8, -1
        xor r9d, r9d
        mov eax, SYS_MMAP
        syscall
        cmp rax, -4095
        jae .mm_fail
        ret
    .mm_fail:
        xor eax, eax
        ret

    munmap_anon:
        test rdi, rdi
        jz .mu_done
        mov eax, SYS_MUNMAP
        syscall
    .mu_done:
        ret

    // StorageBackend callbacks (exact leak accounting!)
    ram_read_blocks:
        mov r8, [rdi + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .err
        cmp rax, r8
        ja .err
        mov r9, [rdi + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        add r10, [rdi + RamDiskState.image_ptr]
        mov r11, rdx
        imul r11, r9
        mov rdi, rcx
        mov rsi, r10
        mov rdx, r11
        call crypto.copy_bytes
        xor eax, eax
        ret
    .err:
        mov eax, format.STATUS_IO_ERROR
        ret

    ram_write_blocks:
        mov r8, [rdi + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .err
        cmp rax, r8
        ja .err
        inc qword [rdi + RamDiskState.write_count]
        mov r9, [rdi + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        add r10, [rdi + RamDiskState.image_ptr]
        mov r11, rdx
        imul r11, r9
        mov rdi, r10
        mov rsi, rcx
        mov rdx, r11
        call crypto.copy_bytes
        xor eax, eax
        ret
    .err:
        mov eax, format.STATUS_IO_ERROR
        ret

    ram_flush_media:
        xor eax, eax
        ret

    ram_discard_blocks:
        xor eax, eax
        ret

    ram_alloc_mem:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rsi
        test r12, r12
        jz .alloc_zero
        mov rdi, r12
        call mmap_anon
        test rax, rax
        jz .alloc_zero
        inc qword [rbx + RamDiskState.live_alloc_count]
        add qword [rbx + RamDiskState.live_alloc_bytes], r12
        pop r12
        pop rbx
        ret
    .alloc_zero:
        xor eax, eax
        pop r12
        pop rbx
        ret

    ram_free_mem:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rdx
        test rsi, rsi
        jz .free_done
        mov rdi, rsi
        mov rsi, r12
        call munmap_anon
        dec qword [rbx + RamDiskState.live_alloc_count]
        sub qword [rbx + RamDiskState.live_alloc_bytes], r12
    .free_done:
        pop r12
        pop rbx
        ret

    ram_now_ns:
        mov rax, [rdi + RamDiskState.clock_ns]
        add rax, 1000
        mov [rdi + RamDiskState.clock_ns], rax
        ret

    // Helper: next_rid() -> rax
    next_rid:
        mov rax, [rip + next_req_id]
        inc rax
        mov [rip + next_req_id], rax
        ret

    // Helper: dispatch_request(rdi=session_id, esi=req_bytes, rdx=incoming_handle) -> eax = reply_header.status
    dispatch_request:
        push rbx
        lea rbx, [rip + req_ctx]
        mov [rbx + srv.RequestContext.session_id], rdi
        lea rax, [rip + req_buf]
        mov [rbx + srv.RequestContext.request_buffer], rax
        mov [rbx + srv.RequestContext.request_bytes], esi
        mov dword [rbx + srv.RequestContext.reserved0], 0
        mov [rbx + srv.RequestContext.incoming_handle], rdx
        lea rax, [rip + rep_buf]
        mov [rbx + srv.RequestContext.reply_buffer], rax
        mov dword [rbx + srv.RequestContext.reply_capacity], 4096
        mov dword [rbx + srv.RequestContext.out_reply_bytes], 0

        lea rdi, [rip + server]
        mov rsi, rbx
        lea rdx, [rip + action]
        call srv.handle_request
        test eax, eax
        jnz .disp_err

        lea rax, [rip + rep_buf]
        mov eax, [rax + protocol.MessageHeader.status]
        pop rbx
        ret
    .disp_err:
        pop rbx
        ret

    // Helper: write_raw_header(edi=op, rsi=obj_id, rdx=tx_id, ecx=payload_bytes, r8d=aux) -> rax=req_id
    write_raw_header:
        push rbx
        push r12
        push r13
        push r14
        push r15
        mov r12d, edi
        mov r13, rsi
        mov r14, rdx
        mov r15d, ecx
        mov ebx, r8d

        lea rdi, [rip + req_buf]
        mov esi, protocol.MessageHeader.SIZE
        call crypto.zero_bytes

        lea rdi, [rip + req_buf]
        call protocol.write_protocol_magic

        call next_rid
        lea rdi, [rip + req_buf]
        mov [rdi + protocol.MessageHeader.request_id], rax
        mov [rdi + protocol.MessageHeader.object_id], r13
        mov [rdi + protocol.MessageHeader.transaction_id], r14
        mov [rdi + protocol.MessageHeader.operation], r12w
        mov word [rdi + protocol.MessageHeader.flags], 0
        mov dword [rdi + protocol.MessageHeader.status], 0
        mov [rdi + protocol.MessageHeader.payload_bytes], r15d
        mov [rdi + protocol.MessageHeader.auxiliary], ebx

        pop r15
        pop r14
        pop r13
        pop r12
        pop rbx
        ret

    // ========================================================================
    // Main Host Test Driver
    // ========================================================================

    _start:
        // Initialize RAM disk (16 MiB, zeroed) & StorageBackend
        lea rdi, [rip + disk_state]
        mov esi, RamDiskState.SIZE
        call crypto.zero_bytes

        mov edi, DISK_TOTAL_BYTES
        call mmap_anon
        test rax, rax
        jz .fail_10
        mov [rip + disk_state + RamDiskState.image_ptr], rax
        mov qword [rip + disk_state + RamDiskState.total_blocks], DISK_TOTAL_BLOCKS
        mov qword [rip + disk_state + RamDiskState.block_bytes], DISK_BLOCK_BYTES
        mov rax, 1700000000000000000
        mov [rip + disk_state + RamDiskState.clock_ns], rax

        lea rdi, [rip + backend]
        lea rax, [rip + disk_state]
        mov [rdi + storage_io.StorageBackend.context], rax
        lea rax, [rip + ram_read_blocks]
        mov [rdi + storage_io.StorageBackend.read_blocks_fn], rax
        lea rax, [rip + ram_write_blocks]
        mov [rdi + storage_io.StorageBackend.write_blocks_fn], rax
        lea rax, [rip + ram_flush_media]
        mov [rdi + storage_io.StorageBackend.flush_media_fn], rax
        lea rax, [rip + ram_discard_blocks]
        mov [rdi + storage_io.StorageBackend.discard_blocks_fn], rax
        lea rax, [rip + ram_alloc_mem]
        mov [rdi + storage_io.StorageBackend.allocate_memory_fn], rax
        lea rax, [rip + ram_free_mem]
        mov [rdi + storage_io.StorageBackend.free_memory_fn], rax
        lea rax, [rip + ram_now_ns]
        mov [rdi + storage_io.StorageBackend.now_nanoseconds_fn], rax

        // ====================================================================
        // SUITE 1: Blank Disk Probe (0 Writes!), Format & GET_VOLUME_INFO
        // ====================================================================
        lea rdi, [rip + server]
        lea rsi, [rip + backend]
        mov edx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call srv.mount_and_start
        test eax, eax
        jz .fail_11                                     // blank disk MUST NOT mount!
        cmp qword [rip + disk_state + RamDiskState.write_count], 0
        jne .fail_12                                    // MUST write 0 bytes on blank disk!
        cmp qword [rip + disk_state + RamDiskState.live_alloc_count], 0
        jne .fail_12

        // Format fresh 16 MiB GFS v1 volume
        lea rdi, [rip + fmt_opts]
        mov esi, volume.FormatOptions.SIZE
        call crypto.zero_bytes
        mov qword [rip + fmt_opts + volume.FormatOptions.total_blocks], DISK_TOTAL_BLOCKS
        mov dword [rip + fmt_opts + volume.FormatOptions.block_bytes], DISK_BLOCK_BYTES
        mov dword [rip + fmt_opts + volume.FormatOptions.metadata_page_bytes], DISK_PAGE_BYTES

        lea rdi, [rip + server]
        lea rsi, [rip + backend]
        lea rdx, [rip + fmt_opts]
        call srv.format_and_start
        test eax, eax
        jnz .fail_13

        // Register root session
        lea rdi, [rip + server]
        mov esi, 0x10004                                // mock channel handle
        mov edx, format.ROOT_DIRECTORY_ID
        mov ecx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea r8, [rip + root_sid]
        call srv.register_session
        test eax, eax
        jnz .fail_14

        // Send GET_VOLUME_INFO via client builder & parse via client parser
        call next_rid
        mov r12, rax
        mov rdi, r12
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_volume_info_request
        test eax, eax
        jnz .fail_15
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_15

        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + vol_info]
        lea r8, [rip + fmt_span]
        call client.parse_volume_info_reply
        test eax, eax
        jnz .fail_16

        cmp dword [rip + vol_info + protocol.VolumeInfo.protocol_version], 1
        jne .fail_16
        cmp word [rip + vol_info + protocol.VolumeInfo.profile_tier], 3
        jne .fail_16
        mov rax, [rip + vol_info + protocol.VolumeInfo.capabilities]
        test rax, protocol.CAPABILITY_ATOMIC_OBJECT_REPLACE
        jz .fail_16
        cmp qword [rip + vol_info + protocol.VolumeInfo.max_file_bytes], -1
        jne .fail_16
        cmp qword [rip + vol_info + protocol.VolumeInfo.max_name_bytes], -1
        jne .fail_16
        cmp qword [rip + vol_info + protocol.VolumeInfo.total_bytes], DISK_TOTAL_BYTES
        jne .fail_16
        cmp qword [rip + vol_info + protocol.VolumeInfo.free_bytes], 0
        je .fail_16
        cmp qword [rip + fmt_span + client.ByteSpan.byte_count], 3
        jne .fail_16
        mov rdi, [rip + fmt_span + client.ByteSpan.data]
        lea rsi, [rip + str_gfs]
        mov edx, 3
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_16

        lea rdi, [rip + msg_s1]
        mov esi, MSG_S1_LEN
        call write_stdout

        // ====================================================================
        // SUITE 2: CREATE_OBJECT (dir + file), Multi-Component OPEN_CHILD, Dir Stats
        // ====================================================================
        // Helper macro-like calls using client.build_create_object_request:
        // Create /docs (dir)
        lea rdi, [rip + create_params]
        mov esi, client.CreateObjectParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov qword [rip + create_params + client.CreateObjectParams.parent_object_id], 0
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_DIRECTORY
        lea rax, [rip + str_docs]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 4
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        test eax, eax
        jnz .fail_20
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_20
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_20
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_docs], rax

        // Create /docs/sub (dir)
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_docs]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_DIRECTORY
        lea rax, [rip + str_sub]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 3
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_21
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_21
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_sub], rax

        // Create /docs/sub/hello.txt (file)
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_sub]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + str_hello]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 9
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_22
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_22
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_hello], rax

        // Create /docs/big.bin (file)
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_docs]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + str_big]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 7
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_23
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_23
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_big], rax

        // Create /archive (dir)
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov qword [rip + create_params + client.CreateObjectParams.parent_object_id], 0
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_DIRECTORY
        lea rax, [rip + str_archive]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 7
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_24
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_24
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_archive], rax

        // Multi-component relative OPEN_CHILD: "docs/sub/hello.txt" anchored at object_id = 0!
        lea rdi, [rip + open_params]
        mov esi, client.OpenChildParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + open_params + client.OpenChildParams.request_id], r12
        mov qword [rip + open_params + client.OpenChildParams.parent_object_id], 0
        lea rax, [rip + str_rel_path]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.inline_data], rax
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 18
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        test eax, eax
        jnz .fail_25
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_25
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_25
        mov rax, [rip + id_hello]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .fail_25

        // Verify GET_OBJECT_INFO recursive DirectoryStatistics on root (0):
        // direct_child_count == 2 (docs, archive), descendant_directories == 3 (docs, sub, archive), descendant_files == 2 (hello.txt, big.bin)!
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov r12, rax
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_26
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_26
        cmp qword [rip + obj_info + protocol.ObjectInfo.direct_child_count], 2
        jne .fail_26
        cmp qword [rip + obj_info + protocol.ObjectInfo.descendant_directories], 3
        jne .fail_26
        cmp qword [rip + obj_info + protocol.ObjectInfo.descendant_files], 2
        jne .fail_26

        lea rdi, [rip + msg_s2]
        mov esi, MSG_S2_LEN
        call write_stdout

        // ====================================================================
        // SUITE 3: REGISTER_SLAB, Inline & 1.5MiB Slab WRITE/READ, SET_FILE_SIZE, MAP_AS_MEMORY
        // ====================================================================
        // Allocate two 2 MiB host buffers as mock VmObj slabs
        mov edi, SLAB_BYTES
        call mmap_anon
        test rax, rax
        jz .fail_30
        mov [rip + write_slab_ptr], rax
        mov edi, SLAB_BYTES
        call mmap_anon
        test rax, rax
        jz .fail_30
        mov [rip + read_slab_ptr], rax

        // Register write slab via OPERATION_REGISTER_SLAB
        mov edi, protocol.OPERATION_REGISTER_SLAB
        xor esi, esi
        xor edx, edx
        mov ecx, 8
        xor r8d, r8d
        call write_raw_header
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE], SLAB_BYTES
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + 8
        mov edx, 0x20001                                // mock VmObj handle 1
        call dispatch_request
        test eax, eax
        jnz .fail_30
        mov eax, [rip + action + srv.DispatchAction.flags]
        test eax, srv.ACTION_REGISTER_SLAB
        jz .fail_30
        mov eax, [rip + action + srv.DispatchAction.slab_id]
        mov [rip + write_slab_id], eax

        // Attach host slab mapping (mimicking storage.asm's SYS_VM_MAP)
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, [rip + write_slab_id]
        mov rcx, [rip + write_slab_ptr]
        mov r8d, SLAB_BYTES
        call srv.attach_slab_mapping
        test eax, eax
        jnz .fail_30

        // Register read slab
        mov edi, protocol.OPERATION_REGISTER_SLAB
        xor esi, esi
        xor edx, edx
        mov ecx, 8
        xor r8d, r8d
        call write_raw_header
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE], SLAB_BYTES
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + 8
        mov edx, 0x20002                                // mock VmObj handle 2
        call dispatch_request
        test eax, eax
        jnz .fail_31
        mov eax, [rip + action + srv.DispatchAction.slab_id]
        mov [rip + read_slab_id], eax
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, [rip + read_slab_id]
        mov rcx, [rip + read_slab_ptr]
        mov r8d, SLAB_BYTES
        call srv.attach_slab_mapping
        test eax, eax
        jnz .fail_31

        // Also test slab-based OPEN_CHILD ("docs/sub/hello.txt" placed in write_slab)
        mov rdi, [rip + write_slab_ptr]
        lea rsi, [rip + str_rel_path]
        mov edx, 18
        call crypto.copy_bytes
        lea rdi, [rip + open_params]
        mov esi, client.OpenChildParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + open_params + client.OpenChildParams.request_id], r12
        mov qword [rip + open_params + client.OpenChildParams.parent_object_id], 0
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 18
        mov eax, [rip + write_slab_id]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.slab_id], eax
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        test eax, eax
        jnz .fail_31
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_31
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_31
        mov rax, [rip + id_hello]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .fail_31

        // 3a. Inline WRITE_BYTES + inline READ_BYTES on hello.txt
        lea rdi, [rip + xfer_params]
        mov esi, client.TransferParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + xfer_params + client.TransferParams.request_id], r12
        mov rax, [rip + id_hello]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], STR_HELLO_BODY_LEN
        lea rax, [rip + str_hello_body]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_WRITE_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        test eax, eax
        jnz .fail_32
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_32
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + xfer_rep]
        call client.parse_transfer_reply
        test eax, eax
        jnz .fail_32
        cmp qword [rip + xfer_rep + protocol.TransferReply.bytes_transferred], STR_HELLO_BODY_LEN
        jne .fail_32

        // Inline READ_BYTES back
        call next_rid
        mov r12, rax
        mov [rip + xfer_params + client.TransferParams.request_id], r12
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_READ_BYTES
        mov qword [rip + xfer_params + client.TransferParams.inline_write_data], 0
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_32
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + xfer_rep]
        call client.parse_transfer_reply
        test eax, eax
        jnz .fail_32
        cmp qword [rip + xfer_rep + protocol.TransferReply.bytes_transferred], STR_HELLO_BODY_LEN
        jne .fail_32
        lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.TransferReply.SIZE]
        lea rsi, [rip + str_hello_body]
        mov edx, STR_HELLO_BODY_LEN
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_32

        // 3b. Fill write_slab with deterministic 1.5 MiB pattern -> slab WRITE_BYTES to big.bin -> slab READ_BYTES -> compare!
        mov rbx, [rip + write_slab_ptr]
        xor rcx, rcx
    .fill_big_loop:
        cmp rcx, BIG_FILE_BYTES
        jae .fill_big_done
        mov rax, rcx
        imul rax, 131
        xor rax, 0x5A
        mov [rbx + rcx], al
        inc rcx
        jmp .fill_big_loop
    .fill_big_done:

        lea rdi, [rip + xfer_params]
        mov esi, client.TransferParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + xfer_params + client.TransferParams.request_id], r12
        mov rax, [rip + id_big]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], BIG_FILE_BYTES
        mov eax, [rip + write_slab_id]
        mov [rip + xfer_params + client.TransferParams.slab_id], eax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_WRITE_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        test eax, eax
        jnz .fail_33
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_33
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + xfer_rep]
        call client.parse_transfer_reply
        test eax, eax
        jnz .fail_33
        cmp qword [rip + xfer_rep + protocol.TransferReply.updated_size], BIG_FILE_BYTES
        jne .fail_33

        // Read 1.5 MiB back into read_slab
        call next_rid
        mov r12, rax
        mov [rip + xfer_params + client.TransferParams.request_id], r12
        mov eax, [rip + read_slab_id]
        mov [rip + xfer_params + client.TransferParams.slab_id], eax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_READ_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_34
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + xfer_rep]
        call client.parse_transfer_reply
        test eax, eax
        jnz .fail_34
        cmp qword [rip + xfer_rep + protocol.TransferReply.bytes_transferred], BIG_FILE_BYTES
        jne .fail_34
        mov rdi, [rip + write_slab_ptr]
        mov rsi, [rip + read_slab_ptr]
        mov edx, BIG_FILE_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_34

        // Verify docs/ recursive subtree_logical_bytes == STR_HELLO_BODY_LEN + BIG_FILE_BYTES!
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        mov rsi, [rip + id_docs]
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov r12, rax
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_35
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_35
        mov rax, BIG_FILE_BYTES + STR_HELLO_BODY_LEN
        cmp [rip + obj_info + protocol.ObjectInfo.subtree_logical_bytes], rax
        jne .fail_35

        // 3c. SET_FILE_SIZE sparse extend on hello.txt (47 -> 8192) then truncate back to 47!
        mov edi, protocol.OPERATION_SET_FILE_SIZE
        mov rsi, [rip + id_hello]
        xor edx, edx
        mov ecx, 8
        xor r8d, r8d
        call write_raw_header
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE], 8192
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + 8
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_36

        mov edi, protocol.OPERATION_SET_FILE_SIZE
        mov rsi, [rip + id_hello]
        xor edx, edx
        mov ecx, 8
        xor r8d, r8d
        call write_raw_header
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE], STR_HELLO_BODY_LEN
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + 8
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_36

        // 3d. OPERATION_MAP_AS_MEMORY on big.bin -> returns ACTION_MAP_AS_MEMORY_VMO + byte_count == BIG_FILE_BYTES!
        mov edi, protocol.OPERATION_MAP_AS_MEMORY
        mov rsi, [rip + id_big]
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_37
        mov eax, [rip + action + srv.DispatchAction.flags]
        test eax, srv.ACTION_MAP_AS_MEMORY_VMO
        jz .fail_37
        cmp qword [rip + action + srv.DispatchAction.byte_count], BIG_FILE_BYTES
        jne .fail_37

        lea rdi, [rip + msg_s3]
        mov esi, MSG_S3_LEN
        call write_stdout

        // ====================================================================
        // SUITE 4: LIST_DIRECTORY Cursor Pagination (25 entries + 300B long name) & READ_DIRECTORY_ENTRY_NAME
        // ====================================================================
        // Create 24 short entries "item_00" .. "item_23" inside /archive
        xor r14d, r14d
    .mk_arch_loop:
        cmp r14d, ARCHIVE_COUNT - 1
        jae .mk_arch_long
        lea rdi, [rip + name_scratch]
        mov dword [rdi], 0x6d657469                     // "item"
        mov byte [rdi + 4], '_'
        mov eax, r14d
        xor edx, edx
        mov ecx, 10
        div ecx
        add al, '0'
        add dl, '0'
        mov [rdi + 5], al
        mov [rdi + 6], dl

        lea rdi, [rip + create_params]
        mov esi, client.CreateObjectParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + create_params + client.CreateObjectParams.request_id], rax
        mov rax, [rip + id_archive]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + name_scratch]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 7
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_40
        inc r14d
        jmp .mk_arch_loop

    .mk_arch_long:
        // Create 25th entry with 300-byte name ("long_name_AAAA...Z")
        lea rdi, [rip + long_name_buf]
        xor ecx, ecx
    .fill_lname:
        cmp ecx, LONG_NAME_BYTES
        jae .fill_lname_done
        mov eax, ecx
        and eax, 15
        add al, 'a'
        mov [rdi + rcx], al
        inc ecx
        jmp .fill_lname
    .fill_lname_done:
        mov dword [rdi], 0x676e6f6c                     // "long"
        mov byte [rdi + LONG_NAME_BYTES - 1], 'Z'

        lea rdi, [rip + create_params]
        mov esi, client.CreateObjectParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_archive]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + long_name_buf]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], LONG_NAME_BYTES
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_41
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_41
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_long_entry], rax

        // Paginate /archive with tight 160-byte inline page cap -> forces multi-page cursor pagination AND truncation of 300B name!
        lea rdi, [rip + list_params]
        mov esi, client.ListDirectoryParams.SIZE
        call crypto.zero_bytes
        mov rax, [rip + id_archive]
        mov [rip + list_params + client.ListDirectoryParams.directory_object_id], rax
        mov qword [rip + list_params + client.ListDirectoryParams.output_slab + protocol.NameSpan.byte_count], 160
        mov qword [rip + seen_archive_cnt], 0
        mov qword [rip + seen_long_flag], 0
        xor r15d, r15d                                  // page counter (must be > 1!)

    .list_page_loop:
        call next_rid
        mov r12, rax
        mov [rip + list_params + client.ListDirectoryParams.request_id], r12
        lea rdi, [rip + list_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_list_directory_request
        test eax, eax
        jnz .fail_42
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_42
        inc r15d

        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        mov ecx, protocol.OPERATION_LIST_DIRECTORY
        lea r8, [rip + rep_hdr]
        lea r9, [rip + rep_pay]
        call client.parse_reply_header
        test eax, eax
        jnz .fail_42

        // First 16 bytes of payload = next_cursor; remaining bytes = packed DirectoryListEntry records
        mov rax, [rip + rep_pay + client.ByteSpan.byte_count]
        cmp rax, 16
        jb .fail_42
        mov rbx, [rip + rep_pay + client.ByteSpan.data]
        mov rcx, [rbx + 0]
        mov rdx, [rbx + 8]
        mov [rip + list_params + client.ListDirectoryParams.cursor + protocol.DirectoryCursor.primary], rcx
        mov [rip + list_params + client.ListDirectoryParams.cursor + protocol.DirectoryCursor.secondary], rdx

        lea rdi, [rip + list_walker]
        lea rsi, [rbx + 16]
        lea rdx, [rax - 16]
        call client.init_directory_list_walker
        test eax, eax
        jnz .fail_42

    .walk_entry_loop:
        lea rdi, [rip + list_walker]
        lea rsi, [rip + parsed_entry]
        call client.parse_next_list_entry
        cmp eax, client.LIST_WALK_DONE
        je .walk_entry_done
        cmp eax, client.LIST_WALK_ENTRY
        jne .fail_43
        inc qword [rip + seen_archive_cnt]
        mov rax, [rip + parsed_entry + client.ParsedListEntry.entry + protocol.DirectoryListEntry.object_id]
        cmp rax, [rip + id_long_entry]
        jne .walk_entry_loop
        // Long entry MUST be flagged truncated & preserve exact name_bytes == 300!
        cmp qword [rip + parsed_entry + client.ParsedListEntry.entry + protocol.DirectoryListEntry.name_bytes], LONG_NAME_BYTES
        jne .fail_43
        cmp dword [rip + parsed_entry + client.ParsedListEntry.name_truncated], 1
        jne .fail_43
        mov rax, [rip + parsed_entry + client.ParsedListEntry.entry + protocol.DirectoryListEntry.entry_cookie]
        mov [rip + long_entry_cookie], rax
        mov qword [rip + seen_long_flag], 1
        jmp .walk_entry_loop

    .walk_entry_done:
        mov rax, [rip + list_params + client.ListDirectoryParams.cursor + protocol.DirectoryCursor.primary]
        or rax, [rip + list_params + client.ListDirectoryParams.cursor + protocol.DirectoryCursor.secondary]
        jnz .list_page_loop

        // Verify ALL 25 entries seen across multiple pages and long entry found!
        cmp qword [rip + seen_archive_cnt], ARCHIVE_COUNT
        jne .fail_44
        cmp r15d, 2
        jb .fail_44
        cmp qword [rip + seen_long_flag], 1
        jne .fail_44

        // Fetch full 300-byte name via OPERATION_READ_DIRECTORY_ENTRY_NAME (inline + slab)
        mov edi, protocol.OPERATION_READ_DIRECTORY_ENTRY_NAME
        mov rsi, [rip + id_archive]
        xor edx, edx
        mov ecx, srv.ReadDirectoryEntryNameRequest.SIZE
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, srv.ReadDirectoryEntryNameRequest.SIZE
        call crypto.zero_bytes
        mov rax, [rip + long_entry_cookie]
        mov [rip + req_buf + protocol.MessageHeader.SIZE + srv.ReadDirectoryEntryNameRequest.entry_cookie], rax
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.ReadDirectoryEntryNameRequest.byte_offset], 0
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.ReadDirectoryEntryNameRequest.byte_count], LONG_NAME_BYTES
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + srv.ReadDirectoryEntryNameRequest.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_45
        cmp dword [rip + rep_buf + protocol.MessageHeader.payload_bytes], LONG_NAME_BYTES
        jne .fail_45
        lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE]
        lea rsi, [rip + long_name_buf]
        mov edx, LONG_NAME_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_45

        // Now fetch via registered read_slab!
        mov eax, [rip + read_slab_id]
        mov [rip + req_buf + protocol.MessageHeader.SIZE + srv.ReadDirectoryEntryNameRequest.output_slab + protocol.NameSpan.slab_id], eax
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.ReadDirectoryEntryNameRequest.output_slab + protocol.NameSpan.byte_count], LONG_NAME_BYTES
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + srv.ReadDirectoryEntryNameRequest.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_46
        mov rdi, [rip + read_slab_ptr]
        lea rsi, [rip + long_name_buf]
        mov edx, LONG_NAME_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_46

        lea rdi, [rip + msg_s4]
        mov esi, MSG_S4_LEN
        call write_stdout

        // ====================================================================
        // SUITE 5: Cross-Directory Atomic RENAME_CHILD (/docs/sub/hello.txt -> /archive/moved_hello.txt)
        // ====================================================================
        lea rdi, [rip + rename_params]
        mov esi, client.RenameChildParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + rename_params + client.RenameChildParams.request_id], rax
        mov rax, [rip + id_sub]
        mov [rip + rename_params + client.RenameChildParams.source_directory_id], rax
        mov rax, [rip + id_archive]
        mov [rip + rename_params + client.RenameChildParams.destination_directory_id], rax
        lea rax, [rip + str_hello]
        mov [rip + rename_params + client.RenameChildParams.source_name + client.NameInput.inline_data], rax
        mov qword [rip + rename_params + client.RenameChildParams.source_name + client.NameInput.byte_count], 9
        lea rax, [rip + str_moved_hello]
        mov [rip + rename_params + client.RenameChildParams.destination_name + client.NameInput.inline_data], rax
        mov qword [rip + rename_params + client.RenameChildParams.destination_name + client.NameInput.byte_count], 15
        lea rdi, [rip + rename_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_rename_child_request
        test eax, eax
        jnz .fail_50
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_50

        // Verify /docs/sub now has 0 children & /archive has 26 children!
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        mov rsi, [rip + id_sub]
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov r12, rax
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_51
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        cmp qword [rip + obj_info + protocol.ObjectInfo.direct_child_count], 0
        jne .fail_51

        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        mov rsi, [rip + id_archive]
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov r12, rax
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        cmp qword [rip + obj_info + protocol.ObjectInfo.direct_child_count], ARCHIVE_COUNT + 1
        jne .fail_52
        cmp qword [rip + obj_info + protocol.ObjectInfo.subtree_logical_bytes], STR_HELLO_BODY_LEN
        jne .fail_52

        lea rdi, [rip + msg_s5]
        mov esi, MSG_S5_LEN
        call write_stdout

        // ====================================================================
        // SUITE 6: SET_OBJECT_INFO (OBJECT_FLAG_IMMUTABLE, LZ4, Quota & Timestamps)
        // ====================================================================
        // Mark moved_hello.txt IMMUTABLE + LZ4
        lea rdi, [rip + setinfo_params]
        mov esi, client.SetObjectInfoParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + setinfo_params + client.SetObjectInfoParams.request_id], rax
        mov rax, [rip + id_hello]
        mov [rip + setinfo_params + client.SetObjectInfoParams.object_id], rax
        mov qword [rip + setinfo_params + client.SetObjectInfoParams.info + protocol.SetObjectInfoRequest.field_mask], client.SET_OBJECT_INFO_FIELD_FLAGS | client.SET_OBJECT_INFO_FIELD_MODIFIED
        mov rax, 1750000000000000000
        mov [rip + setinfo_params + client.SetObjectInfoParams.info + protocol.SetObjectInfoRequest.modified_nanoseconds], rax
        mov word [rip + setinfo_params + client.SetObjectInfoParams.info + protocol.SetObjectInfoRequest.flags], format.OBJECT_FLAG_IMMUTABLE | format.OBJECT_FLAG_COMPRESS_LZ4
        lea rdi, [rip + setinfo_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_set_object_info_request
        test eax, eax
        jnz .fail_60
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_60

        // Attempt WRITE_BYTES on immutable file -> MUST return STATUS_ACCESS_DENIED!
        lea rdi, [rip + xfer_params]
        mov esi, client.TransferParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_hello]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 4
        lea rax, [rip + str_docs]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_WRITE_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_61

        // Attempt SET_FILE_SIZE on immutable file -> MUST return STATUS_ACCESS_DENIED!
        mov edi, protocol.OPERATION_SET_FILE_SIZE
        mov rsi, [rip + id_hello]
        xor edx, edx
        mov ecx, 8
        xor r8d, r8d
        call write_raw_header
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE], 0
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + 8
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_62

        // Attempt DELETE_CHILD on immutable file -> MUST return STATUS_ACCESS_DENIED!
        mov edi, protocol.OPERATION_DELETE_CHILD
        mov rsi, [rip + id_archive]
        xor edx, edx
        mov ecx, protocol.NameSpan.SIZE + 15
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.NameSpan.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.NameSpan.byte_count], 15
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + protocol.NameSpan.SIZE]
        lea rsi, [rip + str_moved_hello]
        mov edx, 15
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + protocol.NameSpan.SIZE + 15
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_63

        // Verify timestamp & flags reflected in GET_OBJECT_INFO
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        mov rsi, [rip + id_hello]
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov r12, rax
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, 1750000000000000000
        cmp [rip + obj_info + protocol.ObjectInfo.modified_nanoseconds], rax
        jne .fail_64
        movzx eax, word [rip + obj_info + protocol.ObjectInfo.flags]
        test eax, protocol.OBJECT_INFO_FLAG_READ_ONLY
        jz .fail_64
        test eax, protocol.OBJECT_INFO_FLAG_COMPRESSED
        jz .fail_64

        // Clear IMMUTABLE flag & delete moved_hello.txt cleanly!
        lea rdi, [rip + setinfo_params]
        mov esi, client.SetObjectInfoParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + setinfo_params + client.SetObjectInfoParams.request_id], rax
        mov rax, [rip + id_hello]
        mov [rip + setinfo_params + client.SetObjectInfoParams.object_id], rax
        mov qword [rip + setinfo_params + client.SetObjectInfoParams.info + protocol.SetObjectInfoRequest.field_mask], client.SET_OBJECT_INFO_FIELD_FLAGS
        mov word [rip + setinfo_params + client.SetObjectInfoParams.info + protocol.SetObjectInfoRequest.flags], 0
        lea rdi, [rip + setinfo_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_set_object_info_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_65

        mov edi, protocol.OPERATION_DELETE_CHILD
        mov rsi, [rip + id_archive]
        xor edx, edx
        mov ecx, protocol.NameSpan.SIZE + 15
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.NameSpan.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.NameSpan.byte_count], 15
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + protocol.NameSpan.SIZE]
        lea rsi, [rip + str_moved_hello]
        mov edx, 15
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + protocol.NameSpan.SIZE + 15
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_65

        // Set subtree_quota_bytes on /docs/sub
        lea rdi, [rip + setinfo_params]
        mov esi, client.SetObjectInfoParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + setinfo_params + client.SetObjectInfoParams.request_id], rax
        mov rax, [rip + id_sub]
        mov [rip + setinfo_params + client.SetObjectInfoParams.object_id], rax
        mov qword [rip + setinfo_params + client.SetObjectInfoParams.info + protocol.SetObjectInfoRequest.field_mask], client.SET_OBJECT_INFO_FIELD_QUOTA
        mov qword [rip + setinfo_params + client.SetObjectInfoParams.info + protocol.SetObjectInfoRequest.subtree_quota_bytes], 65536
        lea rdi, [rip + setinfo_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_set_object_info_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_66

        lea rdi, [rip + msg_s6]
        mov esi, MSG_S6_LEN
        call write_stdout

        // ====================================================================
        // SUITE 7: Extended Attributes (Inline + 6000B Slab GET/SET/DELETE)
        // ====================================================================
        // 7a. Inline ATTRIBUTE_SET on /docs ("user.author" = "Ruby-GFS-v1")
        mov edi, protocol.OPERATION_ATTRIBUTE_SET
        mov rsi, [rip + id_docs]
        xor edx, edx
        mov ecx, srv.AttributeSetRequest.SIZE + 11 + 11
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, srv.AttributeSetRequest.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.name + protocol.NameSpan.slab_offset], 0
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.name + protocol.NameSpan.byte_count], 11
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.value + protocol.NameSpan.slab_offset], 11
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.value + protocol.NameSpan.byte_count], 11
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.SIZE]
        lea rsi, [rip + str_attr_short_n]
        mov edx, 11
        call crypto.copy_bytes
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.SIZE + 11]
        lea rsi, [rip + str_attr_short_v]
        mov edx, 11
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + srv.AttributeSetRequest.SIZE + 22
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_70

        // Inline ATTRIBUTE_GET back
        mov edi, protocol.OPERATION_ATTRIBUTE_GET
        mov rsi, [rip + id_docs]
        xor edx, edx
        mov ecx, srv.AttributeGetRequest.SIZE + 11
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, srv.AttributeGetRequest.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.name + protocol.NameSpan.byte_count], 11
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.SIZE]
        lea rsi, [rip + str_attr_short_n]
        mov edx, 11
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + srv.AttributeGetRequest.SIZE + 11
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_71
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE], 11
        jne .fail_71
        lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE + 8]
        lea rsi, [rip + str_attr_short_v]
        mov edx, 11
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_71

        // 7b. 6000-byte Slab ATTRIBUTE_SET + Slab ATTRIBUTE_GET + ATTRIBUTE_DELETE
        mov edi, protocol.OPERATION_ATTRIBUTE_SET
        mov rsi, [rip + id_docs]
        xor edx, edx
        mov ecx, srv.AttributeSetRequest.SIZE + 14
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, srv.AttributeSetRequest.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.name + protocol.NameSpan.byte_count], 14
        mov eax, [rip + write_slab_id]
        mov [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.value + protocol.NameSpan.slab_id], eax
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.value + protocol.NameSpan.byte_count], EXT_ATTR_BYTES
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeSetRequest.SIZE]
        lea rsi, [rip + str_attr_big_n]
        mov edx, 14
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + srv.AttributeSetRequest.SIZE + 14
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_72

        mov edi, protocol.OPERATION_ATTRIBUTE_GET
        mov rsi, [rip + id_docs]
        xor edx, edx
        mov ecx, srv.AttributeGetRequest.SIZE + 14
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, srv.AttributeGetRequest.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.name + protocol.NameSpan.byte_count], 14
        mov eax, [rip + read_slab_id]
        mov [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.output_slab + protocol.NameSpan.slab_id], eax
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.output_slab + protocol.NameSpan.byte_count], EXT_ATTR_BYTES
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.SIZE]
        lea rsi, [rip + str_attr_big_n]
        mov edx, 14
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + srv.AttributeGetRequest.SIZE + 14
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_73
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE], EXT_ATTR_BYTES
        jne .fail_73
        mov rdi, [rip + write_slab_ptr]
        mov rsi, [rip + read_slab_ptr]
        mov edx, EXT_ATTR_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_73

        // Delete "user.slab_blob" and confirm GET now returns STATUS_NOT_FOUND
        mov edi, protocol.OPERATION_ATTRIBUTE_DELETE
        mov rsi, [rip + id_docs]
        xor edx, edx
        mov ecx, protocol.NameSpan.SIZE + 14
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.NameSpan.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.NameSpan.byte_count], 14
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + protocol.NameSpan.SIZE]
        lea rsi, [rip + str_attr_big_n]
        mov edx, 14
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + protocol.NameSpan.SIZE + 14
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_74

        mov edi, protocol.OPERATION_ATTRIBUTE_GET
        mov rsi, [rip + id_docs]
        xor edx, edx
        mov ecx, srv.AttributeGetRequest.SIZE + 14
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, srv.AttributeGetRequest.SIZE
        call crypto.zero_bytes
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.name + protocol.NameSpan.byte_count], 14
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + srv.AttributeGetRequest.SIZE]
        lea rsi, [rip + str_attr_big_n]
        mov edx, 14
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + srv.AttributeGetRequest.SIZE + 14
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_NOT_FOUND
        jne .fail_74

        lea rdi, [rip + msg_s7]
        mov esi, MSG_S7_LEN
        call write_stdout

        // ====================================================================
        // SUITE 8: MVCC Transactions + close_session Auto-Abort & DERIVE_ROOT Confinement
        // ====================================================================
        // 8a. TRANSACTION_BEGIN -> CREATE_OBJECT + WRITE_BYTES inside tx1 -> TRANSACTION_COMMIT!
        call next_rid
        mov rdi, rax
        mov esi, protocol.OPERATION_TRANSACTION_BEGIN
        xor edx, edx
        xor ecx, ecx
        lea r8, [rip + req_buf]
        mov r9d, 4096
        call client.build_transaction_control_request
        test eax, eax
        jnz .fail_80
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_80
        mov rax, [rip + rep_buf + protocol.MessageHeader.transaction_id]
        test rax, rax
        jz .fail_80
        mov [rip + tx1_id], rax

        // Create /docs/sub/tx_staged.txt inside tx1
        lea rdi, [rip + create_params]
        mov esi, client.CreateObjectParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_sub]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov rax, [rip + tx1_id]
        mov [rip + create_params + client.CreateObjectParams.transaction_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + str_tx_file]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 13
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_81
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_tx_file], rax

        // Write body inside tx1
        lea rdi, [rip + xfer_params]
        mov esi, client.TransferParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_tx_file]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov rax, [rip + tx1_id]
        mov [rip + xfer_params + client.TransferParams.transaction_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], STR_TX_BODY_LEN
        lea rax, [rip + str_tx_body]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_WRITE_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_81

        // Commit tx1
        call next_rid
        mov rdi, rax
        mov esi, protocol.OPERATION_TRANSACTION_COMMIT
        mov rdx, [rip + tx1_id]
        xor ecx, ecx
        lea r8, [rip + req_buf]
        mov r9d, 4096
        call client.build_transaction_control_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_82

        // 8b. TRANSACTION_BEGIN + TRANSACTION_ABORT
        call next_rid
        mov rdi, rax
        mov esi, protocol.OPERATION_TRANSACTION_BEGIN
        xor edx, edx
        xor ecx, ecx
        lea r8, [rip + req_buf]
        mov r9d, 4096
        call client.build_transaction_control_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_83
        mov rax, [rip + rep_buf + protocol.MessageHeader.transaction_id]
        mov [rip + tx2_id], rax

        call next_rid
        mov rdi, rax
        mov esi, protocol.OPERATION_TRANSACTION_ABORT
        mov rdx, [rip + tx2_id]
        xor ecx, ecx
        lea r8, [rip + req_buf]
        mov r9d, 4096
        call client.build_transaction_control_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_83

        // 8c. Derive RW session on /docs, start tx3, then close_session -> auto-aborts tx3 cleanly!
        mov edi, protocol.OPERATION_DERIVE_ROOT
        mov rsi, [rip + id_docs]
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.DEFAULT_ROOT_RIGHTS_RW
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        mov edx, 0x10005                                // mock derived RW channel
        call dispatch_request
        test eax, eax
        jnz .fail_84
        mov eax, [rip + action + srv.DispatchAction.flags]
        test eax, srv.ACTION_DERIVE_CHANNEL
        jz .fail_84
        mov rax, [rip + action + srv.DispatchAction.derived_session_id]
        mov [rip + derived_rw_sid], rax

        call next_rid
        mov rdi, rax
        mov esi, protocol.OPERATION_TRANSACTION_BEGIN
        xor edx, edx
        xor ecx, ecx
        lea r8, [rip + req_buf]
        mov r9d, 4096
        call client.build_transaction_control_request
        mov rdi, [rip + derived_rw_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_84
        mov rax, [rip + rep_buf + protocol.MessageHeader.transaction_id]
        mov [rip + tx3_id], rax

        // Disconnect derived_rw_sid without committing -> close_session MUST auto-abort tx3!
        lea rdi, [rip + server]
        mov rsi, [rip + derived_rw_sid]
        call srv.close_session
        test eax, eax
        jnz .fail_85

        // Confirm tx3 is no longer active in volume (abort_transaction returns STATUS_NOT_FOUND)!
        lea rdi, [rip + server]
        mov rsi, [rip + tx3_id]
        call volume.abort_transaction
        cmp eax, format.STATUS_NOT_FOUND
        jne .fail_85

        // 8d. Derive READ-ONLY session on /docs -> verify strict subtree confinement & attenuation!
        mov edi, protocol.OPERATION_DERIVE_ROOT
        mov rsi, [rip + id_docs]
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.DEFAULT_ROOT_RIGHTS_RO
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        mov edx, 0x10006                                // mock derived RO channel
        call dispatch_request
        test eax, eax
        jnz .fail_86
        mov rax, [rip + action + srv.DispatchAction.derived_session_id]
        mov [rip + derived_ro_sid], rax

        // Verify derived_ro_sid sees /docs as root (parent_object_id == 0!)
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov r12, rax
        mov rdi, [rip + derived_ro_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_86
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + id_docs]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .fail_86
        cmp qword [rip + obj_info + protocol.ObjectInfo.parent_object_id], 0
        jne .fail_86

        // Attack 1: ".." escape -> STATUS_ACCESS_DENIED!
        lea rdi, [rip + open_params]
        mov esi, client.OpenChildParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + open_params + client.OpenChildParams.request_id], rax
        lea rax, [rip + str_esc_dotdot]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.inline_data], rax
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 2
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        mov rdi, [rip + derived_ro_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_87

        // Attack 2: "sub/../../archive" escape -> STATUS_ACCESS_DENIED!
        lea rax, [rip + str_esc_deep]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.inline_data], rax
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 17
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        mov rdi, [rip + derived_ro_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_87

        // Attack 3: "/docs" absolute path escape -> STATUS_ACCESS_DENIED!
        lea rax, [rip + str_esc_abs]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.inline_data], rax
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 5
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        mov rdi, [rip + derived_ro_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_87

        // Attack 4: Direct guessed object_id outside derived subtree (volume root 1 or /archive) -> STATUS_ACCESS_DENIED!
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        mov esi, format.ROOT_DIRECTORY_ID
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + derived_ro_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_88

        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        mov rsi, [rip + id_archive]
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + derived_ro_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_88

        // Attack 5: Write attempt on derived read-only session -> STATUS_ACCESS_DENIED!
        lea rdi, [rip + create_params]
        mov esi, client.CreateObjectParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + create_params + client.CreateObjectParams.request_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + str_tx_abort_f]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 12
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + derived_ro_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_89

        // Attack 6: Derived session trying to UNMOUNT -> STATUS_ACCESS_DENIED!
        mov edi, protocol.OPERATION_UNMOUNT
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + derived_ro_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .fail_89

        // Close derived_ro_sid cleanly
        lea rdi, [rip + server]
        mov rsi, [rip + derived_ro_sid]
        call srv.close_session
        test eax, eax
        jnz .fail_89

        lea rdi, [rip + msg_s8]
        mov esi, MSG_S8_LEN
        call write_stdout

        // ====================================================================
        // SUITE 9: CLONE_RANGE (1.5MiB), SNAPSHOT_CONTROL, VERIFY_INTEGRITY, FLUSH, UNMOUNT & 0 Leaks!
        // ====================================================================
        // Create /docs/cloned.bin and O(1) clone 1.5 MiB from /docs/big.bin
        lea rdi, [rip + create_params]
        mov esi, client.CreateObjectParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_docs]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + str_cloned]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 10
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_90
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_cloned], rax

        lea rdi, [rip + clone_params]
        mov esi, client.CloneRangeParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + clone_params + client.CloneRangeParams.request_id], rax
        mov rax, [rip + id_cloned]
        mov [rip + clone_params + client.CloneRangeParams.target_object_id], rax
        mov rax, [rip + id_big]
        mov [rip + clone_params + client.CloneRangeParams.source_object_id], rax
        mov qword [rip + clone_params + client.CloneRangeParams.byte_count], BIG_FILE_BYTES
        lea rdi, [rip + clone_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_clone_range_request
        test eax, eax
        jnz .fail_90
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_90

        // Read cloned.bin into read_slab and verify byte-for-byte identity with write_slab!
        mov rdi, [rip + read_slab_ptr]
        mov esi, BIG_FILE_BYTES
        call crypto.zero_bytes
        lea rdi, [rip + xfer_params]
        mov esi, client.TransferParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + xfer_params + client.TransferParams.request_id], r12
        mov rax, [rip + id_cloned]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], BIG_FILE_BYTES
        mov eax, [rip + read_slab_id]
        mov [rip + xfer_params + client.TransferParams.slab_id], eax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_READ_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_91
        mov rdi, [rip + write_slab_ptr]
        mov rsi, [rip + read_slab_ptr]
        mov edx, BIG_FILE_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_91

        // SNAPSHOT_CONTROL: create (aux=1) -> overwrite tx_staged.txt -> delete snapshot (aux=2)
        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.SNAPSHOT_OP_CREATE
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_92
        mov rax, [rip + rep_buf + protocol.MessageHeader.object_id]
        cmp rax, 2
        jb .fail_92
        mov [rip + snap1_id], rax

        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        mov rsi, [rip + snap1_id]
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.SNAPSHOT_OP_DELETE
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_93

        // FLUSH
        mov edi, protocol.OPERATION_FLUSH
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_94

        // VERIFY_INTEGRITY
        mov edi, protocol.OPERATION_VERIFY_INTEGRITY
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_95
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + srv.VerifyIntegrityReply.checked_pages], 0
        je .fail_95
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + srv.VerifyIntegrityReply.checked_objects], 0
        je .fail_95

        lea rdi, [rip + msg_s9]
        mov esi, MSG_S9_LEN
        call write_stdout

        // ====================================================================
        // SUITE 10: Wave 2 RPCs — RENAME_FLAG_REPLACE, Real TX_ABORT Rollback,
        //           SNAPSHOT_OP_LIST & SNAPSHOT_OP_ROLLBACK_SUBTREE
        // ====================================================================
        // Create /System and /Home directories
        lea rdi, [rip + create_params]
        mov esi, client.CreateObjectParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_DIRECTORY
        lea rax, [rip + str_w2_system]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 6
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_sys], rax

        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        lea rax, [rip + str_w2_home]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 4
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_home], rax

        // Create /System/app.exe ("v1"), /System/staged.exe ("v2"), /Home/notes.txt ("before")
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_w2_sys]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + str_w2_app]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 7
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_app], rax

        lea rdi, [rip + xfer_params]
        mov esi, client.TransferParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_app]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 2
        lea rax, [rip + str_w2_v1]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_WRITE_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0

        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        lea rax, [rip + str_w2_staged]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 10
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_staged], rax

        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_staged]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        lea rax, [rip + str_w2_v2]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0

        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_w2_home]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        lea rax, [rip + str_w2_notes]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 9
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_notes], rax

        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_notes]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 6
        lea rax, [rip + str_w2_before]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A0

        // 10a. Take named snapshot "pre-update" (while /System/app.exe=="v1", /Home/notes.txt=="before")
        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        xor esi, esi
        xor edx, edx
        mov ecx, 10                                     // inline name "pre-update"
        mov r8d, srv.SNAPSHOT_OP_CREATE
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        lea rsi, [rip + str_w2_snap_name]
        mov edx, 10
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + 10
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A1
        mov rax, [rip + rep_buf + protocol.MessageHeader.object_id]
        mov [rip + snap2_id], rax

        // SNAPSHOT_OP_LIST -> verify 1 snapshot with matching id, generation > 0, and name == "pre-update"!
        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.SNAPSHOT_OP_LIST
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A1
        cmp dword [rip + rep_buf + protocol.MessageHeader.auxiliary], 1
        jne .fail_A1
        mov rax, [rip + snap2_id]
        cmp [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.SnapshotListEntry.snapshot_id], rax
        jne .fail_A1
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.SnapshotListEntry.generation], 0
        je .fail_A1
        cmp dword [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.SnapshotListEntry.name_bytes], 10
        jne .fail_A1
        lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.SnapshotListEntry.SIZE]
        lea rsi, [rip + str_w2_snap_name]
        mov edx, 10
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_A1

        // 10b. Atomic RENAME_FLAG_REPLACE over RPC: /System/staged.exe ("v2") -> /System/app.exe
        lea rdi, [rip + rename_params]
        mov esi, client.RenameChildParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + rename_params + client.RenameChildParams.request_id], rax
        mov rax, [rip + id_w2_sys]
        mov [rip + rename_params + client.RenameChildParams.source_directory_id], rax
        mov [rip + rename_params + client.RenameChildParams.destination_directory_id], rax
        lea rax, [rip + str_w2_staged]
        mov [rip + rename_params + client.RenameChildParams.source_name + client.NameInput.inline_data], rax
        mov qword [rip + rename_params + client.RenameChildParams.source_name + client.NameInput.byte_count], 10
        lea rax, [rip + str_w2_app]
        mov [rip + rename_params + client.RenameChildParams.destination_name + client.NameInput.inline_data], rax
        mov qword [rip + rename_params + client.RenameChildParams.destination_name + client.NameInput.byte_count], 7

        // Without RENAME_FLAG_REPLACE -> MUST fail with STATUS_EXISTS!
        mov dword [rip + rename_params + client.RenameChildParams.rename_flags], 0
        lea rdi, [rip + rename_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_rename_child_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        cmp eax, format.STATUS_EXISTS
        jne .fail_A2

        // With RENAME_FLAG_REPLACE -> MUST succeed and replace /System/app.exe with "v2"!
        call next_rid
        mov [rip + rename_params + client.RenameChildParams.request_id], rax
        mov dword [rip + rename_params + client.RenameChildParams.rename_flags], protocol.RENAME_FLAG_REPLACE
        lea rdi, [rip + rename_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_rename_child_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A2

        // Concurrently update /Home/notes.txt -> "after-concurrent-write"!
        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_notes]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 22
        lea rax, [rip + str_w2_after_wr]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_WRITE_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A2

        // 10c. Interrupted mid-update transaction over RPC: create + write + replace -> TRANSACTION_ABORT -> unrelated create!
        call next_rid
        mov rdi, rax
        mov esi, protocol.OPERATION_TRANSACTION_BEGIN
        xor edx, edx
        xor ecx, ecx
        lea r8, [rip + req_buf]
        mov r9d, 4096
        call client.build_transaction_control_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3
        mov rax, [rip + rep_buf + protocol.MessageHeader.transaction_id]
        mov [rip + tx4_id], rax

        // Create /System/aborted.txt inside tx4, write "bad-tx", replace /System/app.exe inside tx4
        call next_rid
        mov r12, rax
        mov [rip + create_params + client.CreateObjectParams.request_id], r12
        mov rax, [rip + id_w2_sys]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov rax, [rip + tx4_id]
        mov [rip + create_params + client.CreateObjectParams.transaction_id], rax
        mov word [rip + create_params + client.CreateObjectParams.kind], protocol.OBJECT_KIND_FILE
        lea rax, [rip + str_w2_aborted]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 11
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_aborted], rax

        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_aborted]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov rax, [rip + tx4_id]
        mov [rip + xfer_params + client.TransferParams.transaction_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 6
        lea rax, [rip + str_w2_bad_tx]
        mov [rip + xfer_params + client.TransferParams.inline_write_data], rax
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3

        call next_rid
        mov [rip + rename_params + client.RenameChildParams.request_id], rax
        mov rax, [rip + tx4_id]
        mov [rip + rename_params + client.RenameChildParams.transaction_id], rax
        lea rax, [rip + str_w2_aborted]
        mov [rip + rename_params + client.RenameChildParams.source_name + client.NameInput.inline_data], rax
        mov qword [rip + rename_params + client.RenameChildParams.source_name + client.NameInput.byte_count], 11
        mov dword [rip + rename_params + client.RenameChildParams.rename_flags], protocol.RENAME_FLAG_REPLACE
        lea rdi, [rip + rename_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_rename_child_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3

        // ABORT tx4!
        call next_rid
        mov rdi, rax
        mov esi, protocol.OPERATION_TRANSACTION_ABORT
        mov rdx, [rip + tx4_id]
        xor ecx, ecx
        lea r8, [rip + req_buf]
        mov r9d, 4096
        call client.build_transaction_control_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3

        // Commit unrelated /Home/unrelated.txt -> aborted tx4 changes MUST remain absent!
        call next_rid
        mov [rip + create_params + client.CreateObjectParams.request_id], rax
        mov rax, [rip + id_w2_home]
        mov [rip + create_params + client.CreateObjectParams.parent_object_id], rax
        mov qword [rip + create_params + client.CreateObjectParams.transaction_id], 0
        lea rax, [rip + str_w2_unrelated]
        mov [rip + create_params + client.CreateObjectParams.name + client.NameInput.inline_data], rax
        mov qword [rip + create_params + client.CreateObjectParams.name + client.NameInput.byte_count], 13
        lea rdi, [rip + create_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_create_object_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3

        // Open System/app.exe and confirm it STILL reads "v2" (NOT "bad-tx")!
        lea rdi, [rip + open_params]
        mov esi, client.OpenChildParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov r12, rax
        mov [rip + open_params + client.OpenChildParams.request_id], r12
        lea rax, [rip + str_w2_sys_app]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.inline_data], rax
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 14
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_app], rax

        lea rdi, [rip + xfer_params]
        mov esi, client.TransferParams.SIZE
        call crypto.zero_bytes
        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_app]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 16
        mov word [rip + xfer_params + client.TransferParams.operation], protocol.OPERATION_READ_BYTES
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A3
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.TransferReply.bytes_transferred], 2
        jne .fail_A3
        lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.TransferReply.SIZE]
        lea rsi, [rip + str_w2_v2]
        mov edx, 2
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_A3

        // 10d. SNAPSHOT_OP_ROLLBACK_SUBTREE ("System" from snap2_id):
        //      MUST restore /System/app.exe == "v1" while leaving /Home/notes.txt == "after-concurrent-write"!
        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        mov rsi, [rip + snap2_id]
        xor edx, edx
        mov ecx, protocol.SnapshotRollbackSubtreeRequest.SIZE + 6
        mov r8d, srv.SNAPSHOT_OP_ROLLBACK_SUBTREE
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.SnapshotRollbackSubtreeRequest.SIZE
        call crypto.zero_bytes
        mov rax, [rip + snap2_id]
        mov [rip + req_buf + protocol.MessageHeader.SIZE + protocol.SnapshotRollbackSubtreeRequest.snapshot_id], rax
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.SnapshotRollbackSubtreeRequest.path + protocol.NameSpan.byte_count], 6
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + protocol.SnapshotRollbackSubtreeRequest.SIZE]
        lea rsi, [rip + str_w2_system]
        mov edx, 6
        call crypto.copy_bytes
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE + protocol.SnapshotRollbackSubtreeRequest.SIZE + 6
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A4

        // Read restored System/app.exe -> MUST equal "v1"!
        call next_rid
        mov r12, rax
        mov [rip + open_params + client.OpenChildParams.request_id], r12
        lea rax, [rip + str_w2_sys_app]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.inline_data], rax
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 14
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A4
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_app], rax

        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_app]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 16
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A4
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.TransferReply.bytes_transferred], 2
        jne .fail_A4
        lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.TransferReply.SIZE]
        lea rsi, [rip + str_w2_v1]
        mov edx, 2
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_A4

        // Read Home/notes.txt -> MUST STILL equal "after-concurrent-write"!
        call next_rid
        mov r12, rax
        mov [rip + open_params + client.OpenChildParams.request_id], r12
        lea rax, [rip + str_w2_home_n]
        mov [rip + open_params + client.OpenChildParams.name + client.NameInput.inline_data], rax
        mov qword [rip + open_params + client.OpenChildParams.name + client.NameInput.byte_count], 14
        lea rdi, [rip + open_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_open_child_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A4
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        mov rax, [rip + obj_info + protocol.ObjectInfo.object_id]
        mov [rip + id_w2_notes], rax

        call next_rid
        mov [rip + xfer_params + client.TransferParams.request_id], rax
        mov rax, [rip + id_w2_notes]
        mov [rip + xfer_params + client.TransferParams.object_id], rax
        mov qword [rip + xfer_params + client.TransferParams.byte_count], 64
        lea rdi, [rip + xfer_params]
        lea rsi, [rip + req_buf]
        mov edx, 4096
        call client.build_transfer_request
        mov rdi, [rip + root_sid]
        mov esi, edx
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A4
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.TransferReply.bytes_transferred], 22
        jne .fail_A4
        lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.TransferReply.SIZE]
        lea rsi, [rip + str_w2_after_wr]
        mov edx, 22
        call crypto.compare_bytes
        test eax, eax
        jnz .fail_A4

        // Delete snap2_id, verify SNAPSHOT_OP_LIST now returns 0, and run VERIFY_INTEGRITY!
        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        mov rsi, [rip + snap2_id]
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.SNAPSHOT_OP_DELETE
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A5

        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.SNAPSHOT_OP_LIST
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A5
        cmp dword [rip + rep_buf + protocol.MessageHeader.auxiliary], 0
        jne .fail_A5

        mov edi, protocol.OPERATION_VERIFY_INTEGRITY
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_A5

        // UNREGISTER_SLAB for both slabs
        mov edi, protocol.OPERATION_UNREGISTER_SLAB
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        mov r8d, [rip + write_slab_id]
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_96
        mov eax, [rip + action + srv.DispatchAction.flags]
        test eax, srv.ACTION_UNREGISTER_SLAB
        jz .fail_96

        mov edi, protocol.OPERATION_UNREGISTER_SLAB
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        mov r8d, [rip + read_slab_id]
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_96

        lea rdi, [rip + msg_s10]
        mov esi, MSG_S10_LEN
        call write_stdout

        // ====================================================================
        // SUITE 11: Wave 5A-2 Live Handover (export/flush/restore_session)
        // ====================================================================
        // Mark root_sid as pre-wired Slot 4 (matching _start slot 4..30 discovery in storage.asm)
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 4
        call srv.set_session_prewired_slot
        test eax, eax
        jnz .fail_B0

        // Register a derived confined session (slot 37 -> non-prewired) alongside pre-wired Slot 4 root_sid
        lea rdi, [rip + server]
        mov esi, 0x10025                                // derived channel handle (slot 37)
        mov rdx, [rip + id_docs]
        mov ecx, srv.DEFAULT_ROOT_RIGHTS_RO
        lea r8, [rip + ho_sid]
        call srv.register_session
        test eax, eax
        jnz .fail_B0

        // Verify get_active_session_at enumerates both active sessions cleanly
        lea rdi, [rip + server]
        xor esi, esi
        lea rdx, [rip + ho_sid2]
        lea rcx, [rip + ho_ch]
        call srv.get_active_session_at
        test eax, eax
        jnz .fail_B0
        mov rax, [rip + root_sid]
        cmp [rip + ho_sid2], rax
        jne .fail_B0
        cmp qword [rip + ho_ch], 0x10004
        jne .fail_B0

        lea rdi, [rip + server]
        mov esi, 1
        lea rdx, [rip + ho_sid2]
        lea rcx, [rip + ho_ch]
        call srv.get_active_session_at
        test eax, eax
        jnz .fail_B0
        mov rax, [rip + ho_sid]
        cmp [rip + ho_sid2], rax
        jne .fail_B0
        cmp qword [rip + ho_ch], 0x10025
        jne .fail_B0

        lea rdi, [rip + server]
        mov esi, 2
        lea rdx, [rip + ho_sid2]
        lea rcx, [rip + ho_ch]
        call srv.get_active_session_at
        cmp eax, format.STATUS_NOT_FOUND
        jne .fail_B0

        // Flush crash-durable checkpoint barrier (volume stays mounted for HO_OP_RESUME_LOCAL!)
        lea rdi, [rip + server]
        call srv.flush_for_handover
        test eax, eax
        jnz .fail_B1

        // Query count & export HandoverSessionEntry[]
        lea rdi, [rip + server]
        xor esi, esi
        xor edx, edx
        lea rcx, [rip + ho_cnt]
        call srv.export_handover_sessions
        test eax, eax
        jnz .fail_B1
        cmp qword [rip + ho_cnt], 2
        jne .fail_B1

        lea rdi, [rip + server]
        lea rsi, [rip + ho_entries]
        mov edx, 4
        lea rcx, [rip + ho_cnt]
        call srv.export_handover_sessions
        test eax, eax
        jnz .fail_B1
        // Entry 0: root_sid on Slot 4 -> flags == HANDOVER_SESSION_FLAG_PREWIRED_SLOT | 4
        mov rax, [rip + root_sid]
        cmp [rip + ho_entries + srv.HandoverSessionEntry.session_id], rax
        jne .fail_B1
        cmp qword [rip + ho_entries + srv.HandoverSessionEntry.root_object_id], format.ROOT_DIRECTORY_ID
        jne .fail_B1
        mov rax, srv.HANDOVER_SESSION_FLAG_PREWIRED_SLOT | 4
        cmp [rip + ho_entries + srv.HandoverSessionEntry.flags], rax
        jne .fail_B1
        // Entry 1: confined /docs RO session on Slot 37 -> flags == 0
        mov rax, [rip + id_docs]
        cmp [rip + ho_entries + srv.HandoverSessionEntry.SIZE + srv.HandoverSessionEntry.root_object_id], rax
        jne .fail_B1
        cmp qword [rip + ho_entries + srv.HandoverSessionEntry.SIZE + srv.HandoverSessionEntry.rights], srv.DEFAULT_ROOT_RIGHTS_RO
        jne .fail_B1
        cmp qword [rip + ho_entries + srv.HandoverSessionEntry.SIZE + srv.HandoverSessionEntry.flags], 0
        jne .fail_B1

        // Standby v(N+1) mount on the checkpointed disk & restore sessions
        lea rdi, [rip + server2]
        lea rsi, [rip + backend]
        mov edx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call srv.mount_and_start
        test eax, eax
        jnz .fail_B2

        // Negative guard 1: nonexistent root_object_id MUST fail with STATUS_NOT_FOUND
        lea rdi, [rip + server2]
        mov esi, 0x10004
        mov edx, 1
        mov rcx, 0xdeadbeef
        mov r8d, srv.DEFAULT_ROOT_RIGHTS_RO
        lea r9, [rip + ho_sid2]
        call srv.restore_session
        cmp eax, format.STATUS_NOT_FOUND
        jne .fail_B2

        // Negative guard 2: requested_session_id == 0x10000 (reserved KEY_HANDOVER offset) MUST NOT assign 0x10000!
        lea rdi, [rip + server2]
        mov esi, 0x10004
        mov edx, 0x10000
        mov ecx, format.ROOT_DIRECTORY_ID
        mov r8d, srv.DEFAULT_ROOT_RIGHTS_RW
        lea r9, [rip + ho_sid2]
        call srv.restore_session
        test eax, eax
        jnz .fail_B2
        cmp qword [rip + ho_sid2], 0x10000
        je .fail_B2

        // Restore exported entry 1 (confined /docs RO session) into server2
        lea rdi, [rip + server2]
        mov esi, 0x10005
        mov rdx, [rip + ho_entries + srv.HandoverSessionEntry.SIZE + srv.HandoverSessionEntry.session_id]
        mov rcx, [rip + ho_entries + srv.HandoverSessionEntry.SIZE + srv.HandoverSessionEntry.root_object_id]
        mov r8d, [rip + ho_entries + srv.HandoverSessionEntry.SIZE + srv.HandoverSessionEntry.rights]
        lea r9, [rip + ho_sid2]
        call srv.restore_session
        test eax, eax
        jnz .fail_B3

        // Verify restored session on server2 sees /docs as root (parent_object_id == 0!)
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov r12, rax
        mov rax, [rip + ho_sid2]
        mov [rip + req_ctx + srv.RequestContext.session_id], rax
        lea rax, [rip + req_buf]
        mov [rip + req_ctx + srv.RequestContext.request_buffer], rax
        mov dword [rip + req_ctx + srv.RequestContext.request_bytes], protocol.MessageHeader.SIZE
        mov dword [rip + req_ctx + srv.RequestContext.reserved0], 0
        mov qword [rip + req_ctx + srv.RequestContext.incoming_handle], 0
        lea rax, [rip + rep_buf]
        mov [rip + req_ctx + srv.RequestContext.reply_buffer], rax
        mov dword [rip + req_ctx + srv.RequestContext.reply_capacity], 4096
        mov dword [rip + req_ctx + srv.RequestContext.out_reply_bytes], 0
        lea rdi, [rip + server2]
        lea rsi, [rip + req_ctx]
        lea rdx, [rip + action]
        call srv.handle_request
        test eax, eax
        jnz .fail_B3
        cmp dword [rip + rep_buf + protocol.MessageHeader.status], format.STATUS_OK
        jne .fail_B3
        lea rdi, [rip + rep_buf]
        mov esi, [rip + req_ctx + srv.RequestContext.out_reply_bytes]
        mov rdx, r12
        lea rcx, [rip + obj_info]
        call client.parse_object_info_reply
        test eax, eax
        jnz .fail_B3
        mov rax, [rip + id_docs]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .fail_B3
        cmp qword [rip + obj_info + protocol.ObjectInfo.parent_object_id], 0
        jne .fail_B3

        // Cleanly discard standby server2 (never writing to disk) & close extra derived session on server
        lea rdi, [rip + server2]
        call srv.destroy_server
        lea rdi, [rip + server]
        mov rsi, [rip + ho_sid]
        call srv.close_session
        test eax, eax
        jnz .fail_B4

        lea rdi, [rip + msg_s11]
        mov esi, MSG_S11_LEN
        call write_stdout

        // UNMOUNT -> returns ACTION_SHUTDOWN!
        mov edi, protocol.OPERATION_UNMOUNT
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        mov rdi, [rip + root_sid]
        mov esi, protocol.MessageHeader.SIZE
        xor edx, edx
        call dispatch_request
        test eax, eax
        jnz .fail_97
        mov eax, [rip + action + srv.DispatchAction.flags]
        test eax, srv.ACTION_SHUTDOWN
        jz .fail_97

        // Destroy server & verify ZERO memory leaks!
        lea rdi, [rip + server]
        call srv.destroy_server

        cmp qword [rip + disk_state + RamDiskState.live_alloc_count], 0
        jne .fail_98
        cmp qword [rip + disk_state + RamDiskState.live_alloc_bytes], 0
        jne .fail_98

        // Free mock host buffers & RAM disk
        mov rdi, [rip + write_slab_ptr]
        mov esi, SLAB_BYTES
        call munmap_anon
        mov rdi, [rip + read_slab_ptr]
        mov esi, SLAB_BYTES
        call munmap_anon
        mov rdi, [rip + disk_state + RamDiskState.image_ptr]
        mov esi, DISK_TOTAL_BYTES
        call munmap_anon

        lea rdi, [rip + msg_all]
        mov esi, MSG_ALL_LEN
        call write_stdout

        mov eax, SYS_EXIT
        xor edi, edi
        syscall

    // Diagnostic failure exit labels (2-char ASCII step codes)
    .fail_10:
        mov edi, 0x3031
        jmp fail_step
    .fail_11:
        mov edi, 0x3131
        jmp fail_step
    .fail_12:
        mov edi, 0x3231
        jmp fail_step
    .fail_13:
        mov edi, 0x3331
        jmp fail_step
    .fail_14:
        mov edi, 0x3431
        jmp fail_step
    .fail_15:
        mov edi, 0x3531
        jmp fail_step
    .fail_16:
        mov edi, 0x3631
        jmp fail_step
    .fail_20:
        mov edi, 0x3032
        jmp fail_step
    .fail_21:
        mov edi, 0x3132
        jmp fail_step
    .fail_22:
        mov edi, 0x3232
        jmp fail_step
    .fail_23:
        mov edi, 0x3332
        jmp fail_step
    .fail_24:
        mov edi, 0x3432
        jmp fail_step
    .fail_25:
        mov edi, 0x3532
        jmp fail_step
    .fail_26:
        mov edi, 0x3632
        jmp fail_step
    .fail_30:
        mov edi, 0x3033
        jmp fail_step
    .fail_31:
        mov edi, 0x3133
        jmp fail_step
    .fail_32:
        mov edi, 0x3233
        jmp fail_step
    .fail_33:
        mov edi, 0x3333
        jmp fail_step
    .fail_34:
        mov edi, 0x3433
        jmp fail_step
    .fail_35:
        mov edi, 0x3533
        jmp fail_step
    .fail_36:
        mov edi, 0x3633
        jmp fail_step
    .fail_37:
        mov edi, 0x3733
        jmp fail_step
    .fail_40:
        mov edi, 0x3034
        jmp fail_step
    .fail_41:
        mov edi, 0x3134
        jmp fail_step
    .fail_42:
        mov edi, 0x3234
        jmp fail_step
    .fail_43:
        mov edi, 0x3334
        jmp fail_step
    .fail_44:
        mov edi, 0x3434
        jmp fail_step
    .fail_45:
        mov edi, 0x3534
        jmp fail_step
    .fail_46:
        mov edi, 0x3634
        jmp fail_step
    .fail_50:
        mov edi, 0x3035
        jmp fail_step
    .fail_51:
        mov edi, 0x3135
        jmp fail_step
    .fail_52:
        mov edi, 0x3235
        jmp fail_step
    .fail_60:
        mov edi, 0x3036
        jmp fail_step
    .fail_61:
        mov edi, 0x3136
        jmp fail_step
    .fail_62:
        mov edi, 0x3236
        jmp fail_step
    .fail_63:
        mov edi, 0x3336
        jmp fail_step
    .fail_64:
        mov edi, 0x3436
        jmp fail_step
    .fail_65:
        mov edi, 0x3536
        jmp fail_step
    .fail_66:
        mov edi, 0x3636
        jmp fail_step
    .fail_70:
        mov edi, 0x3037
        jmp fail_step
    .fail_71:
        mov edi, 0x3137
        jmp fail_step
    .fail_72:
        mov edi, 0x3237
        jmp fail_step
    .fail_73:
        mov edi, 0x3337
        jmp fail_step
    .fail_74:
        mov edi, 0x3437
        jmp fail_step
    .fail_80:
        mov edi, 0x3038
        jmp fail_step
    .fail_81:
        mov edi, 0x3138
        jmp fail_step
    .fail_82:
        mov edi, 0x3238
        jmp fail_step
    .fail_83:
        mov edi, 0x3338
        jmp fail_step
    .fail_84:
        mov edi, 0x3438
        jmp fail_step
    .fail_85:
        mov edi, 0x3538
        jmp fail_step
    .fail_86:
        mov edi, 0x3638
        jmp fail_step
    .fail_87:
        mov edi, 0x3738
        jmp fail_step
    .fail_88:
        mov edi, 0x3838
        jmp fail_step
    .fail_89:
        mov edi, 0x3938
        jmp fail_step
    .fail_90:
        mov edi, 0x3039
        jmp fail_step
    .fail_91:
        mov edi, 0x3139
        jmp fail_step
    .fail_92:
        mov edi, 0x3239
        jmp fail_step
    .fail_93:
        mov edi, 0x3339
        jmp fail_step
    .fail_94:
        mov edi, 0x3439
        jmp fail_step
    .fail_95:
        mov edi, 0x3539
        jmp fail_step
    .fail_96:
        mov edi, 0x3639
        jmp fail_step
    .fail_97:
        mov edi, 0x3739
        jmp fail_step
    .fail_98:
        mov edi, 0x3839
        jmp fail_step
    .fail_A0:
        mov edi, 0x3041
        jmp fail_step
    .fail_A1:
        mov edi, 0x3141
        jmp fail_step
    .fail_A2:
        mov edi, 0x3241
        jmp fail_step
    .fail_A3:
        mov edi, 0x3341
        jmp fail_step
    .fail_A4:
        mov edi, 0x3441
        jmp fail_step
    .fail_A5:
        mov edi, 0x3541
        jmp fail_step
    .fail_B0:
        mov edi, 0x3042
        jmp fail_step
    .fail_B1:
        mov edi, 0x3142
        jmp fail_step
    .fail_B2:
        mov edi, 0x3242
        jmp fail_step
    .fail_B3:
        mov edi, 0x3342
        jmp fail_step
    .fail_B4:
        mov edi, 0x3442
        jmp fail_step

    // Emit all imported library code regions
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
    emit protocol.text
    emit client.text
    emit shim_sdk.text
    emit srv.text
end

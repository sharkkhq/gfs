// user/gfs/tests/namespace_view_host_test.asm — Native Zero-Libc Linux x86_64 GeodeFS Virtual Namespace View,
// Per-Binding Rights Enforcement & 512 B RHO1 Live Handover Host Unit Test.
// Build: ../sapphire/sapphire build --target sysv_x64 --emit obj -I . -o /tmp/opencode/gfs_m21_test.o user/gfs/tests/namespace_view_host_test.asm
//        ld -o /tmp/opencode/gfs_m21_test /tmp/opencode/gfs_m21_test.o
// Run:   /tmp/opencode/gfs_m21_test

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

DISK_BLOCK_BYTES  = 4096
DISK_PAGE_BYTES   = 16384
DISK_TOTAL_BLOCKS = 4096                // 16 MiB RAM disk
DISK_TOTAL_BYTES  = DISK_TOTAL_BLOCKS * DISK_BLOCK_BYTES

SYS_WRITE         = 1
SYS_MMAP          = 9
SYS_MUNMAP        = 11
SYS_EXIT          = 60

PROT_READ_WRITE   = 3
MAP_PRIVATE_ANON  = 0x22

struct RamDiskState, layout=c
    image_ptr:        u64               // +0x00
    total_blocks:     u64               // +0x08
    block_bytes:      u64               // +0x10
    write_count:      u64               // +0x18
    live_alloc_count: u64               // +0x20
    live_alloc_bytes: u64               // +0x28
    clock_ns:         u64               // +0x30
end

region rodata, alloc, align=8
    str_users:        byte "Users"
    str_alice:        byte "Alice"
    str_bob:          byte "Bob"
    str_home:         byte "Home"
    str_trash:        byte "Trash"
    str_system:       byte "System"
    str_hello:        byte "hello.txt"
    str_secret:       byte "secret.txt"
    str_kernel:       byte "kernel.bin"
    str_temp:         byte "temp.txt"
    str_trashed:      byte "trashed.txt"
    str_clone:        byte "clone.bin"
    str_dotdot:       byte ".."
    str_p_home_hello: byte "Home/hello.txt"
    str_p_sys_kern:   byte "System/kernel.bin"
    str_p_bob_esc:    byte "Users/Bob/Home/secret.txt"
    str_p_dotdot_esc: byte "../../Bob/Home/secret.txt"
    str_p_vroot_esc:  byte "../Users/Bob"
    str_attr_k:       byte "user.tag"
    str_attr_v:       byte "blocked"
    str_alice_body:   byte "Alice home payload!"
    STR_ALICE_LEN     = 19
    str_sys_body:     byte "Read-only system kernel image payload!"
    STR_SYS_LEN       = 38
    str_bob_body:     byte "Bob top secret!"
    STR_BOB_LEN       = 15
    str_mut_body:     byte "Mutated!"
    STR_MUT_LEN       = 8

    msg_1: byte "[NS VIEW TEST] 1/6 PASS: DERIVE_NAMESPACE validation (0-count, dup-name, .., non-dir, ancestor/descendant disjointness, non-root denied)\n"
    MSG_1_LEN = 137
    msg_2: byte "[NS VIEW TEST] 2/6 PASS: Virtual root GET_OBJECT_INFO, LIST_DIRECTORY, OPEN_CHILD, parent_id masking & cross-user/.. escape denials\n"
    MSG_2_LEN = 132
    msg_3: byte "[NS VIEW TEST] 3/6 PASS: Per-binding rights (RW Home/Trash ok; RO System & vroot WRITE/CREATE/DELETE/SET_INFO/RENAME/QUOTA denied)\n"
    MSG_3_LEN = 131
    msg_4: byte "[NS VIEW TEST] 4/6 PASS: CLONE_RANGE (RO->RW ok, RW->RO denied) & root-only VERIFY_INTEGRITY/SNAPSHOT_CONTROL/UNMOUNT denied\n"
    MSG_4_LEN = 125
    msg_5: byte "[NS VIEW TEST] 5/6 PASS: DERIVE_ROOT from virtual root (attenuated bindings) & from RO System (strictly RO, never amplified)\n"
    MSG_5_LEN = 125
    msg_6: byte "[NS VIEW TEST] 6/6 PASS: 512B RHO1 export/restore_session_entry preserves bindings & prewired_slot==0 on derived sessions (0 leaks)\n"
    MSG_6_LEN = 132
    msg_ok: byte "[NAMESPACE VIEW HOST TEST] ALL 6 SUITES PASSED (0 memory leaks)\n"
    MSG_OK_LEN = 64
    msg_fail_pre: byte "[NAMESPACE VIEW HOST TEST] FAIL at step: "
    MSG_FAIL_PRE_LEN = 41
    msg_nl: byte "\n"
end

region bss, write, nobits, align=16
    disk_state:       reserve u8[RamDiskState.SIZE]
    backend:          reserve u8[storage_io.StorageBackend.SIZE]
    fmt_opts:         reserve u8[volume.FormatOptions.SIZE]
    server:           reserve u8[srv.StorageServer.SIZE]
    server2:          reserve u8[srv.StorageServer.SIZE]
    req_ctx:          reserve u8[srv.RequestContext.SIZE]
    action:           reserve u8[srv.DispatchAction.SIZE]
    obj_info:         reserve u8[protocol.ObjectInfo.SIZE]
    derive_req:       reserve u8[protocol.DeriveNamespaceRequest.SIZE]
    ho_entries:       reserve u8[srv.HandoverSessionEntry.SIZE * 8]
    ho_entries2:      reserve u8[srv.HandoverSessionEntry.SIZE * 8]

    req_buf:          reserve u8[4096]
    rep_buf:          reserve u8[4096]
    step_buf:         reserve u8[4]

    next_req_id:      reserve u64
    root_sid:         reserve u64
    ns_sid:           reserve u64
    child_vroot_sid:  reserve u64
    child_sys_sid:    reserve u64
    restored_ns_sid:  reserve u64
    ho_cnt:           reserve u64

    id_users:         reserve u64
    id_alice:         reserve u64
    id_alice_home:    reserve u64
    id_alice_trash:   reserve u64
    id_bob:           reserve u64
    id_bob_home:      reserve u64
    id_system:        reserve u64
    id_hello_file:    reserve u64
    id_bob_secret:    reserve u64
    id_kernel_file:   reserve u64
    id_temp_file:     reserve u64
    id_clone_file:    reserve u64
end

region text, exec, align=16

    write_stdout:
        mov rdx, rsi
        mov rsi, rdi
        mov edi, 1
        mov eax, SYS_WRITE
        syscall
        ret

    fail_step:
        mov [rip + step_buf], di
        lea rdi, [rip + msg_fail_pre]
        mov esi, MSG_FAIL_PRE_LEN
        call write_stdout
        lea rdi, [rip + step_buf]
        mov esi, 2
        call write_stdout
        lea rdi, [rip + msg_nl]
        mov esi, 1
        call write_stdout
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
        cmp rax, -4096
        ja .err
        ret
    .err:
        xor eax, eax
        ret

    munmap_anon:
        mov eax, SYS_MUNMAP
        syscall
        ret

    // ---- Mock StorageBackend callbacks (with strict leak tracking!) ----
    mock_read_blocks:
        mov rax, [rdi + RamDiskState.total_blocks]
        mov r8, rsi
        add r8, rdx
        jc .oob
        cmp r8, rax
        ja .oob
        imul rsi, [rdi + RamDiskState.block_bytes]
        imul rdx, [rdi + RamDiskState.block_bytes]
        add rsi, [rdi + RamDiskState.image_ptr]
        mov rdi, rcx
        call mem.copy
        xor eax, eax
        ret
    .oob:
        mov eax, format.STATUS_OUT_OF_RANGE
        ret

    mock_write_blocks:
        mov rax, [rdi + RamDiskState.total_blocks]
        mov r9, rsi
        add r9, rdx
        jc .oob
        cmp r9, rax
        ja .oob
        inc qword [rdi + RamDiskState.write_count]
        imul rsi, [rdi + RamDiskState.block_bytes]
        imul rdx, [rdi + RamDiskState.block_bytes]
        add rsi, [rdi + RamDiskState.image_ptr]
        mov rdi, rsi
        mov rsi, rcx
        call mem.copy
        xor eax, eax
        ret
    .oob:
        mov eax, format.STATUS_OUT_OF_RANGE
        ret

    mock_flush_media:
        xor eax, eax
        ret

    mock_discard_blocks:
        xor eax, eax
        ret

    mock_alloc_memory:
        test rsi, rsi
        jz .zero
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rsi
        mov rdi, rsi
        add rdi, 4095
        and rdi, -4096
        call mmap_anon
        test rax, rax
        jz .done
        inc qword [rbx + RamDiskState.live_alloc_count]
        add [rbx + RamDiskState.live_alloc_bytes], r12
    .done:
        pop r12
        pop rbx
        ret
    .zero:
        xor eax, eax
        ret

    mock_free_memory:
        test rsi, rsi
        jz .ret
        test rdx, rdx
        jz .ret
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rdx
        mov rdi, rsi
        mov rsi, rdx
        add rsi, 4095
        and rsi, -4096
        call munmap_anon
        dec qword [rbx + RamDiskState.live_alloc_count]
        sub [rbx + RamDiskState.live_alloc_bytes], r12
        pop r12
        pop rbx
    .ret:
        ret

    mock_now_ns:
        add qword [rdi + RamDiskState.clock_ns], 1000
        mov rax, [rdi + RamDiskState.clock_ns]
        ret

    // write_raw_header(edi=op, rsi=obj_id, rdx=tx_id, ecx=payload_bytes, r8d=aux) -> rax=req_id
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

        inc qword [rip + next_req_id]
        lea rdi, [rip + req_buf]
        call protocol.write_protocol_magic
        mov rax, [rip + next_req_id]
        mov [rip + req_buf + protocol.MessageHeader.request_id], rax
        mov [rip + req_buf + protocol.MessageHeader.object_id], r13
        mov [rip + req_buf + protocol.MessageHeader.transaction_id], r14
        mov [rip + req_buf + protocol.MessageHeader.operation], r12w
        mov word [rip + req_buf + protocol.MessageHeader.flags], 0
        mov dword [rip + req_buf + protocol.MessageHeader.status], 0
        mov [rip + req_buf + protocol.MessageHeader.payload_bytes], r15d
        mov [rip + req_buf + protocol.MessageHeader.auxiliary], ebx

        pop r15
        pop r14
        pop r13
        pop r12
        pop rbx
        ret

    // dispatch_on(rdi=server_ptr, rsi=session_id, edx=req_bytes, rcx=incoming_handle) -> eax=reply_status
    dispatch_on:
        mov [rip + req_ctx + srv.RequestContext.session_id], rsi
        lea rax, [rip + req_buf]
        mov [rip + req_ctx + srv.RequestContext.request_buffer], rax
        mov [rip + req_ctx + srv.RequestContext.request_bytes], edx
        mov dword [rip + req_ctx + srv.RequestContext.reserved0], 0
        mov [rip + req_ctx + srv.RequestContext.incoming_handle], rcx
        lea rax, [rip + rep_buf]
        mov [rip + req_ctx + srv.RequestContext.reply_buffer], rax
        mov dword [rip + req_ctx + srv.RequestContext.reply_capacity], 4096
        mov dword [rip + req_ctx + srv.RequestContext.out_reply_bytes], 0
        lea rsi, [rip + req_ctx]
        lea rdx, [rip + action]
        call srv.handle_request
        mov eax, [rip + rep_buf + protocol.MessageHeader.status]
        ret

    // set_binding(rdi=&bindings[k], rsi=target_id, edx=rights, rcx=name_ptr, r8d=name_len)
    set_binding:
        push rdi
        push rsi
        push rdx
        push rcx
        push r8
        mov esi, protocol.NamespaceBinding.SIZE
        call mem.zero
        pop r8
        pop rcx
        pop rdx
        pop rsi
        pop rdi
        mov [rdi + protocol.NamespaceBinding.target_object_id], rsi
        mov [rdi + protocol.NamespaceBinding.rights], edx
        mov [rdi + protocol.NamespaceBinding.name_bytes], r8w
        mov word [rdi + protocol.NamespaceBinding.flags], 0
        add rdi, protocol.NamespaceBinding.name
        mov rsi, rcx
        mov rdx, r8
        call mem.copy
        ret

    // helper_create(rdi=server_ptr, rsi=sid, rdx=parent_id, ecx=kind, r8=name_ptr, r9=name_len) -> eax=status, rdx=new_obj_id
    helper_create:
        push rbx
        push r12
        push r13
        push r14
        push r15
        mov r12, rdi
        mov r13, rsi
        mov r14, r8
        mov r15, r9
        mov ebx, ecx

        mov edi, protocol.OPERATION_CREATE_OBJECT
        mov rsi, rdx
        xor edx, edx
        mov ecx, protocol.CreateObjectRequest.SIZE
        add ecx, r15d
        xor r8d, r8d
        call write_raw_header

        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov [rdi + protocol.CreateObjectRequest.kind], bx
        mov word [rdi + protocol.CreateObjectRequest.create_flags], 0
        mov dword [rdi + protocol.CreateObjectRequest.requested_rights], 0
        mov dword [rdi + protocol.CreateObjectRequest.name + protocol.NameSpan.slab_id], 0
        mov dword [rdi + protocol.CreateObjectRequest.name + protocol.NameSpan.reserved], 0
        mov qword [rdi + protocol.CreateObjectRequest.name + protocol.NameSpan.slab_offset], 0
        mov [rdi + protocol.CreateObjectRequest.name + protocol.NameSpan.byte_count], r15
        add rdi, protocol.CreateObjectRequest.SIZE
        mov rsi, r14
        mov rdx, r15
        call mem.copy

        mov rdi, r12
        mov rsi, r13
        mov edx, protocol.MessageHeader.SIZE + protocol.CreateObjectRequest.SIZE
        add edx, r15d
        xor ecx, ecx
        call dispatch_on
        mov rdx, [rip + rep_buf + protocol.MessageHeader.object_id]

        pop r15
        pop r14
        pop r13
        pop r12
        pop rbx
        ret

    // helper_write_inline(rdi=server_ptr, rsi=sid, rdx=file_id, rcx=data_ptr, r8=data_len) -> eax=status
    helper_write_inline:
        push r12
        push r13
        push r14
        push r15
        mov r12, rdi
        mov r13, rsi
        mov r14, rcx
        mov r15, r8
        push rdx

        mov edi, protocol.OPERATION_WRITE_BYTES
        mov rsi, rdx
        xor edx, edx
        mov ecx, protocol.TransferRequest.SIZE
        add ecx, r15d
        xor r8d, r8d
        call write_raw_header

        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.TransferRequest.SIZE
        call mem.zero
        pop rdx
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov [rdi + protocol.TransferRequest.object_id], rdx
        mov [rdi + protocol.TransferRequest.byte_count], r15
        mov word [rdi + protocol.TransferRequest.operation], protocol.OPERATION_WRITE_BYTES
        add rdi, protocol.TransferRequest.SIZE
        mov rsi, r14
        mov rdx, r15
        call mem.copy

        mov rdi, r12
        mov rsi, r13
        mov edx, protocol.MessageHeader.SIZE + protocol.TransferRequest.SIZE
        add edx, r15d
        xor ecx, ecx
        call dispatch_on

        pop r15
        pop r14
        pop r13
        pop r12
        ret

    // helper_open_child(rdi=server_ptr, rsi=sid, rdx=base_id, rcx=path_ptr, r8=path_len) -> eax=status
    // Parses ObjectInfo into global obj_info on STATUS_OK.
    helper_open_child:
        push r12
        push r13
        push r14
        push r15
        mov r12, rdi
        mov r13, rsi
        mov r14, rcx
        mov r15, r8

        mov edi, protocol.OPERATION_OPEN_CHILD
        mov rsi, rdx
        xor edx, edx
        mov ecx, protocol.OpenChildRequest.SIZE
        add ecx, r15d
        xor r8d, r8d
        call write_raw_header

        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov dword [rdi + protocol.OpenChildRequest.requested_rights], 0
        mov dword [rdi + protocol.OpenChildRequest.open_flags], 0
        mov dword [rdi + protocol.OpenChildRequest.name + protocol.NameSpan.slab_id], 0
        mov dword [rdi + protocol.OpenChildRequest.name + protocol.NameSpan.reserved], 0
        mov qword [rdi + protocol.OpenChildRequest.name + protocol.NameSpan.slab_offset], 0
        mov [rdi + protocol.OpenChildRequest.name + protocol.NameSpan.byte_count], r15
        add rdi, protocol.OpenChildRequest.SIZE
        mov rsi, r14
        mov rdx, r15
        call mem.copy

        mov rdi, r12
        mov rsi, r13
        mov edx, protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE
        add edx, r15d
        xor ecx, ecx
        call dispatch_on
        test eax, eax
        jnz .done

        lea rdi, [rip + obj_info]
        lea rsi, [rip + rep_buf + protocol.MessageHeader.SIZE]
        mov edx, protocol.ObjectInfo.SIZE
        call mem.copy
        xor eax, eax
    .done:
        pop r15
        pop r14
        pop r13
        pop r12
        ret

    // helper_delete_child(rdi=server_ptr, rsi=sid, rdx=parent_id, rcx=name_ptr, r8=name_len) -> eax=status
    helper_delete_child:
        push r12
        push r13
        push r14
        push r15
        mov r12, rdi
        mov r13, rsi
        mov r14, rcx
        mov r15, r8

        mov edi, protocol.OPERATION_DELETE_CHILD
        mov rsi, rdx
        xor edx, edx
        mov ecx, protocol.NameSpan.SIZE
        add ecx, r15d
        xor r8d, r8d
        call write_raw_header

        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov dword [rdi + protocol.NameSpan.slab_id], 0
        mov dword [rdi + protocol.NameSpan.reserved], 0
        mov qword [rdi + protocol.NameSpan.slab_offset], 0
        mov [rdi + protocol.NameSpan.byte_count], r15
        add rdi, protocol.NameSpan.SIZE
        mov rsi, r14
        mov rdx, r15
        call mem.copy

        mov rdi, r12
        mov rsi, r13
        mov edx, protocol.MessageHeader.SIZE + protocol.NameSpan.SIZE
        add edx, r15d
        xor ecx, ecx
        call dispatch_on

        pop r15
        pop r14
        pop r13
        pop r12
        ret

    // helper_rename_child(rdi=server, rsi=sid, rdx=src_dir, rcx=dst_dir, r8=src_name, r9=src_len, [rsp+8]=dst_name, [rsp+16]=dst_len) -> eax=status
    helper_rename_child:
        push rbp
        mov rbp, rsp
        push r12
        push r13
        push r14
        push r15
        mov r12, rdi
        mov r13, rsi
        mov r14, r8
        mov r15, r9
        push rcx                                // [rbp-40] = dst_dir

        mov edi, protocol.OPERATION_RENAME_CHILD
        mov rsi, rdx
        xor edx, edx
        mov rcx, r15
        add rcx, [rbp + 24]                     // src_len + dst_len
        add ecx, protocol.RenameChildRequest.SIZE
        xor r8d, r8d
        call write_raw_header

        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        pop rax                                 // dst_dir
        mov [rdi + protocol.RenameChildRequest.destination_directory_id], rax
        mov dword [rdi + protocol.RenameChildRequest.rename_flags], 0
        mov dword [rdi + protocol.RenameChildRequest.reserved], 0
        mov dword [rdi + protocol.RenameChildRequest.source_name + protocol.NameSpan.slab_id], 0
        mov dword [rdi + protocol.RenameChildRequest.source_name + protocol.NameSpan.reserved], 0
        mov qword [rdi + protocol.RenameChildRequest.source_name + protocol.NameSpan.slab_offset], 0
        mov [rdi + protocol.RenameChildRequest.source_name + protocol.NameSpan.byte_count], r15
        mov dword [rdi + protocol.RenameChildRequest.destination_name + protocol.NameSpan.slab_id], 0
        mov dword [rdi + protocol.RenameChildRequest.destination_name + protocol.NameSpan.reserved], 0
        mov [rdi + protocol.RenameChildRequest.destination_name + protocol.NameSpan.slab_offset], r15
        mov rax, [rbp + 24]
        mov [rdi + protocol.RenameChildRequest.destination_name + protocol.NameSpan.byte_count], rax

        add rdi, protocol.RenameChildRequest.SIZE
        mov rsi, r14
        mov rdx, r15
        call mem.copy
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + protocol.RenameChildRequest.SIZE]
        add rdi, r15
        mov rsi, [rbp + 16]
        mov rdx, [rbp + 24]
        call mem.copy

        mov rdi, r12
        mov rsi, r13
        mov edx, protocol.MessageHeader.SIZE + protocol.RenameChildRequest.SIZE
        add edx, r15d
        add edx, [rbp + 24]
        xor ecx, ecx
        call dispatch_on

        pop r15
        pop r14
        pop r13
        pop r12
        pop rbp
        ret

    // helper_send_derive_ns(rdi=server, rsi=sid, rdx=incoming_handle) -> eax=status
    helper_send_derive_ns:
        push r12
        push r13
        push r14
        mov r12, rdi
        mov r13, rsi
        mov r14, rdx

        mov edi, protocol.OPERATION_DERIVE_NAMESPACE
        xor esi, esi
        xor edx, edx
        mov ecx, protocol.DeriveNamespaceRequest.SIZE
        xor r8d, r8d
        call write_raw_header

        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        lea rsi, [rip + derive_req]
        mov edx, protocol.DeriveNamespaceRequest.SIZE
        call mem.copy

        mov rdi, r12
        mov rsi, r13
        mov edx, protocol.MessageHeader.SIZE + protocol.DeriveNamespaceRequest.SIZE
        mov rcx, r14
        call dispatch_on

        pop r14
        pop r13
        pop r12
        ret

    _start:
        and rsp, -16

        // 0. Allocate 16 MiB RAM disk, format GFS volume, register raw-root session on Slot 4
        mov edi, DISK_TOTAL_BYTES
        call mmap_anon
        test rax, rax
        jz .f00
        mov [rip + disk_state + RamDiskState.image_ptr], rax
        mov qword [rip + disk_state + RamDiskState.total_blocks], DISK_TOTAL_BLOCKS
        mov qword [rip + disk_state + RamDiskState.block_bytes], DISK_BLOCK_BYTES
        mov qword [rip + disk_state + RamDiskState.clock_ns], 1000000

        lea rax, [rip + disk_state]
        mov [rip + backend + storage_io.StorageBackend.context], rax
        lea rax, [rip + mock_read_blocks]
        mov [rip + backend + storage_io.StorageBackend.read_blocks_fn], rax
        lea rax, [rip + mock_write_blocks]
        mov [rip + backend + storage_io.StorageBackend.write_blocks_fn], rax
        lea rax, [rip + mock_flush_media]
        mov [rip + backend + storage_io.StorageBackend.flush_media_fn], rax
        lea rax, [rip + mock_discard_blocks]
        mov [rip + backend + storage_io.StorageBackend.discard_blocks_fn], rax
        lea rax, [rip + mock_alloc_memory]
        mov [rip + backend + storage_io.StorageBackend.allocate_memory_fn], rax
        lea rax, [rip + mock_free_memory]
        mov [rip + backend + storage_io.StorageBackend.free_memory_fn], rax
        lea rax, [rip + mock_now_ns]
        mov [rip + backend + storage_io.StorageBackend.now_nanoseconds_fn], rax

        mov qword [rip + fmt_opts + volume.FormatOptions.total_blocks], DISK_TOTAL_BLOCKS
        mov dword [rip + fmt_opts + volume.FormatOptions.block_bytes], DISK_BLOCK_BYTES
        mov dword [rip + fmt_opts + volume.FormatOptions.metadata_page_bytes], DISK_PAGE_BYTES

        lea rdi, [rip + server]
        lea rsi, [rip + backend]
        lea rdx, [rip + fmt_opts]
        call srv.format_and_start
        test eax, eax
        jnz .f01

        lea rdi, [rip + server]
        mov esi, 0x10004
        mov edx, format.ROOT_DIRECTORY_ID
        mov ecx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea r8, [rip + root_sid]
        call srv.register_session
        test eax, eax
        jnz .f02
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 4
        call srv.set_session_prewired_slot
        test eax, eax
        jnz .f02

        // Build directory layout: /Users/Alice/{Home,Trash}, /Users/Bob/Home, /System
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, format.ROOT_DIRECTORY_ID
        mov ecx, protocol.OBJECT_KIND_DIRECTORY
        lea r8, [rip + str_users]
        mov r9d, 5
        call helper_create
        test eax, eax
        jnz .f03
        mov [rip + id_users], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_users]
        mov ecx, protocol.OBJECT_KIND_DIRECTORY
        lea r8, [rip + str_alice]
        mov r9d, 5
        call helper_create
        test eax, eax
        jnz .f03
        mov [rip + id_alice], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_alice]
        mov ecx, protocol.OBJECT_KIND_DIRECTORY
        lea r8, [rip + str_home]
        mov r9d, 4
        call helper_create
        test eax, eax
        jnz .f03
        mov [rip + id_alice_home], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_alice]
        mov ecx, protocol.OBJECT_KIND_DIRECTORY
        lea r8, [rip + str_trash]
        mov r9d, 5
        call helper_create
        test eax, eax
        jnz .f03
        mov [rip + id_alice_trash], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_users]
        mov ecx, protocol.OBJECT_KIND_DIRECTORY
        lea r8, [rip + str_bob]
        mov r9d, 3
        call helper_create
        test eax, eax
        jnz .f03
        mov [rip + id_bob], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_bob]
        mov ecx, protocol.OBJECT_KIND_DIRECTORY
        lea r8, [rip + str_home]
        mov r9d, 4
        call helper_create
        test eax, eax
        jnz .f03
        mov [rip + id_bob_home], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, format.ROOT_DIRECTORY_ID
        mov ecx, protocol.OBJECT_KIND_DIRECTORY
        lea r8, [rip + str_system]
        mov r9d, 6
        call helper_create
        test eax, eax
        jnz .f03
        mov [rip + id_system], rdx

        // Create files: /Users/Alice/Home/hello.txt, /Users/Bob/Home/secret.txt, /System/kernel.bin
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_alice_home]
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_hello]
        mov r9d, 9
        call helper_create
        test eax, eax
        jnz .f04
        mov [rip + id_hello_file], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_hello_file]
        lea rcx, [rip + str_alice_body]
        mov r8d, STR_ALICE_LEN
        call helper_write_inline
        test eax, eax
        jnz .f04

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_bob_home]
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_secret]
        mov r9d, 10
        call helper_create
        test eax, eax
        jnz .f04
        mov [rip + id_bob_secret], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_bob_secret]
        lea rcx, [rip + str_bob_body]
        mov r8d, STR_BOB_LEN
        call helper_write_inline
        test eax, eax
        jnz .f04

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_system]
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_kernel]
        mov r9d, 10
        call helper_create
        test eax, eax
        jnz .f04
        mov [rip + id_kernel_file], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov rdx, [rip + id_kernel_file]
        lea rcx, [rip + str_sys_body]
        mov r8d, STR_SYS_LEN
        call helper_write_inline
        test eax, eax
        jnz .f04

        // ====================================================================
        // SUITE 1: OPERATION_DERIVE_NAMESPACE validation & negative guards
        // ====================================================================
        // 1a. binding_count == 0 -> STATUS_INVALID
        lea rdi, [rip + derive_req]
        mov esi, protocol.DeriveNamespaceRequest.SIZE
        call mem.zero
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 0x10020
        call helper_send_derive_ns
        cmp eax, format.STATUS_INVALID
        jne .f10

        // 1b. duplicate binding names -> STATUS_EXISTS
        mov dword [rip + derive_req + protocol.DeriveNamespaceRequest.binding_count], 2
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings]
        mov rsi, [rip + id_alice_home]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea rcx, [rip + str_home]
        mov r8d, 4
        call set_binding
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings + protocol.NamespaceBinding.SIZE]
        mov rsi, [rip + id_system]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RO
        lea rcx, [rip + str_home]
        mov r8d, 4
        call set_binding
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 0x10020
        call helper_send_derive_ns
        cmp eax, format.STATUS_EXISTS
        jne .f11

        // 1c. invalid binding name ("..") -> STATUS_INVALID
        mov dword [rip + derive_req + protocol.DeriveNamespaceRequest.binding_count], 1
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings]
        mov rsi, [rip + id_alice_home]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea rcx, [rip + str_dotdot]
        mov r8d, 2
        call set_binding
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 0x10020
        call helper_send_derive_ns
        cmp eax, format.STATUS_INVALID
        jne .f12

        // 1d. non-directory target (file) -> STATUS_INVALID
        mov dword [rip + derive_req + protocol.DeriveNamespaceRequest.binding_count], 1
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings]
        mov rsi, [rip + id_hello_file]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea rcx, [rip + str_home]
        mov r8d, 4
        call set_binding
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 0x10020
        call helper_send_derive_ns
        cmp eax, format.STATUS_INVALID
        jne .f13

        // 1e. non-disjoint bindings (/Users ancestor of /Users/Alice/Home) -> STATUS_INVALID
        mov dword [rip + derive_req + protocol.DeriveNamespaceRequest.binding_count], 2
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings]
        mov rsi, [rip + id_users]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RO
        lea rcx, [rip + str_users]
        mov r8d, 5
        call set_binding
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings + protocol.NamespaceBinding.SIZE]
        mov rsi, [rip + id_alice_home]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea rcx, [rip + str_home]
        mov r8d, 4
        call set_binding
        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 0x10020
        call helper_send_derive_ns
        cmp eax, format.STATUS_INVALID
        jne .f14

        // 1f. Valid 3-binding derive: Home [RW], Trash [RW], System [RO]
        // Use handle 0x10007 (slot 7 in 4..30) to prove derived session STILL gets prewired_slot == 0!
        lea rdi, [rip + derive_req]
        mov esi, protocol.DeriveNamespaceRequest.SIZE
        call mem.zero
        mov dword [rip + derive_req + protocol.DeriveNamespaceRequest.binding_count], 3
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings]
        mov rsi, [rip + id_alice_home]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea rcx, [rip + str_home]
        mov r8d, 4
        call set_binding
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings + protocol.NamespaceBinding.SIZE]
        mov rsi, [rip + id_alice_trash]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RW
        lea rcx, [rip + str_trash]
        mov r8d, 5
        call set_binding
        lea rdi, [rip + derive_req + protocol.DeriveNamespaceRequest.bindings + (protocol.NamespaceBinding.SIZE * 2)]
        mov rsi, [rip + id_system]
        mov edx, srv.DEFAULT_ROOT_RIGHTS_RO
        lea rcx, [rip + str_system]
        mov r8d, 6
        call set_binding

        lea rdi, [rip + server]
        mov rsi, [rip + root_sid]
        mov edx, 0x10007
        call helper_send_derive_ns
        test eax, eax
        jnz .f15
        mov rax, [rip + action + srv.DispatchAction.derived_session_id]
        mov [rip + ns_sid], rax
        mov rax, protocol.VIRTUAL_ROOT_OBJECT_ID
        cmp [rip + rep_buf + protocol.MessageHeader.object_id], rax
        jne .f15

        // 1g. Non-root session (ns_sid) calling DERIVE_NAMESPACE -> STATUS_ACCESS_DENIED
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, 0x10021
        call helper_send_derive_ns
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f16

        lea rdi, [rip + msg_1]
        mov esi, MSG_1_LEN
        call write_stdout

        // ====================================================================
        // SUITE 2: Virtual root GET_OBJECT_INFO, LIST_DIRECTORY, OPEN_CHILD & escapes
        // ====================================================================
        // 2a. GET_OBJECT_INFO(0) -> VIRTUAL_ROOT_OBJECT_ID, parent==VIRTUAL_ROOT_OBJECT_ID, 3 children, NO RIGHT_WRITE
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        xor ecx, ecx
        call dispatch_on
        test eax, eax
        jnz .f20
        mov rax, protocol.VIRTUAL_ROOT_OBJECT_ID
        cmp [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.ObjectInfo.object_id], rax
        jne .f20
        cmp [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.ObjectInfo.parent_object_id], rax
        jne .f20
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.ObjectInfo.direct_child_count], 3
        jne .f20
        mov eax, [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.ObjectInfo.effective_rights]
        test eax, shim_sdk.RIGHT_WRITE
        jnz .f20
        mov edx, shim_sdk.RIGHT_READ | shim_sdk.RIGHT_ENUMERATE | shim_sdk.RIGHT_INSPECT
        cmp eax, edx
        jne .f20

        // 2b. LIST_DIRECTORY(0) -> 3 entries (Home, Trash, System)
        mov edi, protocol.OPERATION_LIST_DIRECTORY
        xor esi, esi
        xor edx, edx
        mov ecx, protocol.ListDirectoryRequest.SIZE
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.ListDirectoryRequest.SIZE
        call mem.zero
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE + protocol.ListDirectoryRequest.SIZE
        xor ecx, ecx
        call dispatch_on
        test eax, eax
        jnz .f21
        cmp dword [rip + rep_buf + protocol.MessageHeader.auxiliary], 3
        jne .f21

        // 2c. OPEN_CHILD(0, "Home") -> id_alice_home, parent_object_id == VIRTUAL_ROOT_OBJECT_ID (NOT id_alice!)
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        xor edx, edx
        lea rcx, [rip + str_home]
        mov r8d, 4
        call helper_open_child
        test eax, eax
        jnz .f22
        mov rax, [rip + id_alice_home]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .f22
        mov rax, protocol.VIRTUAL_ROOT_OBJECT_ID
        cmp [rip + obj_info + protocol.ObjectInfo.parent_object_id], rax
        jne .f22
        mov eax, [rip + obj_info + protocol.ObjectInfo.effective_rights]
        test eax, shim_sdk.RIGHT_WRITE
        jz .f22

        // 2d. OPEN_CHILD(0, "Home/hello.txt") -> id_hello_file, RW
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        xor edx, edx
        lea rcx, [rip + str_p_home_hello]
        mov r8d, 14
        call helper_open_child
        test eax, eax
        jnz .f23
        mov rax, [rip + id_hello_file]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .f23
        test dword [rip + obj_info + protocol.ObjectInfo.effective_rights], shim_sdk.RIGHT_WRITE
        jz .f23

        // 2e. OPEN_CHILD(0, "System/kernel.bin") -> id_kernel_file, RO (NO RIGHT_WRITE!)
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        xor edx, edx
        lea rcx, [rip + str_p_sys_kern]
        mov r8d, 17
        call helper_open_child
        test eax, eax
        jnz .f24
        mov rax, [rip + id_kernel_file]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .f24
        test dword [rip + obj_info + protocol.ObjectInfo.effective_rights], shim_sdk.RIGHT_WRITE
        jnz .f24

        // 2f. OPEN_CHILD(0, "Users/Bob/Home/secret.txt") -> STATUS_NOT_FOUND
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        xor edx, edx
        lea rcx, [rip + str_p_bob_esc]
        mov r8d, 25
        call helper_open_child
        cmp eax, format.STATUS_NOT_FOUND
        jne .f25

        // 2g. ".." escapes from Home and from virtual root -> rejected (non-OK)
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_alice_home]
        lea rcx, [rip + str_p_dotdot_esc]
        mov r8d, 25
        call helper_open_child
        test eax, eax
        jz .f26
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        xor edx, edx
        lea rcx, [rip + str_p_vroot_esc]
        mov r8d, 12
        call helper_open_child
        test eax, eax
        jz .f26

        // 2h. Direct raw object_id probe of Bob's secret file -> STATUS_ACCESS_DENIED
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        mov rsi, [rip + id_bob_secret]
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        xor ecx, ecx
        call dispatch_on
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f27

        lea rdi, [rip + msg_2]
        mov esi, MSG_2_LEN
        call write_stdout

        // ====================================================================
        // SUITE 3: Per-binding rights enforcement
        // ====================================================================
        // 3a. CREATE_OBJECT on virtual root (0) -> STATUS_ACCESS_DENIED
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        xor edx, edx
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_temp]
        mov r9d, 8
        call helper_create
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f30

        // 3b. CREATE_OBJECT in [RW] Home -> STATUS_OK; WRITE_BYTES -> STATUS_OK
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_alice_home]
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_temp]
        mov r9d, 8
        call helper_create
        test eax, eax
        jnz .f31
        mov [rip + id_temp_file], rdx

        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_temp_file]
        lea rcx, [rip + str_mut_body]
        mov r8d, STR_MUT_LEN
        call helper_write_inline
        test eax, eax
        jnz .f31

        // 3c. SET_OBJECT_INFO with QUOTA in [RW] Home from non-root ns_sid -> STATUS_ACCESS_DENIED!
        mov edi, protocol.OPERATION_SET_OBJECT_INFO
        mov rsi, [rip + id_alice_home]
        xor edx, edx
        mov ecx, protocol.SetObjectInfoRequest.SIZE
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.SetObjectInfoRequest.SIZE
        call mem.zero
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.SetObjectInfoRequest.field_mask], client.SET_OBJECT_INFO_FIELD_QUOTA
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.SetObjectInfoRequest.subtree_quota_bytes], 999999999
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE + protocol.SetObjectInfoRequest.SIZE
        xor ecx, ecx
        call dispatch_on
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f32

        // 3d. RENAME_CHILD [RW] Home -> [RW] Trash -> STATUS_OK, then DELETE_CHILD in Trash -> STATUS_OK
        push qword 11
        lea rax, [rip + str_trashed]
        push rax
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_alice_home]
        mov rcx, [rip + id_alice_trash]
        lea r8, [rip + str_temp]
        mov r9d, 8
        call helper_rename_child
        add rsp, 16
        test eax, eax
        jnz .f33

        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_alice_trash]
        lea rcx, [rip + str_trashed]
        mov r8d, 11
        call helper_delete_child
        test eax, eax
        jnz .f33

        // 3e. All mutations inside [RO] System MUST fail with STATUS_ACCESS_DENIED!
        // CREATE_OBJECT in System
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_system]
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_temp]
        mov r9d, 8
        call helper_create
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f34

        // WRITE_BYTES to System/kernel.bin
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_kernel_file]
        lea rcx, [rip + str_mut_body]
        mov r8d, STR_MUT_LEN
        call helper_write_inline
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f35

        // DELETE_CHILD in System
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_system]
        lea rcx, [rip + str_kernel]
        mov r8d, 10
        call helper_delete_child
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f36

        // SET_OBJECT_INFO (timestamps) on System/kernel.bin
        mov edi, protocol.OPERATION_SET_OBJECT_INFO
        mov rsi, [rip + id_kernel_file]
        xor edx, edx
        mov ecx, protocol.SetObjectInfoRequest.SIZE
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov esi, protocol.SetObjectInfoRequest.SIZE
        call mem.zero
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.SetObjectInfoRequest.field_mask], client.SET_OBJECT_INFO_FIELD_MODIFIED
        mov qword [rip + req_buf + protocol.MessageHeader.SIZE + protocol.SetObjectInfoRequest.modified_nanoseconds], 123456
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE + protocol.SetObjectInfoRequest.SIZE
        xor ecx, ecx
        call dispatch_on
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f37

        // Cross-binding RENAME_CHILD: [RW] Home -> [RO] System -> STATUS_ACCESS_DENIED
        push qword 9
        lea rax, [rip + str_hello]
        push rax
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_alice_home]
        mov rcx, [rip + id_system]
        lea r8, [rip + str_hello]
        mov r9d, 9
        call helper_rename_child
        add rsp, 16
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f38

        // Cross-binding RENAME_CHILD: [RO] System -> [RW] Home -> STATUS_ACCESS_DENIED
        push qword 10
        lea rax, [rip + str_kernel]
        push rax
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_system]
        mov rcx, [rip + id_alice_home]
        lea r8, [rip + str_kernel]
        mov r9d, 10
        call helper_rename_child
        add rsp, 16
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f39

        lea rdi, [rip + msg_3]
        mov esi, MSG_3_LEN
        call write_stdout

        // ====================================================================
        // SUITE 4: CLONE_RANGE directional checks & root-only ops denied
        // ====================================================================
        // Create destination file Home/clone.bin
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov rdx, [rip + id_alice_home]
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_clone]
        mov r9d, 9
        call helper_create
        test eax, eax
        jnz .f40
        mov [rip + id_clone_file], rdx

        // 4a. CLONE_RANGE [RO] System/kernel.bin -> [RW] Home/clone.bin -> STATUS_OK!
        mov edi, protocol.OPERATION_CLONE_RANGE
        mov rsi, [rip + id_clone_file]
        xor edx, edx
        mov ecx, protocol.CloneRangeRequest.SIZE
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov rax, [rip + id_kernel_file]
        mov [rdi + protocol.CloneRangeRequest.source_object_id], rax
        mov qword [rdi + protocol.CloneRangeRequest.source_file_offset], 0
        mov qword [rdi + protocol.CloneRangeRequest.target_file_offset], 0
        mov qword [rdi + protocol.CloneRangeRequest.byte_count], STR_SYS_LEN
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE + protocol.CloneRangeRequest.SIZE
        xor ecx, ecx
        call dispatch_on
        test eax, eax
        jnz .f41

        // 4b. CLONE_RANGE [RW] Home/clone.bin -> [RO] System/kernel.bin -> STATUS_ACCESS_DENIED!
        mov edi, protocol.OPERATION_CLONE_RANGE
        mov rsi, [rip + id_kernel_file]
        xor edx, edx
        mov ecx, protocol.CloneRangeRequest.SIZE
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE]
        mov rax, [rip + id_clone_file]
        mov [rdi + protocol.CloneRangeRequest.source_object_id], rax
        mov qword [rdi + protocol.CloneRangeRequest.source_file_offset], 0
        mov qword [rdi + protocol.CloneRangeRequest.target_file_offset], 0
        mov qword [rdi + protocol.CloneRangeRequest.byte_count], STR_SYS_LEN
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE + protocol.CloneRangeRequest.SIZE
        xor ecx, ecx
        call dispatch_on
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f42

        // 4c. VERIFY_INTEGRITY, SNAPSHOT_CONTROL, UNMOUNT from ns_sid -> STATUS_ACCESS_DENIED!
        mov edi, protocol.OPERATION_VERIFY_INTEGRITY
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        xor ecx, ecx
        call dispatch_on
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f43

        mov edi, protocol.OPERATION_SNAPSHOT_CONTROL
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.SNAPSHOT_OP_CREATE
        call write_raw_header
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        xor ecx, ecx
        call dispatch_on
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f44

        mov edi, protocol.OPERATION_UNMOUNT
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        xor ecx, ecx
        call dispatch_on
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f45

        lea rdi, [rip + msg_4]
        mov esi, MSG_4_LEN
        call write_stdout

        // ====================================================================
        // SUITE 5: DERIVE_ROOT from virtual root & from RO System binding
        // ====================================================================
        // 5a. DERIVE_ROOT(0, DEFAULT_ROOT_RIGHTS_RO) -> clones 3 bindings all attenuated to RO!
        mov edi, protocol.OPERATION_DERIVE_ROOT
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.DEFAULT_ROOT_RIGHTS_RO
        call write_raw_header
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        mov ecx, 0x10028
        call dispatch_on
        test eax, eax
        jnz .f50
        mov rax, [rip + action + srv.DispatchAction.derived_session_id]
        mov [rip + child_vroot_sid], rax

        // Writing Home/hello.txt via child_vroot_sid MUST fail with STATUS_ACCESS_DENIED!
        lea rdi, [rip + server]
        mov rsi, [rip + child_vroot_sid]
        mov rdx, [rip + id_hello_file]
        lea rcx, [rip + str_mut_body]
        mov r8d, STR_MUT_LEN
        call helper_write_inline
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f51

        // 5b. DERIVE_ROOT(id_system, DEFAULT_ROOT_RIGHTS_RW) -> stays strictly RO (never amplified!)
        mov edi, protocol.OPERATION_DERIVE_ROOT
        mov rsi, [rip + id_system]
        xor edx, edx
        xor ecx, ecx
        mov r8d, srv.DEFAULT_ROOT_RIGHTS_RW
        call write_raw_header
        lea rdi, [rip + server]
        mov rsi, [rip + ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        mov ecx, 0x10029
        call dispatch_on
        test eax, eax
        jnz .f52
        mov rax, [rip + action + srv.DispatchAction.derived_session_id]
        mov [rip + child_sys_sid], rax
        // Reply auxiliary (attenuated rights) must NOT include RIGHT_WRITE!
        test dword [rip + rep_buf + protocol.MessageHeader.auxiliary], shim_sdk.RIGHT_WRITE
        jnz .f52

        // CREATE_OBJECT in child_sys_sid MUST fail with STATUS_ACCESS_DENIED!
        lea rdi, [rip + server]
        mov rsi, [rip + child_sys_sid]
        xor edx, edx
        mov ecx, protocol.OBJECT_KIND_FILE
        lea r8, [rip + str_temp]
        mov r9d, 8
        call helper_create
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f53

        lea rdi, [rip + msg_5]
        mov esi, MSG_5_LEN
        call write_stdout

        // ====================================================================
        // SUITE 6: 512 B RHO1 Live Handover export & restore_session_entry
        // ====================================================================
        lea rdi, [rip + server]
        call srv.flush_for_handover
        test eax, eax
        jnz .f60

        lea rdi, [rip + server]
        lea rsi, [rip + ho_entries]
        mov edx, 8
        lea rcx, [rip + ho_cnt]
        call srv.export_handover_sessions
        test eax, eax
        jnz .f60
        cmp qword [rip + ho_cnt], 4             // root_sid, ns_sid, child_vroot_sid, child_sys_sid
        jne .f60

        // Entry 0 (root_sid): prewired_slot == 4, flags == HANDOVER_SESSION_FLAG_PREWIRED_SLOT | 4, binding_count == 0
        cmp dword [rip + ho_entries + srv.HandoverSessionEntry.prewired_slot], 4
        jne .f61
        mov rax, srv.HANDOVER_SESSION_FLAG_PREWIRED_SLOT | 4
        cmp [rip + ho_entries + srv.HandoverSessionEntry.flags], rax
        jne .f61
        cmp dword [rip + ho_entries + srv.HandoverSessionEntry.binding_count], 0
        jne .f61

        // Entry 1 (ns_sid, channel handle 0x10007): MUST have prewired_slot == 0, flags == 0, binding_count == 3!
        lea rbx, [rip + ho_entries + srv.HandoverSessionEntry.SIZE]
        cmp dword [rbx + srv.HandoverSessionEntry.prewired_slot], 0
        jne .f62
        cmp qword [rbx + srv.HandoverSessionEntry.flags], 0
        jne .f62
        mov rax, protocol.VIRTUAL_ROOT_OBJECT_ID
        cmp [rbx + srv.HandoverSessionEntry.root_object_id], rax
        jne .f62
        cmp dword [rbx + srv.HandoverSessionEntry.binding_count], 3
        jne .f62

        // Mount standby server2 & restore Entry 1 via restore_session_entry
        lea rdi, [rip + server2]
        lea rsi, [rip + backend]
        mov edx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call srv.mount_and_start
        test eax, eax
        jnz .f63

        lea rdi, [rip + server2]
        mov esi, 0x10040
        lea rdx, [rip + ho_entries + srv.HandoverSessionEntry.SIZE]
        mov ecx, srv.DEFAULT_ROOT_RIGHTS_RW
        xor r8d, r8d                            // is_prewired = 0 (Pass 2)
        lea r9, [rip + restored_ns_sid]
        call srv.restore_session_entry
        test eax, eax
        jnz .f64

        // Verify restored namespace session on server2: GET_OBJECT_INFO(0), OPEN_CHILD("Home/hello.txt"), RO System write denied!
        mov edi, protocol.OPERATION_GET_OBJECT_INFO
        xor esi, esi
        xor edx, edx
        xor ecx, ecx
        xor r8d, r8d
        call write_raw_header
        lea rdi, [rip + server2]
        mov rsi, [rip + restored_ns_sid]
        mov edx, protocol.MessageHeader.SIZE
        xor ecx, ecx
        call dispatch_on
        test eax, eax
        jnz .f65
        mov rax, protocol.VIRTUAL_ROOT_OBJECT_ID
        cmp [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.ObjectInfo.object_id], rax
        jne .f65
        cmp qword [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.ObjectInfo.direct_child_count], 3
        jne .f65

        lea rdi, [rip + server2]
        mov rsi, [rip + restored_ns_sid]
        xor edx, edx
        lea rcx, [rip + str_p_home_hello]
        mov r8d, 14
        call helper_open_child
        test eax, eax
        jnz .f66
        mov rax, [rip + id_hello_file]
        cmp [rip + obj_info + protocol.ObjectInfo.object_id], rax
        jne .f66
        test dword [rip + obj_info + protocol.ObjectInfo.effective_rights], shim_sdk.RIGHT_WRITE
        jz .f66

        lea rdi, [rip + server2]
        mov rsi, [rip + restored_ns_sid]
        mov rdx, [rip + id_kernel_file]
        lea rcx, [rip + str_mut_body]
        mov r8d, STR_MUT_LEN
        call helper_write_inline
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .f67

        // Re-export from server2 and verify binding_count == 3 and prewired_slot == 0 preserved across handover!
        lea rdi, [rip + server2]
        lea rsi, [rip + ho_entries2]
        mov edx, 8
        lea rcx, [rip + ho_cnt]
        call srv.export_handover_sessions
        test eax, eax
        jnz .f68
        cmp qword [rip + ho_cnt], 1
        jne .f68
        cmp dword [rip + ho_entries2 + srv.HandoverSessionEntry.binding_count], 3
        jne .f68
        cmp dword [rip + ho_entries2 + srv.HandoverSessionEntry.prewired_slot], 0
        jne .f68

        // Clean teardown & verify ZERO memory leaks
        lea rdi, [rip + server2]
        call srv.destroy_server
        lea rdi, [rip + server]
        call srv.destroy_server

        cmp qword [rip + disk_state + RamDiskState.live_alloc_count], 0
        jne .f69
        cmp qword [rip + disk_state + RamDiskState.live_alloc_bytes], 0
        jne .f69

        mov rdi, [rip + disk_state + RamDiskState.image_ptr]
        mov esi, DISK_TOTAL_BYTES
        call munmap_anon

        lea rdi, [rip + msg_6]
        mov esi, MSG_6_LEN
        call write_stdout
        lea rdi, [rip + msg_ok]
        mov esi, MSG_OK_LEN
        call write_stdout

        mov eax, SYS_EXIT
        xor edi, edi
        syscall

    .f00:
        mov edi, 0x3030
        jmp fail_step
    .f01:
        mov edi, 0x3130
        jmp fail_step
    .f02:
        mov edi, 0x3230
        jmp fail_step
    .f03:
        mov edi, 0x3330
        jmp fail_step
    .f04:
        mov edi, 0x3430
        jmp fail_step
    .f10:
        mov edi, 0x3031
        jmp fail_step
    .f11:
        mov edi, 0x3131
        jmp fail_step
    .f12:
        mov edi, 0x3231
        jmp fail_step
    .f13:
        mov edi, 0x3331
        jmp fail_step
    .f14:
        mov edi, 0x3431
        jmp fail_step
    .f15:
        mov edi, 0x3531
        jmp fail_step
    .f16:
        mov edi, 0x3631
        jmp fail_step
    .f20:
        mov edi, 0x3032
        jmp fail_step
    .f21:
        mov edi, 0x3132
        jmp fail_step
    .f22:
        mov edi, 0x3232
        jmp fail_step
    .f23:
        mov edi, 0x3332
        jmp fail_step
    .f24:
        mov edi, 0x3432
        jmp fail_step
    .f25:
        mov edi, 0x3532
        jmp fail_step
    .f26:
        mov edi, 0x3632
        jmp fail_step
    .f27:
        mov edi, 0x3732
        jmp fail_step
    .f30:
        mov edi, 0x3033
        jmp fail_step
    .f31:
        mov edi, 0x3133
        jmp fail_step
    .f32:
        mov edi, 0x3233
        jmp fail_step
    .f33:
        mov edi, 0x3333
        jmp fail_step
    .f34:
        mov edi, 0x3433
        jmp fail_step
    .f35:
        mov edi, 0x3533
        jmp fail_step
    .f36:
        mov edi, 0x3633
        jmp fail_step
    .f37:
        mov edi, 0x3733
        jmp fail_step
    .f38:
        mov edi, 0x3833
        jmp fail_step
    .f39:
        mov edi, 0x3933
        jmp fail_step
    .f40:
        mov edi, 0x3034
        jmp fail_step
    .f41:
        mov edi, 0x3134
        jmp fail_step
    .f42:
        mov edi, 0x3234
        jmp fail_step
    .f43:
        mov edi, 0x3334
        jmp fail_step
    .f44:
        mov edi, 0x3434
        jmp fail_step
    .f45:
        mov edi, 0x3534
        jmp fail_step
    .f50:
        mov edi, 0x3035
        jmp fail_step
    .f51:
        mov edi, 0x3135
        jmp fail_step
    .f52:
        mov edi, 0x3235
        jmp fail_step
    .f53:
        mov edi, 0x3335
        jmp fail_step
    .f60:
        mov edi, 0x3036
        jmp fail_step
    .f61:
        mov edi, 0x3136
        jmp fail_step
    .f62:
        mov edi, 0x3236
        jmp fail_step
    .f63:
        mov edi, 0x3336
        jmp fail_step
    .f64:
        mov edi, 0x3436
        jmp fail_step
    .f65:
        mov edi, 0x3536
        jmp fail_step
    .f66:
        mov edi, 0x3636
        jmp fail_step
    .f67:
        mov edi, 0x3736
        jmp fail_step
    .f68:
        mov edi, 0x3836
        jmp fail_step
    .f69:
        mov edi, 0x3936
        jmp fail_step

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

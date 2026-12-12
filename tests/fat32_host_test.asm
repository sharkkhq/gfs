// user/gfs/tests/fat32_host_test.asm — Native Linux x86_64 Adversarial Host Test Suite for FAT32 Shim
// Build: ../sapphire/sapphire build --target sysv_x64 --emit obj -I . -o /tmp/opencode/fat32_host_test.o user/gfs/tests/fat32_host_test.asm
//        ld -o /tmp/opencode/fat32_host_test /tmp/opencode/fat32_host_test.o
// Run:   /tmp/opencode/fat32_host_test

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/format.asm" as format
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/protocol/storage_protocol.asm" as protocol
import "user/gfs/shim/shim_sdk.asm" as shim_sdk
import "user/gfs/shim/fat32_core.asm" as fat32

bits 64
export _start

DISK_SECTORS     = 256
SECTOR_BYTES     = 512
DISK_BYTES       = DISK_SECTORS * SECTOR_BYTES     // 131072 (128 KiB)
RESERVED_SECS    = 32
NUM_FATS         = 2
FAT_SIZE_SECS    = 8
FIRST_DATA_SEC   = RESERVED_SECS + NUM_FATS * FAT_SIZE_SECS  // 48
TOTAL_CLUSTERS   = DISK_SECTORS - FIRST_DATA_SEC             // 208

region rodata, alloc, align=8
    label_expected:     byte "RUBY_ESP"
    fmt_fat32:          byte "fat32"
    dir_projects:       byte "Projects"
    dir_projects_lo:    byte "projects"
    file_readme:        byte "ReadMe.md"
    file_readme_up:     byte "README.MD"
    file_notes:         byte "Notes.txt"
    // Cross-boundary surrogate pair: "0123456789ab" (12 UTF-16) + U+1F680 (0xF0 0x9F 0x9A 0x80, 2 UTF-16 straddling slot 1[12] & slot 2[0]) + ".txt" (4 UTF-16)
    file_surrogate:     byte "0123456789ab", 0xF0, 0x9F, 0x9A, 0x80, ".txt"
    FILE_SURROGATE_LEN  = 20

    file_zero1:         byte "zero_test.bin"
    file_zero2:         byte "zero_test2.bin"
    file_big:           byte "multi_cluster.dat"

    col_name_1:         byte "longfilename_a.txt"
    col_name_2:         byte "longfilename_b.txt"
    col_name_3:         byte "longfilename_c.txt"
    col_name_4:         byte "longfilename_d.txt"
    col_name_5:         byte "longfilename_e.txt"
    col_name_6:         byte "longfilename_f.txt"

    dos_con:            byte "CON"
    dos_nul:            byte "NUL"
    dos_con_ext:        byte "con.txt"
    dos_com1:           byte "COM1"
    bad_trail_space:    byte "hello "
    bad_trail_dot:      byte "hello."
    sfn_fallback_name:  byte "BADCHK.TXT"

    msg_pass: byte "[GFS FAT32 HOST TEST] ALL 10 ADVERSARIAL CHECKS PASSED (MOUNT+LABEL, SUBDIR+CI+OSP, SURROGATE_LFN, ZERO_ID_STABILITY, MULTI_CLUSTER+4G, SFN_COLLISION, DEL+RENAME, HOSTILE_BPB, CYCLE_DOS, HOSTILE_LFN+DOS+NOEXEC)\n"
    MSG_PASS_LEN = 211
    msg_fail: byte "[GFS FAT32 HOST TEST] FAIL at test: "
    MSG_FAIL_LEN = 36
end

region bss, alloc, write, nobits, align=16
    ram_disk:       reserve u8[DISK_BYTES]
    backend:        reserve u8[storage_io.StorageBackend.SIZE]
    vol:            reserve u8[fat32.Fat32Volume.SIZE]
    disp_ctx:       reserve u8[fat32.DispatchContext.SIZE]
    req_buf:        reserve u8[4096]
    rep_buf:        reserve u8[4096]
    write_pattern:  reserve u8[2048]
    read_pattern:   reserve u8[2048]
    rename_spec:    reserve u8[fat32.RenameSpec.SIZE]
    obj_info:       reserve u8[protocol.ObjectInfo.SIZE]
    out_id_1:       reserve u64
    out_id_2:       reserve u64
    out_id_dir:     reserve u64
    out_id_file:    reserve u64
    out_count:      reserve u64
    saved_free:     reserve u32
    fail_ch:        reserve u8[4]
end

region text, alloc, exec, align=16

    fail_test:
        // rdi = ASCII test identifier ('1'..'9', 'A')
        lea rsi, [rip + fail_ch]
        mov byte [rsi], dil
        mov byte [rsi + 1], 10
        mov eax, 1                  // sys_write
        mov edi, 2                  // stderr
        lea rsi, [rip + msg_fail]
        mov edx, MSG_FAIL_LEN
        syscall
        mov eax, 1
        mov edi, 2
        lea rsi, [rip + fail_ch]
        mov edx, 2
        syscall
        mov eax, 60                 // sys_exit
        mov edi, 1
        syscall

    // Mock RAM disk StorageBackend callbacks
    // ram_read_blocks(ctx=rdi, block_addr=rsi, block_count=rdx, dst=rcx) -> eax
    ram_read_blocks:
        mov rax, rsi
        add rax, rdx
        cmp rax, DISK_SECTORS
        ja .rr_oom
        shl rsi, 9
        shl rdx, 9
        lea r8, [rip + ram_disk]
        add rsi, r8
        mov rdi, rcx
        call crypto.copy_bytes
        xor eax, eax
        ret
    .rr_oom:
        mov eax, format.STATUS_OUT_OF_RANGE
        ret

    // ram_write_blocks(ctx=rdi, block_addr=rsi, block_count=rdx, src=rcx, flags=r8) -> eax
    ram_write_blocks:
        mov rax, rsi
        add rax, rdx
        cmp rax, DISK_SECTORS
        ja .rw_oom
        shl rsi, 9
        shl rdx, 9
        lea r8, [rip + ram_disk]
        add r8, rsi
        mov rdi, r8
        mov rsi, rcx
        call crypto.copy_bytes
        xor eax, eax
        ret
    .rw_oom:
        mov eax, format.STATUS_OUT_OF_RANGE
        ret

    // ram_flush_media(ctx=rdi) -> eax
    ram_flush_media:
        xor eax, eax
        ret

    // Format a clean valid FAT32 filesystem inside ram_disk
    format_valid_fat32_disk:
        push rbx
        lea rdi, [rip + ram_disk]
        mov esi, DISK_BYTES
        call crypto.zero_bytes

        lea rbx, [rip + ram_disk]
        // Jump boot + OEM
        mov byte [rbx + 0], 0xEB
        mov byte [rbx + 1], 0x58
        mov byte [rbx + 2], 0x90
        // BPB_BytsPerSec = 512
        mov word [rbx + 11], 512
        // BPB_SecPerClus = 1
        mov byte [rbx + 13], 1
        // BPB_RsvdSecCnt = 32
        mov word [rbx + 14], RESERVED_SECS
        // BPB_NumFATs = 2
        mov byte [rbx + 16], NUM_FATS
        // Polyglot fields = 0
        mov word [rbx + 17], 0
        mov word [rbx + 19], 0
        mov byte [rbx + 21], 0xF8
        mov word [rbx + 22], 0
        // BPB_TotSec32 = 256
        mov dword [rbx + 32], DISK_SECTORS
        // BPB_FATSz32 = 8
        mov dword [rbx + 36], FAT_SIZE_SECS
        // BPB_ExtFlags = 0 (mirror all FATs)
        mov word [rbx + 40], 0
        // BPB_FSVer = 0
        mov word [rbx + 42], 0
        // BPB_RootClus = 2
        mov dword [rbx + 44], 2
        // BS_VolID = 0x12345678
        mov dword [rbx + 67], 0x12345678
        // BS_VolLab = "RUBY_ESP   " at +71
        mov byte [rbx + 71], 'R'
        mov byte [rbx + 72], 'U'
        mov byte [rbx + 73], 'B'
        mov byte [rbx + 74], 'Y'
        mov byte [rbx + 75], '_'
        mov byte [rbx + 76], 'E'
        mov byte [rbx + 77], 'S'
        mov byte [rbx + 78], 'P'
        mov byte [rbx + 79], ' '
        mov byte [rbx + 80], ' '
        mov byte [rbx + 81], ' '
        // BS_FilSysType = "FAT32   " at +82
        mov byte [rbx + 82], 'F'
        mov byte [rbx + 83], 'A'
        mov byte [rbx + 84], 'T'
        mov byte [rbx + 85], '3'
        mov byte [rbx + 86], '2'
        mov byte [rbx + 87], ' '
        mov byte [rbx + 88], ' '
        mov byte [rbx + 89], ' '
        // Boot signature 0x55 0xAA at +510
        mov byte [rbx + 510], 0x55
        mov byte [rbx + 511], 0xAA

        // Initialize FAT1 (sector 32) and FAT2 (sector 40):
        // FAT[0] = 0x0FFFFFF8, FAT[1] = 0x0FFFFFFF, FAT[2] (root) = 0x0FFFFFFF
        lea rax, [rip + ram_disk + RESERVED_SECS * SECTOR_BYTES]
        mov dword [rax + 0], 0x0FFFFFF8
        mov dword [rax + 4], 0x0FFFFFFF
        mov dword [rax + 8], 0x0FFFFFFF

        lea rax, [rip + ram_disk + (RESERVED_SECS + FAT_SIZE_SECS) * SECTOR_BYTES]
        mov dword [rax + 0], 0x0FFFFFF8
        mov dword [rax + 4], 0x0FFFFFFF
        mov dword [rax + 8], 0x0FFFFFFF

        pop rbx
        ret

    // Helper: dispatch OSP v1 request currently in req_buf (edi = request_bytes, esi = session_rights)
    // Returns reply status in eax.
    dispatch_osp:
        lea rbx, [rip + disp_ctx]
        mov dword [rbx + fat32.DispatchContext.session_rights], esi
        mov dword [rbx + fat32.DispatchContext.unmount_flag], 0
        lea rax, [rip + req_buf]
        mov qword [rbx + fat32.DispatchContext.request_buffer], rax
        mov dword [rbx + fat32.DispatchContext.request_bytes], edi
        mov dword [rbx + fat32.DispatchContext.reply_capacity], 4096
        lea rax, [rip + rep_buf]
        mov qword [rbx + fat32.DispatchContext.reply_buffer], rax
        mov dword [rbx + fat32.DispatchContext.out_reply_bytes], 0

        lea rdi, [rip + vol]
        lea rsi, [rip + disp_ctx]
        call fat32.fat32_handle_request
        lea rbx, [rip + rep_buf]
        mov eax, dword [rbx + protocol.MessageHeader.status]
        ret

_start:
    and rsp, -16

    // Wire up mock StorageBackend
    lea rdi, [rip + backend]
    mov esi, storage_io.StorageBackend.SIZE
    call crypto.zero_bytes
    lea rbx, [rip + backend]
    lea rax, [rip + ram_read_blocks]
    mov qword [rbx + storage_io.StorageBackend.read_blocks_fn], rax
    lea rax, [rip + ram_write_blocks]
    mov qword [rbx + storage_io.StorageBackend.write_blocks_fn], rax
    lea rax, [rip + ram_flush_media]
    mov qword [rbx + storage_io.StorageBackend.flush_media_fn], rax

    // ========================================================================
    // Test 1: Valid FAT32 mount, exact free cluster scan, label & GET_VOLUME_INFO
    // ========================================================================
.t1:
    call format_valid_fat32_disk
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512                    // hw_block_bytes
    mov rcx, DISK_BYTES             // partition_bytes
    xor r8d, r8d                    // read_only = 0
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_OK
    jne .t1_fail

    lea rbx, [rip + vol]
    cmp dword [rbx + fat32.Fat32Volume.bytes_per_sector], 512
    jne .t1_fail
    cmp dword [rbx + fat32.Fat32Volume.count_of_clusters], TOTAL_CLUSTERS
    jne .t1_fail
    cmp dword [rbx + fat32.Fat32Volume.free_clusters], TOTAL_CLUSTERS - 1
    jne .t1_fail
    cmp dword [rbx + fat32.Fat32Volume.volume_label_len], 8
    jne .t1_fail

    lea rdi, [rbx + fat32.Fat32Volume.volume_label]
    lea rsi, [rip + label_expected]
    mov edx, 8
    call crypto.compare_bytes
    test eax, eax
    jnz .t1_fail

    // OSP v1 GET_VOLUME_INFO (even if caller passes RIGHT_EXEC, active_rights must strip it!)
    lea rdi, [rip + req_buf]
    mov esi, protocol.MessageHeader.SIZE
    call crypto.zero_bytes
    lea rdi, [rip + req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 1
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_GET_VOLUME_INFO
    mov edi, protocol.MessageHeader.SIZE
    mov esi, fat32.DEFAULT_SHIM_RIGHTS_RW | shim_sdk.RIGHT_EXEC
    call dispatch_osp
    cmp eax, format.STATUS_OK
    jne .t1_fail

    lea rbx, [rip + rep_buf + protocol.MessageHeader.SIZE]
    cmp word [rbx + protocol.VolumeInfo.profile_tier], 1
    jne .t1_fail
    mov eax, dword [rbx + protocol.VolumeInfo.active_rights]
    test eax, shim_sdk.RIGHT_EXEC
    jnz .t1_fail
    cmp dword [rbx + protocol.VolumeInfo.format_name_bytes], 5
    jne .t1_fail
    lea rdi, [rbx + protocol.VolumeInfo.SIZE]
    lea rsi, [rip + fmt_fat32]
    mov edx, 5
    call crypto.compare_bytes
    test eax, eax
    jz .t2
.t1_fail:
    mov edi, '1'
    jmp fail_test

    // ========================================================================
    // Test 2: Nested subdir creation, case-insensitive open, LIST_DIRECTORY & READ_DIR_ENTRY_NAME
    // ========================================================================
.t2:
    // Create "Projects" subdir in root
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_DIRECTORY
    lea rcx, [rip + dir_projects]
    mov r8d, 8
    lea r9, [rip + out_id_dir]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t2_fail

    // Open "projects" (case-insensitive!) -> must return same object_id
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + dir_projects_lo]
    mov ecx, 8
    lea r8, [rip + out_id_1]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t2_fail
    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_dir]
    jne .t2_fail

    // Create "ReadMe.md" inside "Projects"
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_dir]
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + file_readme]
    mov r8d, 9
    lea r9, [rip + out_id_file]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t2_fail

    // Open "README.MD" (case-insensitive!) inside "Projects"
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_dir]
    lea rdx, [rip + file_readme_up]
    mov ecx, 9
    lea r8, [rip + out_id_1]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t2_fail
    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_file]
    jne .t2_fail

    // OSP v1 LIST_DIRECTORY on root -> must find 1 entry ("Projects")
    lea rdi, [rip + req_buf]
    mov esi, protocol.MessageHeader.SIZE + protocol.ListDirectoryRequest.SIZE
    call crypto.zero_bytes
    lea rdi, [rip + req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 2
    mov qword [rbx + protocol.MessageHeader.object_id], fat32.ROOT_OBJECT_ID
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_LIST_DIRECTORY
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.ListDirectoryRequest.SIZE
    mov edi, protocol.MessageHeader.SIZE + protocol.ListDirectoryRequest.SIZE
    mov esi, fat32.DEFAULT_SHIM_RIGHTS_RW
    call dispatch_osp
    cmp eax, format.STATUS_OK
    jne .t2_fail

    lea rbx, [rip + rep_buf]
    cmp dword [rbx + protocol.MessageHeader.auxiliary], 1
    jne .t2_fail
    // Check packed DirectoryListEntry name == "Projects"
    lea rbx, [rip + rep_buf + protocol.MessageHeader.SIZE + protocol.DirectoryCursor.SIZE]
    cmp qword [rbx + protocol.DirectoryListEntry.name_bytes], 8
    jne .t2_fail
    mov r12, qword [rbx + protocol.DirectoryListEntry.entry_cookie]
    lea rdi, [rbx + protocol.DirectoryListEntry.SIZE]
    lea rsi, [rip + dir_projects]
    mov edx, 8
    call crypto.compare_bytes
    test eax, eax
    jnz .t2_fail

    // OSP v1 READ_DIRECTORY_ENTRY_NAME using entry_cookie r12
    lea rdi, [rip + req_buf]
    mov esi, protocol.MessageHeader.SIZE + fat32.ReadDirectoryEntryNameRequest.SIZE
    call crypto.zero_bytes
    lea rdi, [rip + req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 3
    mov qword [rbx + protocol.MessageHeader.object_id], fat32.ROOT_OBJECT_ID
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_READ_DIRECTORY_ENTRY_NAME
    mov dword [rbx + protocol.MessageHeader.payload_bytes], fat32.ReadDirectoryEntryNameRequest.SIZE
    lea rbx, [rip + req_buf + protocol.MessageHeader.SIZE]
    mov qword [rbx + fat32.ReadDirectoryEntryNameRequest.entry_cookie], r12
    mov qword [rbx + fat32.ReadDirectoryEntryNameRequest.byte_offset], 0
    mov qword [rbx + fat32.ReadDirectoryEntryNameRequest.byte_count], 32
    mov edi, protocol.MessageHeader.SIZE + fat32.ReadDirectoryEntryNameRequest.SIZE
    mov esi, fat32.DEFAULT_SHIM_RIGHTS_RW
    call dispatch_osp
    cmp eax, format.STATUS_OK
    jne .t2_fail
    lea rbx, [rip + rep_buf]
    cmp dword [rbx + protocol.MessageHeader.payload_bytes], 8
    jne .t2_fail
    lea rdi, [rip + rep_buf + protocol.MessageHeader.SIZE]
    lea rsi, [rip + dir_projects]
    mov edx, 8
    call crypto.compare_bytes
    test eax, eax
    jz .t3
.t2_fail:
    mov edi, '2'
    jmp fail_test

    // ========================================================================
    // Test 3: LFN UTF-8 + Cross-Boundary UTF-16 Surrogate Pair Round-Trip
    // ========================================================================
.t3:
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + file_surrogate]
    mov r8d, FILE_SURROGATE_LEN
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t3_fail

    // Open it back by exact UTF-8 surrogate name
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + file_surrogate]
    mov ecx, FILE_SURROGATE_LEN
    lea r8, [rip + out_id_2]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t3_fail
    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_2]
    je .t4
.t3_fail:
    mov edi, '3'
    jmp fail_test

    // ========================================================================
    // Test 4: 0-Byte File object_id Stability Across Growth & Truncation
    // ========================================================================
.t4:
    // Create two 0-byte files -> must get distinct object_ids!
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + file_zero1]
    mov r8d, 13
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t4_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + file_zero2]
    mov r8d, 14
    lea r9, [rip + out_id_2]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t4_fail

    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_2]
    je .t4_fail

    // Record free_clusters before writing 1200 bytes (3 clusters)
    lea rbx, [rip + vol]
    mov eax, dword [rbx + fat32.Fat32Volume.free_clusters]
    mov dword [rip + saved_free], eax

    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    xor edx, edx
    lea rcx, [rip + write_pattern]
    mov r8d, 1200
    lea r9, [rip + out_count]
    call fat32.fat32_write_bytes
    cmp eax, format.STATUS_OK
    jne .t4_fail
    cmp qword [rip + out_count], 1200
    jne .t4_fail

    // Free clusters must have dropped by 3
    lea rbx, [rip + vol]
    mov eax, dword [rip + saved_free]
    sub eax, 3
    cmp dword [rbx + fat32.Fat32Volume.free_clusters], eax
    jne .t4_fail

    // Re-opening "zero_test.bin" must still return out_id_1!
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + file_zero1]
    mov ecx, 13
    lea r8, [rip + out_id_2]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t4_fail
    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_2]
    jne .t4_fail

    // Truncate back to 0 bytes -> free_clusters restored & object_id still stable!
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    xor edx, edx
    call fat32.fat32_set_file_size
    cmp eax, format.STATUS_OK
    jne .t4_fail

    lea rbx, [rip + vol]
    mov eax, dword [rip + saved_free]
    cmp dword [rbx + fat32.Fat32Volume.free_clusters], eax
    jne .t4_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + file_zero1]
    mov ecx, 13
    lea r8, [rip + out_id_2]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t4_fail
    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_2]
    je .t5
.t4_fail:
    mov edi, '4'
    jmp fail_test

    // ========================================================================
    // Test 5: Multi-Cluster Read/Write/Verify + 4 GiB - 1 Limit Rejection
    // ========================================================================
.t5:
    // Fill write_pattern[0..2000] with deterministic byte sequence
    lea rbx, [rip + write_pattern]
    xor ecx, ecx
.t5_fill:
    mov eax, ecx
    imul eax, eax, 37
    add eax, 13
    mov byte [rbx + rcx], al
    inc ecx
    cmp ecx, 2000
    jb .t5_fill

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + file_big]
    mov r8d, 17
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t5_fail

    // Write 2000 bytes (4 clusters)
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    xor edx, edx
    lea rcx, [rip + write_pattern]
    mov r8d, 2000
    lea r9, [rip + out_count]
    call fat32.fat32_write_bytes
    cmp eax, format.STATUS_OK
    jne .t5_fail
    cmp qword [rip + out_count], 2000
    jne .t5_fail

    // Read 1200 bytes starting at offset 500 (crossing 3 cluster boundaries)
    lea rdi, [rip + read_pattern]
    mov esi, 2048
    call crypto.zero_bytes

    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    mov edx, 500
    lea rcx, [rip + read_pattern]
    mov r8d, 1200
    lea r9, [rip + out_count]
    call fat32.fat32_read_bytes
    cmp eax, format.STATUS_OK
    jne .t5_fail
    cmp qword [rip + out_count], 1200
    jne .t5_fail

    lea rdi, [rip + read_pattern]
    lea rsi, [rip + write_pattern + 500]
    mov edx, 1200
    call crypto.compare_bytes
    test eax, eax
    jnz .t5_fail

    // Reject write exceeding 4 GiB - 1 (offset = 0xFFFFFFF0, len = 32)
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    mov rdx, 0x00000000FFFFFFF0
    lea rcx, [rip + write_pattern]
    mov r8d, 32
    lea r9, [rip + out_count]
    call fat32.fat32_write_bytes
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t5_fail

    // Reject SET_FILE_SIZE >= 4 GiB (0x100000000)
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    mov rdx, 0x0000000100000000
    call fat32.fat32_set_file_size
    cmp eax, format.STATUS_OUT_OF_RANGE
    je .t6
.t5_fail:
    mov edi, '5'
    jmp fail_test

    // ========================================================================
    // Test 6: 8.3 ~1..~4 Collision Avoidance + Hex-Hash Fallback
    // ========================================================================
.t6:
    // Create 6 files sharing the same 6-char prefix -> exercises ~1..~4 and hex-hash fallback!
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + col_name_1]
    mov r8d, 18
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t6_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + col_name_2]
    mov r8d, 18
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t6_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + col_name_3]
    mov r8d, 18
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t6_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + col_name_4]
    mov r8d, 18
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t6_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + col_name_5]
    mov r8d, 18
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t6_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + col_name_6]
    mov r8d, 18
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t6_fail

    // Verify 6th file opens cleanly
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + col_name_6]
    mov ecx, 18
    lea r8, [rip + out_id_2]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t6_fail
    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_2]
    je .t7
.t6_fail:
    mov edi, '6'
    jmp fail_test

    // ========================================================================
    // Test 7: Non-Empty Dir Delete Rejection, Rename & Cluster Reclamation
    // ========================================================================
.t7:
    // Deleting non-empty "Projects" must fail with STATUS_BUSY
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + dir_projects]
    mov ecx, 8
    call fat32.fat32_delete_child
    cmp eax, format.STATUS_BUSY
    jne .t7_fail

    // Rename "ReadMe.md" -> "Notes.txt" inside "Projects"
    lea rbx, [rip + rename_spec]
    mov rax, qword [rip + out_id_dir]
    mov qword [rbx + fat32.RenameSpec.src_parent_id], rax
    lea rcx, [rip + file_readme]
    mov qword [rbx + fat32.RenameSpec.src_name], rcx
    mov qword [rbx + fat32.RenameSpec.src_name_len], 9
    mov qword [rbx + fat32.RenameSpec.dst_parent_id], rax
    lea rcx, [rip + file_notes]
    mov qword [rbx + fat32.RenameSpec.dst_name], rcx
    mov qword [rbx + fat32.RenameSpec.dst_name_len], 9
    mov dword [rbx + fat32.RenameSpec.rename_flags], 0

    lea rdi, [rip + vol]
    lea rsi, [rip + rename_spec]
    call fat32.fat32_rename_child
    cmp eax, format.STATUS_OK
    jne .t7_fail

    // Old name must be NOT_FOUND
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_dir]
    lea rdx, [rip + file_readme]
    mov ecx, 9
    lea r8, [rip + out_id_1]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_NOT_FOUND
    jne .t7_fail

    // New name must open with original out_id_file!
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_dir]
    lea rdx, [rip + file_notes]
    mov ecx, 9
    lea r8, [rip + out_id_1]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t7_fail
    mov rax, qword [rip + out_id_1]
    cmp rax, qword [rip + out_id_file]
    jne .t7_fail

    // Delete "Notes.txt", then delete empty "Projects" -> free_clusters increases by 1!
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_dir]
    lea rdx, [rip + file_notes]
    mov ecx, 9
    call fat32.fat32_delete_child
    cmp eax, format.STATUS_OK
    jne .t7_fail

    lea rbx, [rip + vol]
    mov eax, dword [rbx + fat32.Fat32Volume.free_clusters]
    mov dword [rip + saved_free], eax

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + dir_projects]
    mov ecx, 8
    call fat32.fat32_delete_child
    cmp eax, format.STATUS_OK
    jne .t7_fail

    lea rbx, [rip + vol]
    mov eax, dword [rip + saved_free]
    inc eax
    cmp dword [rbx + fat32.Fat32Volume.free_clusters], eax
    je .t8
.t7_fail:
    mov edi, '7'
    jmp fail_test

    // ========================================================================
    // Test 8: Hostile BPB Validation (Zero/Non-Pow2/Polyglot/OOB)
    // ========================================================================
.t8:
    // 8a: bytes_per_sector = 0
    call format_valid_fat32_disk
    mov word [rip + ram_disk + 11], 0
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8b: bytes_per_sector = 300
    call format_valid_fat32_disk
    mov word [rip + ram_disk + 11], 300
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8c: bytes_per_sector (512) < hw_block_bytes (4096)
    call format_valid_fat32_disk
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 4096
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8d: sectors_per_cluster = 0 and = 3
    call format_valid_fat32_disk
    mov byte [rip + ram_disk + 13], 0
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    call format_valid_fat32_disk
    mov byte [rip + ram_disk + 13], 3
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8e: num_fats = 0 and = 3
    call format_valid_fat32_disk
    mov byte [rip + ram_disk + 16], 0
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    call format_valid_fat32_disk
    mov byte [rip + ram_disk + 16], 3
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8f: fat_size_32 = 0
    call format_valid_fat32_disk
    mov dword [rip + ram_disk + 36], 0
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8g: root_cluster = 0, = 1, = 9999 (OOB)
    call format_valid_fat32_disk
    mov dword [rip + ram_disk + 44], 0
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    call format_valid_fat32_disk
    mov dword [rip + ram_disk + 44], 1
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    call format_valid_fat32_disk
    mov dword [rip + ram_disk + 44], 9999
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8h: Polyglot guard (root_entry_count != 0)
    call format_valid_fat32_disk
    mov word [rip + ram_disk + 17], 512
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t8_fail

    // 8i: total_sectors_32 * bps > partition_bytes
    call format_valid_fat32_disk
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES - 512       // partition smaller than BPB claims
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    je .t9
.t8_fail:
    mov edi, '8'
    jmp fail_test

    // ========================================================================
    // Test 9: Cyclic FAT Cluster Loop (Cycle-DoS Prevention)
    // ========================================================================
.t9:
    // 9a: Cyclic root directory (FAT[2] = 2 self-loop) -> mount must immediately reject!
    call format_valid_fat32_disk
    mov dword [rip + ram_disk + RESERVED_SECS * SECTOR_BYTES + 8], 2
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_CORRUPT
    jne .t9_fail

    // 9b: 2-node cycle in file cluster chain (cluster 3 -> 4 -> 3)
    call format_valid_fat32_disk
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_OK
    jne .t9_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + file_big]
    mov r8d, 17
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_OK
    jne .t9_fail

    // Write 1500 bytes (allocates clusters 3, 4, 5)
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    xor edx, edx
    lea rcx, [rip + write_pattern]
    mov r8d, 1500
    lea r9, [rip + out_count]
    call fat32.fat32_write_bytes
    cmp eax, format.STATUS_OK
    jne .t9_fail

    // Corrupt FAT[4] = 3 (creates 3 -> 4 -> 3 cycle!)
    mov dword [rip + ram_disk + RESERVED_SECS * SECTOR_BYTES + 16], 3

    // fat32_validate_chain(vol, 3) -> instant STATUS_CORRUPT!
    lea rdi, [rip + vol]
    mov esi, 3
    call fat32.fat32_validate_chain
    cmp eax, format.STATUS_CORRUPT
    jne .t9_fail

    // fat32_read_bytes across the cycle -> instant STATUS_CORRUPT!
    lea rdi, [rip + vol]
    mov rsi, qword [rip + out_id_1]
    xor edx, edx
    lea rcx, [rip + read_pattern]
    mov r8d, 1500
    lea r9, [rip + out_count]
    call fat32.fat32_read_bytes
    cmp eax, format.STATUS_CORRUPT
    je .t10
.t9_fail:
    mov edi, '9'
    jmp fail_test

    // ========================================================================
    // Test 10: Hostile LFN (Bad Checksum, Lone Surrogate), DOS Device Names & RIGHT_EXEC Denial
    // ========================================================================
.t10:
    call format_valid_fat32_disk
    // Inject synthetic hostile entries directly into root directory (sector 48):
    // Slot 0: LFN with BAD checksum (0xFF) for 8.3 "BADCHK  TXT" -> must ignore LFN and expose 8.3 "BADCHK.TXT"
    lea rbx, [rip + ram_disk + FIRST_DATA_SEC * SECTOR_BYTES]
    mov byte [rbx + 0], 0x41        // LDIR_Ord = 0x41 (last, seq 1)
    mov word [rbx + 1], 'X'
    mov word [rbx + 3], 0
    mov byte [rbx + 11], 0x0F       // ATTR_LFN
    mov byte [rbx + 12], 0
    mov byte [rbx + 13], 0xFF       // WRONG checksum!
    mov word [rbx + 26], 0

    // Slot 1: 8.3 entry "BADCHK  TXT"
    lea rbx, [rip + ram_disk + FIRST_DATA_SEC * SECTOR_BYTES + 32]
    mov byte [rbx + 0], 'B'
    mov byte [rbx + 1], 'A'
    mov byte [rbx + 2], 'D'
    mov byte [rbx + 3], 'C'
    mov byte [rbx + 4], 'H'
    mov byte [rbx + 5], 'K'
    mov byte [rbx + 6], ' '
    mov byte [rbx + 7], ' '
    mov byte [rbx + 8], 'T'
    mov byte [rbx + 9], 'X'
    mov byte [rbx + 10], 'T'
    mov byte [rbx + 11], 0x20       // ATTR_ARCHIVE

    // Slot 2: LFN with VALID checksum for "LONESUR TXT" containing a LONE HIGH SURROGATE 0xD83D!
    // Checksum of "LONESUR TXT" computed below:
    lea rbx, [rip + ram_disk + FIRST_DATA_SEC * SECTOR_BYTES + 96]
    mov byte [rbx + 0], 'L'
    mov byte [rbx + 1], 'O'
    mov byte [rbx + 2], 'N'
    mov byte [rbx + 3], 'E'
    mov byte [rbx + 4], 'S'
    mov byte [rbx + 5], 'U'
    mov byte [rbx + 6], 'R'
    mov byte [rbx + 7], ' '
    mov byte [rbx + 8], 'T'
    mov byte [rbx + 9], 'X'
    mov byte [rbx + 10], 'T'
    mov byte [rbx + 11], 0x20
    // Compute SFN checksum in al
    xor eax, eax
    xor ecx, ecx
.chk_loop:
    mov edx, eax
    and edx, 1
    shl edx, 7
    shr al, 1
    or al, dl
    add al, byte [rbx + rcx]
    inc ecx
    cmp ecx, 11
    jb .chk_loop

    lea rbx, [rip + ram_disk + FIRST_DATA_SEC * SECTOR_BYTES + 64]
    mov byte [rbx + 0], 0x41
    mov word [rbx + 1], 'A'
    mov word [rbx + 3], 0xD83D      // LONE HIGH SURROGATE!
    mov word [rbx + 5], 'B'
    mov word [rbx + 7], 0
    mov byte [rbx + 11], 0x0F
    mov byte [rbx + 12], 0
    mov byte [rbx + 13], al         // Exact valid checksum!
    mov word [rbx + 26], 0

    // Mount and verify:
    lea rdi, [rip + vol]
    lea rsi, [rip + backend]
    mov edx, 512
    mov rcx, DISK_BYTES
    xor r8d, r8d
    call fat32.fat32_mount_bpb
    cmp eax, format.STATUS_OK
    jne .t10_fail

    // "BADCHK.TXT" must be visible (bad-checksum LFN was ignored -> fell back to 8.3!)
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    lea rdx, [rip + sfn_fallback_name]
    mov ecx, 10
    lea r8, [rip + out_id_1]
    call fat32.fat32_open_child
    cmp eax, format.STATUS_OK
    jne .t10_fail

    // LIST_DIRECTORY on root must return ONLY 1 entry ("BADCHK.TXT") — lone-surrogate entry was rejected!
    lea rdi, [rip + req_buf]
    mov esi, protocol.MessageHeader.SIZE + protocol.ListDirectoryRequest.SIZE
    call crypto.zero_bytes
    lea rdi, [rip + req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 10
    mov qword [rbx + protocol.MessageHeader.object_id], fat32.ROOT_OBJECT_ID
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_LIST_DIRECTORY
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.ListDirectoryRequest.SIZE
    mov edi, protocol.MessageHeader.SIZE + protocol.ListDirectoryRequest.SIZE
    mov esi, fat32.DEFAULT_SHIM_RIGHTS_RW
    call dispatch_osp
    cmp eax, format.STATUS_OK
    jne .t10_fail
    lea rbx, [rip + rep_buf]
    cmp dword [rbx + protocol.MessageHeader.auxiliary], 1
    jne .t10_fail

    // DOS device names & trailing space/dot rejection
    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + dos_con]
    mov r8d, 3
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_INVALID
    jne .t10_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + dos_nul]
    mov r8d, 3
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_INVALID
    jne .t10_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + dos_con_ext]
    mov r8d, 7
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_INVALID
    jne .t10_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + dos_com1]
    mov r8d, 4
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_INVALID
    jne .t10_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + bad_trail_space]
    mov r8d, 6
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_INVALID
    jne .t10_fail

    lea rdi, [rip + vol]
    mov esi, fat32.ROOT_OBJECT_ID
    mov edx, protocol.OBJECT_KIND_FILE
    lea rcx, [rip + bad_trail_dot]
    mov r8d, 6
    lea r9, [rip + out_id_1]
    call fat32.fat32_create_object
    cmp eax, format.STATUS_INVALID
    jne .t10_fail

    // RIGHT_EXEC denial via OSP v1 OPERATION_OPEN_CHILD
    lea rdi, [rip + req_buf]
    mov esi, protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE + 16
    call crypto.zero_bytes
    lea rdi, [rip + req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 11
    mov qword [rbx + protocol.MessageHeader.object_id], fat32.ROOT_OBJECT_ID
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_OPEN_CHILD
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.OpenChildRequest.SIZE + 10
    lea rbx, [rip + req_buf + protocol.MessageHeader.SIZE]
    mov dword [rbx + protocol.OpenChildRequest.requested_rights], shim_sdk.RIGHT_READ | shim_sdk.RIGHT_EXEC
    mov qword [rbx + protocol.OpenChildRequest.name + protocol.NameSpan.byte_count], 10
    lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE]
    lea rsi, [rip + sfn_fallback_name]
    mov edx, 10
    call crypto.copy_bytes
    mov edi, protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE + 10
    mov esi, fat32.DEFAULT_SHIM_RIGHTS_RW
    call dispatch_osp
    cmp eax, format.STATUS_ACCESS_DENIED
    jne .t10_fail

    // RIGHT_EXEC denial via OSP v1 OPERATION_CREATE_OBJECT
    lea rdi, [rip + req_buf]
    mov esi, protocol.MessageHeader.SIZE + protocol.CreateObjectRequest.SIZE + 16
    call crypto.zero_bytes
    lea rdi, [rip + req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 12
    mov qword [rbx + protocol.MessageHeader.object_id], fat32.ROOT_OBJECT_ID
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_CREATE_OBJECT
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.CreateObjectRequest.SIZE + 9
    lea rbx, [rip + req_buf + protocol.MessageHeader.SIZE]
    mov word [rbx + protocol.CreateObjectRequest.kind], protocol.OBJECT_KIND_FILE
    mov dword [rbx + protocol.CreateObjectRequest.requested_rights], shim_sdk.RIGHT_WRITE | shim_sdk.RIGHT_EXEC
    mov qword [rbx + protocol.CreateObjectRequest.name + protocol.NameSpan.byte_count], 9
    lea rdi, [rip + req_buf + protocol.MessageHeader.SIZE + protocol.CreateObjectRequest.SIZE]
    lea rsi, [rip + file_notes]
    mov edx, 9
    call crypto.copy_bytes
    mov edi, protocol.MessageHeader.SIZE + protocol.CreateObjectRequest.SIZE + 9
    mov esi, fat32.DEFAULT_SHIM_RIGHTS_RW
    call dispatch_osp
    cmp eax, format.STATUS_ACCESS_DENIED
    jne .t10_fail

    // OSP v1 OPERATION_UNMOUNT -> STATUS_OK and unmount_flag == 1
    lea rdi, [rip + req_buf]
    mov esi, protocol.MessageHeader.SIZE
    call crypto.zero_bytes
    lea rdi, [rip + req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 13
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_UNMOUNT
    mov edi, protocol.MessageHeader.SIZE
    mov esi, fat32.DEFAULT_SHIM_RIGHTS_RW
    call dispatch_osp
    cmp eax, format.STATUS_OK
    jne .t10_fail
    lea rbx, [rip + disp_ctx]
    cmp dword [rbx + fat32.DispatchContext.unmount_flag], 1
    je .all_ok
.t10_fail:
    mov edi, 'A'
    jmp fail_test

.all_ok:
    mov eax, 1                      // sys_write
    mov edi, 1                      // stdout
    lea rsi, [rip + msg_pass]
    mov edx, MSG_PASS_LEN
    syscall
    mov eax, 60                     // sys_exit
    xor edi, edi
    syscall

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

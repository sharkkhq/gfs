// user/gfs/tests/protocol_client_host_test.asm — Native Linux x86_64 Host Test for user/gfs/protocol/client.hydro
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o build/gfs_protocol_client_host_test.o user/gfs/tests/protocol_client_host_test.asm
//        ld -o build/gfs_protocol_client_host_test build/gfs_protocol_client_host_test.o
// Run:   ./build/gfs_protocol_client_host_test

import "user/gfs/protocol/storage_protocol.asm" as proto
import "user/gfs/core/format.asm" as format
import "user/gfs/protocol/client.asm" as client

bits 64
export _start

region rodata, alloc, align=8
    // ---- Test Filenames & Paths ----
    str_normal_name:      byte "document.txt"
    STR_NORMAL_LEN        = 12
    str_fat_bad_pipe:     byte "report|2026\\a.txt"
    STR_FAT_BAD_PIPE_LEN  = 17
    str_fat_bad_slash:    byte "report\\2026.txt"
    STR_FAT_BAD_SLASH_LEN = 15
    str_fat_bad_colon:    byte "notes:draft?.txt"
    STR_FAT_BAD_COLON_LEN = 16
    str_dot:              byte "."
    str_dotdot:           byte ".."
    str_with_slash:       byte "dir/file.txt"
    STR_WITH_SLASH_LEN    = 12
    str_with_nul:         byte "foo", 0, "bar"
    STR_WITH_NUL_LEN      = 7

    str_nested_path:      byte "projects//ruby/./user///gfs/client.hydro/"
    STR_NESTED_PATH_LEN   = 41
    str_comp_projects:    byte "projects"
    str_comp_ruby:        byte "ruby"
    str_comp_user:        byte "user"
    str_comp_gfs:         byte "gfs"
    str_comp_client:      byte "client.hydro"

    str_dots_path:        byte "a/..hidden/.../file.txt"
    STR_DOTS_PATH_LEN     = 23
    str_comp_dot_hidden:  byte "..hidden"
    str_comp_triple_dot:  byte "..."
    str_comp_file_txt:    byte "file.txt"

    str_abs_path:         byte "/etc/passwd"
    STR_ABS_PATH_LEN      = 11
    str_bare_slash:       byte "/"
    str_escape_path:      byte "safe/dir/../secret"
    STR_ESCAPE_PATH_LEN   = 18
    str_nul_path:         byte "dir/bad", 0, "name"
    STR_NUL_PATH_LEN      = 12

    str_fmt_gfs:          byte "gfs"
    str_new_vex:          byte "icon.vex"
    str_old_txt:          byte "old.txt"
    str_alpha:            byte "alpha"
    str_beta_txt:         byte "beta.txt"
    str_alpha_beta:       byte "alphabeta.txt"
    str_list_entry_1:     byte "a.txt"
    str_list_entry_2:     byte "very_long_na"
    str_list_entry_3:     byte "sub"
    str_hello_gfs:        byte "hello gfs"

    // UUIDs for volume identity checks
    uuid_gfs_a:
        byte 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x47, 0x70
        byte 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf1
    uuid_gfs_b:
        byte 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x47, 0x70
        byte 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf2

    msg_pass:
        byte "[GFS PROTOCOL CLIENT HOST TEST] ALL 8 CHECKS PASSED (SAVE_STRATEGY, PREFLIGHT_COPY, PATH_WALKER, VOLUME_INFO, OPEN_CREATE_RENAME, LIST_DIRECTORY, TRANSFER_CLONE_SETINFO_TX, TIMESTAMP_GRANULARITY)\n"
    MSG_PASS_LEN = 196
    msg_fail:
        byte "[GFS PROTOCOL CLIENT HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 46
end

region bss, alloc, write, nobits, align=16
    vol_gfs_a:     reserve u8[proto.VolumeInfo.SIZE]
    vol_gfs_b:     reserve u8[proto.VolumeInfo.SIZE]
    vol_ext4:      reserve u8[proto.VolumeInfo.SIZE]
    vol_s3:        reserve u8[proto.VolumeInfo.SIZE]
    vol_fat32:     reserve u8[proto.VolumeInfo.SIZE]
    vol_iso9660:   reserve u8[proto.VolumeInfo.SIZE]

    long_name_buf: reserve u8[5000]
    deep_path_buf: reserve u8[608]

    path_walker:   reserve u8[client.PathWalker.SIZE]
    comp_span:     reserve u8[client.ByteSpan.SIZE]

    wire_buf:      reserve u8[4096]
    reply_buf:     reserve u8[512]
    list_buf:      reserve u8[256]

    parsed_hdr:    reserve u8[proto.MessageHeader.SIZE]
    parsed_span:   reserve u8[client.ByteSpan.SIZE]
    parsed_vol:    reserve u8[proto.VolumeInfo.SIZE]
    parsed_fmt:    reserve u8[client.ByteSpan.SIZE]
    parsed_obj:    reserve u8[proto.ObjectInfo.SIZE]
    parsed_txrep:  reserve u8[proto.TransferReply.SIZE]

    list_walker:   reserve u8[client.DirectoryListWalker.SIZE]
    parsed_entry:  reserve u8[client.ParsedListEntry.SIZE]

    open_params:   reserve u8[client.OpenChildParams.SIZE]
    create_params: reserve u8[client.CreateObjectParams.SIZE]
    rename_params: reserve u8[client.RenameChildParams.SIZE]
    list_params:   reserve u8[client.ListDirectoryParams.SIZE]
    xfer_params:   reserve u8[client.TransferParams.SIZE]
    clone_params:  reserve u8[client.CloneRangeParams.SIZE]
    set_params:    reserve u8[client.SetObjectInfoParams.SIZE]

    fail_ch:       reserve u8[4]
end

region text, alloc, exec, align=16

    fail_step:
        // rdi = ASCII step character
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

    // zero_buf(rdi = dst, rsi = count)
    zero_buf:
        xor ecx, ecx
    .zb_lp:
        cmp rcx, rsi
        jae .zb_done
        mov byte [rdi + rcx], 0
        add rcx, 1
        jmp .zb_lp
    .zb_done:
        ret

    // copy_buf(rdi = dst, rsi = src, rdx = count)
    copy_buf:
        xor ecx, ecx
    .cb_lp:
        cmp rcx, rdx
        jae .cb_done
        mov al, byte [rsi + rcx]
        mov byte [rdi + rcx], al
        add rcx, 1
        jmp .cb_lp
    .cb_done:
        ret

    // bytes_eq(rdi = left, rsi = right, rdx = count) -> eax (1 if equal, 0 if different)
    bytes_eq:
        xor ecx, ecx
    .eq_lp:
        cmp rcx, rdx
        jae .eq_yes
        mov al, byte [rdi + rcx]
        cmp al, byte [rsi + rcx]
        jne .eq_no
        add rcx, 1
        jmp .eq_lp
    .eq_yes:
        mov eax, 1
        ret
    .eq_no:
        xor eax, eax
        ret

    // init_volumes(): populate realistic VolumeInfo fixtures for GFS A/B, ext4, S3, FAT32, ISO9660
    init_volumes:
        // --- GFS A ---
        lea rdi, [rip + vol_gfs_a]
        mov esi, proto.VolumeInfo.SIZE
        call zero_buf
        lea rbx, [rip + vol_gfs_a]
        mov dword [rbx + proto.VolumeInfo.protocol_version], proto.PROTOCOL_VERSION
        mov word  [rbx + proto.VolumeInfo.profile_tier], 3
        mov word  [rbx + proto.VolumeInfo.case_policy], proto.CASE_SENSITIVE
        mov rax, proto.CAPABILITY_WRITABLE | proto.CAPABILITY_ATOMIC_RENAME | proto.CAPABILITY_ATOMIC_TRANSACTION | proto.CAPABILITY_DURABLE_FLUSH | proto.CAPABILITY_CLONE_RANGE | proto.CAPABILITY_SNAPSHOTS | proto.CAPABILITY_DATA_CHECKSUMS
        mov [rbx + proto.VolumeInfo.capabilities], rax
        mov rax, -1                 // u64::MAX
        mov [rbx + proto.VolumeInfo.max_file_bytes], rax
        mov [rbx + proto.VolumeInfo.max_name_bytes], rax
        mov rax, 0x1000000000
        mov [rbx + proto.VolumeInfo.total_bytes], rax
        mov rax, 0x0800000000
        mov [rbx + proto.VolumeInfo.free_bytes], rax
        mov qword [rbx + proto.VolumeInfo.timestamp_granularity_nanoseconds], 1
        mov qword [rbx + proto.VolumeInfo.forbidden_ascii_mask + 0], 0
        mov qword [rbx + proto.VolumeInfo.forbidden_ascii_mask + 8], 0
        lea rdi, [rbx + proto.VolumeInfo.volume_identifier]
        lea rsi, [rip + uuid_gfs_a]
        mov edx, 16
        call copy_buf
        mov dword [rbx + proto.VolumeInfo.preferred_block_bytes], 4096
        mov dword [rbx + proto.VolumeInfo.format_name_bytes], 3

        // --- GFS B (distinct volume UUID) ---
        lea rdi, [rip + vol_gfs_b]
        lea rsi, [rip + vol_gfs_a]
        mov edx, proto.VolumeInfo.SIZE
        call copy_buf
        lea rbx, [rip + vol_gfs_b]
        lea rdi, [rbx + proto.VolumeInfo.volume_identifier]
        lea rsi, [rip + uuid_gfs_b]
        mov edx, 16
        call copy_buf

        // --- ext4 ---
        lea rdi, [rip + vol_ext4]
        mov esi, proto.VolumeInfo.SIZE
        call zero_buf
        lea rbx, [rip + vol_ext4]
        mov dword [rbx + proto.VolumeInfo.protocol_version], proto.PROTOCOL_VERSION
        mov word  [rbx + proto.VolumeInfo.profile_tier], 2
        mov rax, proto.CAPABILITY_WRITABLE | proto.CAPABILITY_ATOMIC_RENAME | proto.CAPABILITY_DURABLE_FLUSH
        mov [rbx + proto.VolumeInfo.capabilities], rax
        mov rax, 0x100000000000     // 16 TiB
        mov [rbx + proto.VolumeInfo.max_file_bytes], rax
        mov qword [rbx + proto.VolumeInfo.max_name_bytes], 255
        mov qword [rbx + proto.VolumeInfo.timestamp_granularity_nanoseconds], 1

        // --- S3 ---
        lea rdi, [rip + vol_s3]
        mov esi, proto.VolumeInfo.SIZE
        call zero_buf
        lea rbx, [rip + vol_s3]
        mov dword [rbx + proto.VolumeInfo.protocol_version], proto.PROTOCOL_VERSION
        mov word  [rbx + proto.VolumeInfo.profile_tier], 1
        mov rax, proto.CAPABILITY_WRITABLE | proto.CAPABILITY_ATOMIC_OBJECT_REPLACE | proto.CAPABILITY_EVENTUAL_LISTING
        mov [rbx + proto.VolumeInfo.capabilities], rax
        mov rax, 0x50000000000      // 5 TiB
        mov [rbx + proto.VolumeInfo.max_file_bytes], rax
        mov qword [rbx + proto.VolumeInfo.max_name_bytes], 1024
        mov qword [rbx + proto.VolumeInfo.timestamp_granularity_nanoseconds], 1000000000

        // --- FAT32 ---
        lea rdi, [rip + vol_fat32]
        mov esi, proto.VolumeInfo.SIZE
        call zero_buf
        lea rbx, [rip + vol_fat32]
        mov dword [rbx + proto.VolumeInfo.protocol_version], proto.PROTOCOL_VERSION
        mov word  [rbx + proto.VolumeInfo.profile_tier], 1
        mov word  [rbx + proto.VolumeInfo.case_policy], proto.CASE_INSENSITIVE_PRESERVING
        mov qword [rbx + proto.VolumeInfo.capabilities], proto.CAPABILITY_WRITABLE
        mov rax, 0xFFFFFFFF         // 4 GiB - 1
        mov [rbx + proto.VolumeInfo.max_file_bytes], rax
        mov qword [rbx + proto.VolumeInfo.max_name_bytes], 255
        mov qword [rbx + proto.VolumeInfo.timestamp_granularity_nanoseconds], 2000000000
        // 128-bit forbidden ASCII mask:
        //   word[0] (0..63):  '"'(34), '*'(42), ':'(58), '<'(60), '>'(62), '?'(63)
        //   word[1] (64..127): '\'(92 -> bit 28), '|'(124 -> bit 60)
        mov rax, (1 << 34) | (1 << 42) | (1 << 58) | (1 << 60) | (1 << 62) | (1 << 63)
        mov [rbx + proto.VolumeInfo.forbidden_ascii_mask + 0], rax
        mov rax, (1 << (92 - 64)) | (1 << (124 - 64))
        mov [rbx + proto.VolumeInfo.forbidden_ascii_mask + 8], rax

        // --- ISO9660 (read-only) ---
        lea rdi, [rip + vol_iso9660]
        mov esi, proto.VolumeInfo.SIZE
        call zero_buf
        lea rbx, [rip + vol_iso9660]
        mov dword [rbx + proto.VolumeInfo.protocol_version], proto.PROTOCOL_VERSION
        mov word  [rbx + proto.VolumeInfo.profile_tier], 0
        mov qword [rbx + proto.VolumeInfo.capabilities], 0
        mov qword [rbx + proto.VolumeInfo.max_name_bytes], 255
        ret

_start:
    and rsp, -16
    call init_volumes

    // Populate 5,000-byte valid filename ('a'..'z' repeating)
    lea rbx, [rip + long_name_buf]
    xor ecx, ecx
.mk_long:
    cmp ecx, 5000
    jae .mk_deep
    mov eax, ecx
    and eax, 15
    add eax, 'a'
    mov byte [rbx + rcx], al
    add ecx, 1
    jmp .mk_long

    // Populate 300-level relative path: "d/d/d/.../d" (300 * 2 - 1 = 599 bytes)
.mk_deep:
    lea rbx, [rip + deep_path_buf]
    xor ecx, ecx
.mk_deep_lp:
    cmp ecx, 300
    jae .t1
    mov eax, ecx
    shl eax, 1
    mov byte [rbx + rax], 'd'
    cmp ecx, 299
    je .mk_deep_next
    mov byte [rbx + rax + 1], '/'
.mk_deep_next:
    add ecx, 1
    jmp .mk_deep_lp

// ============================================================================
// Test 1: Honest Save Strategy Selector (GFS, ext4, S3, FAT32, ISO9660, NULL)
// ============================================================================
.t1:
    // GFS with policy=0 -> ATOMIC_TRANSACTION
    lea rdi, [rip + vol_gfs_a]
    xor esi, esi
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_ATOMIC_TRANSACTION
    jne .t1_fail

    // GFS with all flags -> still ATOMIC_TRANSACTION
    lea rdi, [rip + vol_gfs_a]
    mov esi, client.SAVE_ALLOW_TEMP_RENAME | client.SAVE_ALLOW_IN_PLACE_FALLBACK
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_ATOMIC_TRANSACTION
    jne .t1_fail

    // ext4 with policy=0 -> UNSUPPORTED
    lea rdi, [rip + vol_ext4]
    xor esi, esi
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_UNSUPPORTED
    jne .t1_fail

    // ext4 with SAVE_ALLOW_TEMP_RENAME -> TEMP_RENAME
    lea rdi, [rip + vol_ext4]
    mov esi, client.SAVE_ALLOW_TEMP_RENAME
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_TEMP_RENAME
    jne .t1_fail

    // ext4 with only SAVE_ALLOW_IN_PLACE_FALLBACK -> IN_PLACE
    lea rdi, [rip + vol_ext4]
    mov esi, client.SAVE_ALLOW_IN_PLACE_FALLBACK
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_IN_PLACE
    jne .t1_fail

    // S3 with policy=0 -> ATOMIC_OBJECT_REPLACE
    lea rdi, [rip + vol_s3]
    xor esi, esi
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_ATOMIC_OBJECT_REPLACE
    jne .t1_fail

    // FAT32 with policy=0 -> UNSUPPORTED
    lea rdi, [rip + vol_fat32]
    xor esi, esi
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_UNSUPPORTED
    jne .t1_fail

    // FAT32 with SAVE_ALLOW_TEMP_RENAME -> UNSUPPORTED (never fakes atomic rename)
    lea rdi, [rip + vol_fat32]
    mov esi, client.SAVE_ALLOW_TEMP_RENAME
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_UNSUPPORTED
    jne .t1_fail

    // FAT32 with SAVE_ALLOW_IN_PLACE_FALLBACK -> IN_PLACE
    lea rdi, [rip + vol_fat32]
    mov esi, client.SAVE_ALLOW_IN_PLACE_FALLBACK
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_IN_PLACE
    jne .t1_fail

    // Read-only ISO9660 with all flags -> UNSUPPORTED
    lea rdi, [rip + vol_iso9660]
    mov esi, client.SAVE_ALLOW_TEMP_RENAME | client.SAVE_ALLOW_IN_PLACE_FALLBACK
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_UNSUPPORTED
    jne .t1_fail

    // NULL volume_info -> UNSUPPORTED
    xor edi, edi
    mov esi, client.SAVE_ALLOW_IN_PLACE_FALLBACK
    call client.select_save_strategy
    cmp eax, client.SAVE_STRATEGY_UNSUPPORTED
    je .t2
.t1_fail:
    mov edi, '1'
    jmp fail_step

// ============================================================================
// Test 2: Pre-Flight Copy Validator
// ============================================================================
.t2:
    // 5 GiB file onto FAT32 (max 4 GiB - 1) -> PREFLIGHT_EXCEEDS_MAX_FILE_SIZE
    lea rdi, [rip + vol_gfs_a]
    lea rsi, [rip + vol_fat32]
    mov rdx, 0x140000000            // 5 GiB
    lea rcx, [rip + str_normal_name]
    mov r8d, STR_NORMAL_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_EXCEEDS_MAX_FILE_SIZE
    jne .t2_fail

    // 4 GiB - 1 exact boundary onto FAT32 -> PREFLIGHT_OK
    lea rdi, [rip + vol_gfs_a]
    lea rsi, [rip + vol_fat32]
    mov rdx, 0xFFFFFFFF
    lea rcx, [rip + str_normal_name]
    mov r8d, STR_NORMAL_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_OK
    jne .t2_fail

    // "report|2026\a.txt" onto FAT32 -> caught by 128-bit forbidden_ascii_mask ('|' & '\')
    xor edi, edi
    lea rsi, [rip + vol_fat32]
    mov edx, 1024
    lea rcx, [rip + str_fat_bad_pipe]
    mov r8d, STR_FAT_BAD_PIPE_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_FORBIDDEN_CHARACTER
    jne .t2_fail

    // "report\2026.txt" (backslash in word[1]) onto FAT32 -> PREFLIGHT_FORBIDDEN_CHARACTER
    xor edi, edi
    lea rsi, [rip + vol_fat32]
    mov edx, 1024
    lea rcx, [rip + str_fat_bad_slash]
    mov r8d, STR_FAT_BAD_SLASH_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_FORBIDDEN_CHARACTER
    jne .t2_fail

    // "notes:draft?.txt" (colon & question mark in word[0]) onto FAT32 -> PREFLIGHT_FORBIDDEN_CHARACTER
    xor edi, edi
    lea rsi, [rip + vol_fat32]
    mov edx, 1024
    lea rcx, [rip + str_fat_bad_colon]
    mov r8d, STR_FAT_BAD_COLON_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_FORBIDDEN_CHARACTER
    jne .t2_fail

    // "report|2026\a.txt" onto GFS -> PREFLIGHT_OK (allowed on GFS!)
    xor edi, edi
    lea rsi, [rip + vol_gfs_a]
    mov edx, 1024
    lea rcx, [rip + str_fat_bad_pipe]
    mov r8d, STR_FAT_BAD_PIPE_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_OK
    jne .t2_fail

    // Same-volume GFS A -> GFS A -> PREFLIGHT_OK_CLONE_ELIGIBLE
    lea rdi, [rip + vol_gfs_a]
    lea rsi, [rip + vol_gfs_a]
    mov rdx, 0x200000000            // 8 GiB
    lea rcx, [rip + str_normal_name]
    mov r8d, STR_NORMAL_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_OK_CLONE_ELIGIBLE
    jne .t2_fail

    // Cross-volume GFS A -> GFS B -> PREFLIGHT_OK (different UUIDs)
    lea rdi, [rip + vol_gfs_a]
    lea rsi, [rip + vol_gfs_b]
    mov rdx, 0x200000000
    lea rcx, [rip + str_normal_name]
    mov r8d, STR_NORMAL_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_OK
    jne .t2_fail

    // 5,000-byte filename onto GFS (max_name_bytes = u64::MAX) -> PREFLIGHT_OK
    xor edi, edi
    lea rsi, [rip + vol_gfs_a]
    mov edx, 4096
    lea rcx, [rip + long_name_buf]
    mov r8d, 5000
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_OK
    jne .t2_fail

    // 5,000-byte filename onto ext4 (max_name_bytes = 255) -> PREFLIGHT_EXCEEDS_MAX_NAME_LENGTH
    xor edi, edi
    lea rsi, [rip + vol_ext4]
    mov edx, 4096
    lea rcx, [rip + long_name_buf]
    mov r8d, 5000
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_EXCEEDS_MAX_NAME_LENGTH
    jne .t2_fail

    // Read-only ISO9660 -> PREFLIGHT_READ_ONLY_VOLUME
    xor edi, edi
    lea rsi, [rip + vol_iso9660]
    mov edx, 64
    lea rcx, [rip + str_normal_name]
    mov r8d, STR_NORMAL_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_READ_ONLY_VOLUME
    jne .t2_fail

    // Invalid names: empty, ".", "..", "dir/file.txt", "foo\0bar" -> PREFLIGHT_INVALID_NAME
    xor edi, edi
    lea rsi, [rip + vol_gfs_a]
    mov edx, 64
    lea rcx, [rip + str_normal_name]
    xor r8d, r8d
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_INVALID_NAME
    jne .t2_fail

    xor edi, edi
    lea rsi, [rip + vol_gfs_a]
    mov edx, 64
    lea rcx, [rip + str_dot]
    mov r8d, 1
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_INVALID_NAME
    jne .t2_fail

    xor edi, edi
    lea rsi, [rip + vol_gfs_a]
    mov edx, 64
    lea rcx, [rip + str_dotdot]
    mov r8d, 2
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_INVALID_NAME
    jne .t2_fail

    xor edi, edi
    lea rsi, [rip + vol_gfs_a]
    mov edx, 64
    lea rcx, [rip + str_with_slash]
    mov r8d, STR_WITH_SLASH_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_INVALID_NAME
    jne .t2_fail

    xor edi, edi
    lea rsi, [rip + vol_gfs_a]
    mov edx, 64
    lea rcx, [rip + str_with_nul]
    mov r8d, STR_WITH_NUL_LEN
    call client.preflight_copy_check
    cmp eax, client.PREFLIGHT_INVALID_NAME
    je .t3
.t2_fail:
    mov edi, '2'
    jmp fail_step

// ============================================================================
// Test 3: Iterative Arbitrary-Depth Relative Path Splitter
// ============================================================================
.t3:
    // Walk "projects//ruby/./user///gfs/client.hydro/"
    lea rdi, [rip + path_walker]
    lea rsi, [rip + str_nested_path]
    mov edx, STR_NESTED_PATH_LEN
    call client.init_path_walker
    cmp eax, format.STATUS_OK
    jne .t3_fail

    // Component 1: "projects" (8)
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 8
    jne .t3_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_comp_projects]
    mov edx, 8
    call bytes_eq
    cmp eax, 1
    jne .t3_fail

    // Component 2: "ruby" (4)
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 4
    jne .t3_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_comp_ruby]
    mov edx, 4
    call bytes_eq
    cmp eax, 1
    jne .t3_fail

    // Component 3: "user" (4) — single "." skipped cleanly
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 4
    jne .t3_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_comp_user]
    mov edx, 4
    call bytes_eq
    cmp eax, 1
    jne .t3_fail

    // Component 4: "gfs" (3)
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 3
    jne .t3_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_comp_gfs]
    mov edx, 3
    call bytes_eq
    cmp eax, 1
    jne .t3_fail

    // Component 5: "client.hydro" (12)
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 12
    jne .t3_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_comp_client]
    mov edx, 12
    call bytes_eq
    cmp eax, 1
    jne .t3_fail

    // Done (trailing slash ignored)
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_DONE
    jne .t3_fail

    // Valid dot-prefixed names: "a/..hidden/.../file.txt"
    lea rdi, [rip + path_walker]
    lea rsi, [rip + str_dots_path]
    mov edx, STR_DOTS_PATH_LEN
    call client.init_path_walker
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component // "a"
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component // "..hidden"
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 8
    jne .t3_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_comp_dot_hidden]
    mov edx, 8
    call bytes_eq
    cmp eax, 1
    jne .t3_fail
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component // "..."
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 3
    jne .t3_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_comp_triple_dot]
    mov edx, 3
    call bytes_eq
    cmp eax, 1
    jne .t3_fail
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component // "file.txt"
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component // DONE
    cmp eax, client.PATH_WALK_DONE
    jne .t3_fail

    // Leading "/" rejection -> STATUS_ACCESS_DENIED
    lea rdi, [rip + path_walker]
    lea rsi, [rip + str_abs_path]
    mov edx, STR_ABS_PATH_LEN
    call client.init_path_walker
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, format.STATUS_ACCESS_DENIED
    jne .t3_fail

    // Bare "/" rejection -> STATUS_ACCESS_DENIED
    lea rdi, [rip + path_walker]
    lea rsi, [rip + str_bare_slash]
    mov edx, 1
    call client.init_path_walker
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, format.STATUS_ACCESS_DENIED
    jne .t3_fail

    // ".." traversal rejection -> "safe", "dir", then STATUS_ACCESS_DENIED
    lea rdi, [rip + path_walker]
    lea rsi, [rip + str_escape_path]
    mov edx, STR_ESCAPE_PATH_LEN
    call client.init_path_walker
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, format.STATUS_ACCESS_DENIED
    jne .t3_fail

    // Embedded NUL byte rejection -> "dir", then STATUS_INVALID
    lea rdi, [rip + path_walker]
    lea rsi, [rip + str_nul_path]
    mov edx, STR_NUL_PATH_LEN
    call client.init_path_walker
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, format.STATUS_INVALID
    jne .t3_fail

    // 300-level deep relative path (arbitrary depth, zero fixed path buffer)
    lea rdi, [rip + path_walker]
    lea rsi, [rip + deep_path_buf]
    mov edx, 599
    call client.init_path_walker
    xor r12d, r12d
.t3_deep_lp:
    lea rdi, [rip + path_walker]
    lea rsi, [rip + comp_span]
    call client.next_path_component
    cmp eax, client.PATH_WALK_DONE
    je .t3_deep_done
    cmp eax, client.PATH_WALK_COMPONENT
    jne .t3_fail
    lea rbx, [rip + comp_span]
    cmp qword [rbx + client.ByteSpan.byte_count], 1
    jne .t3_fail
    mov rsi, [rbx + client.ByteSpan.data]
    cmp byte [rsi], 'd'
    jne .t3_fail
    add r12d, 1
    jmp .t3_deep_lp
.t3_deep_done:
    cmp r12d, 300
    je .t4
.t3_fail:
    mov edi, '3'
    jmp fail_step

// ============================================================================
// Test 4: VolumeInfo Request Build + Reply Parse (including trailing format_name)
// ============================================================================
.t4:
    mov rdi, 0x1001
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_volume_info_request
    cmp eax, format.STATUS_OK
    jne .t4_fail
    cmp rdx, proto.MessageHeader.SIZE
    jne .t4_fail

    // Verify wire request header fields
    lea rbx, [rip + wire_buf]
    mov rdi, rbx
    call proto.check_protocol_magic
    cmp eax, 1
    jne .t4_fail
    cmp qword [rbx + proto.MessageHeader.request_id], 0x1001
    jne .t4_fail
    cmp word [rbx + proto.MessageHeader.operation], proto.OPERATION_GET_VOLUME_INFO
    jne .t4_fail
    cmp dword [rbx + proto.MessageHeader.payload_bytes], 0
    jne .t4_fail

    // Bounds check: capacity 47 must fail with STATUS_OUT_OF_RANGE
    mov rdi, 0x1001
    lea rsi, [rip + wire_buf]
    mov edx, 47
    call client.build_volume_info_request
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t4_fail

    // Build simulated VolumeInfo reply: 48B header + 112B VolumeInfo + 3B "gfs" = 163 bytes
    lea rdi, [rip + reply_buf]
    mov esi, 512
    call zero_buf
    lea rbx, [rip + reply_buf]
    mov rdi, rbx
    call proto.write_protocol_magic
    mov qword [rbx + proto.MessageHeader.request_id], 0x1001
    mov word  [rbx + proto.MessageHeader.operation], proto.OPERATION_GET_VOLUME_INFO
    mov word  [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_REPLY | proto.MESSAGE_FLAG_INLINE_DATA
    mov dword [rbx + proto.MessageHeader.status], format.STATUS_OK
    mov dword [rbx + proto.MessageHeader.payload_bytes], 115

    lea rdi, [rbx + 48]
    lea rsi, [rip + vol_gfs_a]
    mov edx, proto.VolumeInfo.SIZE
    call copy_buf
    lea rdi, [rbx + 48 + proto.VolumeInfo.SIZE]
    lea rsi, [rip + str_fmt_gfs]
    mov edx, 3
    call copy_buf

    // Parse VolumeInfo reply
    lea rdi, [rip + reply_buf]
    mov esi, 163
    mov rdx, 0x1001
    lea rcx, [rip + parsed_vol]
    lea r8,  [rip + parsed_fmt]
    call client.parse_volume_info_reply
    cmp eax, format.STATUS_OK
    jne .t4_fail

    lea rbx, [rip + parsed_vol]
    cmp word [rbx + proto.VolumeInfo.profile_tier], 3
    jne .t4_fail
    cmp qword [rbx + proto.VolumeInfo.timestamp_granularity_nanoseconds], 1
    jne .t4_fail
    cmp dword [rbx + proto.VolumeInfo.format_name_bytes], 3
    jne .t4_fail

    lea rbx, [rip + parsed_fmt]
    cmp qword [rbx + client.ByteSpan.byte_count], 3
    jne .t4_fail
    mov rdi, [rbx + client.ByteSpan.data]
    lea rsi, [rip + str_fmt_gfs]
    mov edx, 3
    call bytes_eq
    cmp eax, 1
    jne .t4_fail

    // Negative: wrong request_id -> STATUS_INVALID
    lea rdi, [rip + reply_buf]
    mov esi, 163
    mov rdx, 0x9999
    lea rcx, [rip + parsed_vol]
    lea r8,  [rip + parsed_fmt]
    call client.parse_volume_info_reply
    cmp eax, format.STATUS_INVALID
    jne .t4_fail

    // Negative: truncated trailing format_name (162 < 163) -> STATUS_INVALID
    lea rdi, [rip + reply_buf]
    mov esi, 162
    mov rdx, 0x1001
    lea rcx, [rip + parsed_vol]
    lea r8,  [rip + parsed_fmt]
    call client.parse_volume_info_reply
    cmp eax, format.STATUS_INVALID
    jne .t4_fail

    // Negative: server error status surfaced cleanly
    lea rbx, [rip + reply_buf]
    mov dword [rbx + proto.MessageHeader.status], format.STATUS_UNSUPPORTED
    lea rdi, [rip + reply_buf]
    mov esi, 163
    mov rdx, 0x1001
    lea rcx, [rip + parsed_vol]
    lea r8,  [rip + parsed_fmt]
    call client.parse_volume_info_reply
    cmp eax, format.STATUS_UNSUPPORTED
    je .t5
.t4_fail:
    mov edi, '4'
    jmp fail_step

// ============================================================================
// Test 5: OpenChildRequest (Inline AND Slab Mode), CreateObjectRequest, RenameChildRequest
// ============================================================================
.t5:
    // --- 5a. OpenChildRequest: automatic INLINE mode ("document.txt", 12B <= 3808) ---
    lea rdi, [rip + open_params]
    mov esi, client.OpenChildParams.SIZE
    call zero_buf
    lea rbx, [rip + open_params]
    mov qword [rbx + client.OpenChildParams.request_id], 0x2001
    mov qword [rbx + client.OpenChildParams.parent_object_id], 42
    mov qword [rbx + client.OpenChildParams.transaction_id], 0
    mov dword [rbx + client.OpenChildParams.requested_rights], 0x0F
    mov dword [rbx + client.OpenChildParams.open_flags], 0x01
    lea rax, [rip + str_normal_name]
    mov [rbx + client.OpenChildParams.name + client.NameInput.inline_data], rax
    mov qword [rbx + client.OpenChildParams.name + client.NameInput.byte_count], STR_NORMAL_LEN
    mov qword [rbx + client.OpenChildParams.name + client.NameInput.slab_offset], 0x4000
    mov dword [rbx + client.OpenChildParams.name + client.NameInput.slab_id], 7
    mov dword [rbx + client.OpenChildParams.name + client.NameInput.max_inline_bytes], 0

    lea rdi, [rip + open_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_open_child_request
    cmp eax, format.STATUS_OK
    jne .t5_fail
    cmp rdx, 92                     // 48 + 32 + 12
    jne .t5_fail

    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.operation], proto.OPERATION_OPEN_CHILD
    jne .t5_fail
    cmp word [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_INLINE_DATA
    jne .t5_fail
    cmp dword [rbx + proto.MessageHeader.payload_bytes], 44
    jne .t5_fail
    cmp dword [rbx + 48 + proto.OpenChildRequest.name + proto.NameSpan.slab_id], 0
    jne .t5_fail
    cmp qword [rbx + 48 + proto.OpenChildRequest.name + proto.NameSpan.slab_offset], 0
    jne .t5_fail
    cmp qword [rbx + 48 + proto.OpenChildRequest.name + proto.NameSpan.byte_count], STR_NORMAL_LEN
    jne .t5_fail
    lea rdi, [rbx + 80]
    lea rsi, [rip + str_normal_name]
    mov edx, STR_NORMAL_LEN
    call bytes_eq
    cmp eax, 1
    jne .t5_fail

    // --- 5b. OpenChildRequest: automatic SLAB mode (5,000B > 3808, >4 GiB slab_offset!) ---
    lea rbx, [rip + open_params]
    mov qword [rbx + client.OpenChildParams.request_id], 0x2002
    lea rax, [rip + long_name_buf]
    mov [rbx + client.OpenChildParams.name + client.NameInput.inline_data], rax
    mov qword [rbx + client.OpenChildParams.name + client.NameInput.byte_count], 5000
    mov rax, 0x0000000100002000     // >4 GiB slab offset
    mov [rbx + client.OpenChildParams.name + client.NameInput.slab_offset], rax
    mov dword [rbx + client.OpenChildParams.name + client.NameInput.slab_id], 7
    mov dword [rbx + client.OpenChildParams.name + client.NameInput.max_inline_bytes], 0

    lea rdi, [rip + open_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_open_child_request
    cmp eax, format.STATUS_OK
    jne .t5_fail
    cmp rdx, 80                     // 48 + 32 (zero inline tail!)
    jne .t5_fail

    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_SLAB_DATA
    jne .t5_fail
    cmp dword [rbx + proto.MessageHeader.payload_bytes], 32
    jne .t5_fail
    cmp dword [rbx + 48 + proto.OpenChildRequest.name + proto.NameSpan.slab_id], 7
    jne .t5_fail
    mov rax, 0x0000000100002000
    cmp [rbx + 48 + proto.OpenChildRequest.name + proto.NameSpan.slab_offset], rax
    jne .t5_fail
    cmp qword [rbx + 48 + proto.OpenChildRequest.name + proto.NameSpan.byte_count], 5000
    jne .t5_fail

    // --- 5c. OpenChildRequest: >max_inline with slab_id == 0 -> STATUS_OUT_OF_RANGE ---
    lea rbx, [rip + open_params]
    mov dword [rbx + client.OpenChildParams.name + client.NameInput.slab_id], 0
    lea rdi, [rip + open_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_open_child_request
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t5_fail

    // --- 5d. CreateObjectRequest (inside transaction_id = 99) ---
    lea rdi, [rip + create_params]
    mov esi, client.CreateObjectParams.SIZE
    call zero_buf
    lea rbx, [rip + create_params]
    mov qword [rbx + client.CreateObjectParams.request_id], 0x2003
    mov qword [rbx + client.CreateObjectParams.parent_object_id], 1
    mov qword [rbx + client.CreateObjectParams.transaction_id], 99
    mov word  [rbx + client.CreateObjectParams.kind], proto.OBJECT_KIND_FILE
    mov word  [rbx + client.CreateObjectParams.create_flags], 1
    mov dword [rbx + client.CreateObjectParams.requested_rights], 0x3F
    lea rax, [rip + str_new_vex]
    mov [rbx + client.CreateObjectParams.name + client.NameInput.inline_data], rax
    mov qword [rbx + client.CreateObjectParams.name + client.NameInput.byte_count], 8

    lea rdi, [rip + create_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_create_object_request
    cmp eax, format.STATUS_OK
    jne .t5_fail
    cmp rdx, 88                     // 48 + 32 + 8
    jne .t5_fail
    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.operation], proto.OPERATION_CREATE_OBJECT
    jne .t5_fail
    cmp qword [rbx + proto.MessageHeader.transaction_id], 99
    jne .t5_fail
    cmp word [rbx + 48 + proto.CreateObjectRequest.kind], proto.OBJECT_KIND_FILE
    jne .t5_fail
    lea rdi, [rbx + 80]
    lea rsi, [rip + str_new_vex]
    mov edx, 8
    call bytes_eq
    cmp eax, 1
    jne .t5_fail

    // --- 5e. RenameChildRequest: mixed inline source ("old.txt") + slab destination (6,000B) ---
    lea rdi, [rip + rename_params]
    mov esi, client.RenameChildParams.SIZE
    call zero_buf
    lea rbx, [rip + rename_params]
    mov qword [rbx + client.RenameChildParams.request_id], 0x2004
    mov qword [rbx + client.RenameChildParams.source_directory_id], 10
    mov qword [rbx + client.RenameChildParams.destination_directory_id], 20
    mov qword [rbx + client.RenameChildParams.transaction_id], 99
    mov dword [rbx + client.RenameChildParams.rename_flags], 1
    lea rax, [rip + str_old_txt]
    mov [rbx + client.RenameChildParams.source_name + client.NameInput.inline_data], rax
    mov qword [rbx + client.RenameChildParams.source_name + client.NameInput.byte_count], 7
    mov qword [rbx + client.RenameChildParams.destination_name + client.NameInput.byte_count], 6000
    mov qword [rbx + client.RenameChildParams.destination_name + client.NameInput.slab_offset], 4096
    mov dword [rbx + client.RenameChildParams.destination_name + client.NameInput.slab_id], 3

    lea rdi, [rip + rename_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_rename_child_request
    cmp eax, format.STATUS_OK
    jne .t5_fail
    cmp rdx, 119                    // 48 + 64 + 7
    jne .t5_fail
    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_INLINE_DATA | proto.MESSAGE_FLAG_SLAB_DATA
    jne .t5_fail
    cmp qword [rbx + 48 + proto.RenameChildRequest.destination_directory_id], 20
    jne .t5_fail
    cmp dword [rbx + 48 + proto.RenameChildRequest.source_name + proto.NameSpan.slab_id], 0
    jne .t5_fail
    cmp dword [rbx + 48 + proto.RenameChildRequest.destination_name + proto.NameSpan.slab_id], 3
    jne .t5_fail
    cmp qword [rbx + 48 + proto.RenameChildRequest.destination_name + proto.NameSpan.byte_count], 6000
    jne .t5_fail

    // --- 5f. RenameChildRequest: both inline ("alpha" + "beta.txt") ---
    lea rbx, [rip + rename_params]
    lea rax, [rip + str_alpha]
    mov [rbx + client.RenameChildParams.source_name + client.NameInput.inline_data], rax
    mov qword [rbx + client.RenameChildParams.source_name + client.NameInput.byte_count], 5
    lea rax, [rip + str_beta_txt]
    mov [rbx + client.RenameChildParams.destination_name + client.NameInput.inline_data], rax
    mov qword [rbx + client.RenameChildParams.destination_name + client.NameInput.byte_count], 8
    mov dword [rbx + client.RenameChildParams.destination_name + client.NameInput.slab_id], 0

    lea rdi, [rip + rename_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_rename_child_request
    cmp eax, format.STATUS_OK
    jne .t5_fail
    cmp rdx, 125                    // 48 + 64 + 5 + 8
    jne .t5_fail
    lea rbx, [rip + wire_buf]
    cmp qword [rbx + 48 + proto.RenameChildRequest.source_name + proto.NameSpan.slab_offset], 0
    jne .t5_fail
    cmp qword [rbx + 48 + proto.RenameChildRequest.destination_name + proto.NameSpan.slab_offset], 5
    jne .t5_fail
    lea rdi, [rbx + 112]
    lea rsi, [rip + str_alpha_beta]
    mov edx, 13
    call bytes_eq
    cmp eax, 1
    je .t6
.t5_fail:
    mov edi, '5'
    jmp fail_step

// ============================================================================
// Test 6: ListDirectoryRequest + Packed 8-Byte-Aligned DirectoryListEntry Parser
// ============================================================================
.t6:
    lea rdi, [rip + list_params]
    mov esi, client.ListDirectoryParams.SIZE
    call zero_buf
    lea rbx, [rip + list_params]
    mov qword [rbx + client.ListDirectoryParams.request_id], 0x3001
    mov qword [rbx + client.ListDirectoryParams.directory_object_id], 1
    mov rax, 0x1122334455667788
    mov [rbx + client.ListDirectoryParams.cursor + proto.DirectoryCursor.primary], rax
    mov qword [rbx + client.ListDirectoryParams.cursor + proto.DirectoryCursor.secondary], 2
    mov dword [rbx + client.ListDirectoryParams.output_slab + proto.NameSpan.slab_id], 5
    mov qword [rbx + client.ListDirectoryParams.output_slab + proto.NameSpan.slab_offset], 8192
    mov qword [rbx + client.ListDirectoryParams.output_slab + proto.NameSpan.byte_count], 65536

    lea rdi, [rip + list_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_list_directory_request
    cmp eax, format.STATUS_OK
    jne .t6_fail
    cmp rdx, 88                     // 48 + 40
    jne .t6_fail
    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.operation], proto.OPERATION_LIST_DIRECTORY
    jne .t6_fail
    cmp word [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_SLAB_DATA
    jne .t6_fail
    mov rax, 0x1122334455667788
    cmp [rbx + 48 + proto.ListDirectoryRequest.cursor + proto.DirectoryCursor.primary], rax
    jne .t6_fail
    cmp dword [rbx + 48 + proto.ListDirectoryRequest.output_slab + proto.NameSpan.slab_id], 5
    jne .t6_fail

    // Construct packed 8-byte-aligned directory listing buffer (total = 40 + 48 + 40 = 128 bytes):
    //   Entry 1 @ +0:  32B header + "a.txt" (5B -> 8B padded) = 40B
    //   Entry 2 @ +40: 32B header + "very_long_na" (12B -> 16B padded, TRUNCATED from 5000B) = 48B
    //   Entry 3 @ +88: 32B header + "sub" (3B -> 8B padded) = 40B
    lea rdi, [rip + list_buf]
    mov esi, 256
    call zero_buf

    // Entry 1 @ +0
    lea rbx, [rip + list_buf]
    mov qword [rbx + proto.DirectoryListEntry.object_id], 101
    mov qword [rbx + proto.DirectoryListEntry.entry_cookie], 1
    mov qword [rbx + proto.DirectoryListEntry.name_bytes], 5
    mov dword [rbx + proto.DirectoryListEntry.inline_name_bytes], 5
    mov word  [rbx + proto.DirectoryListEntry.kind], proto.OBJECT_KIND_FILE
    mov word  [rbx + proto.DirectoryListEntry.flags], 0
    lea rdi, [rbx + 32]
    lea rsi, [rip + str_list_entry_1]
    mov edx, 5
    call copy_buf

    // Entry 2 @ +40 (TRUNCATED)
    lea rbx, [rip + list_buf + 40]
    mov qword [rbx + proto.DirectoryListEntry.object_id], 102
    mov rax, 0xCAFEBABE12345678
    mov [rbx + proto.DirectoryListEntry.entry_cookie], rax
    mov qword [rbx + proto.DirectoryListEntry.name_bytes], 5000
    mov dword [rbx + proto.DirectoryListEntry.inline_name_bytes], 12
    mov word  [rbx + proto.DirectoryListEntry.kind], proto.OBJECT_KIND_FILE
    mov word  [rbx + proto.DirectoryListEntry.flags], proto.LIST_ENTRY_FLAG_NAME_TRUNCATED
    lea rdi, [rbx + 32]
    lea rsi, [rip + str_list_entry_2]
    mov edx, 12
    call copy_buf

    // Entry 3 @ +88
    lea rbx, [rip + list_buf + 88]
    mov qword [rbx + proto.DirectoryListEntry.object_id], 103
    mov qword [rbx + proto.DirectoryListEntry.entry_cookie], 3
    mov qword [rbx + proto.DirectoryListEntry.name_bytes], 3
    mov dword [rbx + proto.DirectoryListEntry.inline_name_bytes], 3
    mov word  [rbx + proto.DirectoryListEntry.kind], proto.OBJECT_KIND_DIRECTORY
    mov word  [rbx + proto.DirectoryListEntry.flags], 0
    lea rdi, [rbx + 32]
    lea rsi, [rip + str_list_entry_3]
    mov edx, 3
    call copy_buf

    // Walk all 3 entries
    lea rdi, [rip + list_walker]
    lea rsi, [rip + list_buf]
    mov edx, 128
    call client.init_directory_list_walker
    cmp eax, format.STATUS_OK
    jne .t6_fail

    // Entry 1
    lea rdi, [rip + list_walker]
    lea rsi, [rip + parsed_entry]
    call client.parse_next_list_entry
    cmp eax, client.LIST_WALK_ENTRY
    jne .t6_fail
    lea rbx, [rip + parsed_entry]
    cmp qword [rbx + client.ParsedListEntry.entry + proto.DirectoryListEntry.object_id], 101
    jne .t6_fail
    cmp dword [rbx + client.ParsedListEntry.name_truncated], 0
    jne .t6_fail
    cmp qword [rbx + client.ParsedListEntry.inline_name + client.ByteSpan.byte_count], 5
    jne .t6_fail
    mov rdi, [rbx + client.ParsedListEntry.inline_name + client.ByteSpan.data]
    lea rsi, [rip + str_list_entry_1]
    mov edx, 5
    call bytes_eq
    cmp eax, 1
    jne .t6_fail

    // Entry 2 (truncated!)
    lea rdi, [rip + list_walker]
    lea rsi, [rip + parsed_entry]
    call client.parse_next_list_entry
    cmp eax, client.LIST_WALK_ENTRY
    jne .t6_fail
    lea rbx, [rip + parsed_entry]
    cmp qword [rbx + client.ParsedListEntry.entry + proto.DirectoryListEntry.object_id], 102
    jne .t6_fail
    mov rax, 0xCAFEBABE12345678
    cmp [rbx + client.ParsedListEntry.entry + proto.DirectoryListEntry.entry_cookie], rax
    jne .t6_fail
    cmp qword [rbx + client.ParsedListEntry.entry + proto.DirectoryListEntry.name_bytes], 5000
    jne .t6_fail
    cmp dword [rbx + client.ParsedListEntry.name_truncated], 1
    jne .t6_fail
    cmp qword [rbx + client.ParsedListEntry.inline_name + client.ByteSpan.byte_count], 12
    jne .t6_fail
    mov rdi, [rbx + client.ParsedListEntry.inline_name + client.ByteSpan.data]
    lea rsi, [rip + str_list_entry_2]
    mov edx, 12
    call bytes_eq
    cmp eax, 1
    jne .t6_fail

    // Entry 3
    lea rdi, [rip + list_walker]
    lea rsi, [rip + parsed_entry]
    call client.parse_next_list_entry
    cmp eax, client.LIST_WALK_ENTRY
    jne .t6_fail
    lea rbx, [rip + parsed_entry]
    cmp qword [rbx + client.ParsedListEntry.entry + proto.DirectoryListEntry.object_id], 103
    jne .t6_fail
    cmp word [rbx + client.ParsedListEntry.entry + proto.DirectoryListEntry.kind], proto.OBJECT_KIND_DIRECTORY
    jne .t6_fail
    cmp dword [rbx + client.ParsedListEntry.name_truncated], 0
    jne .t6_fail
    mov rdi, [rbx + client.ParsedListEntry.inline_name + client.ByteSpan.data]
    lea rsi, [rip + str_list_entry_3]
    mov edx, 3
    call bytes_eq
    cmp eax, 1
    jne .t6_fail

    // Done
    lea rdi, [rip + list_walker]
    lea rsi, [rip + parsed_entry]
    call client.parse_next_list_entry
    cmp eax, client.LIST_WALK_DONE
    jne .t6_fail

    // Negative: inconsistent entry (inline_name_bytes < name_bytes without TRUNCATED flag) -> STATUS_INVALID
    lea rbx, [rip + list_buf + 40]
    mov word [rbx + proto.DirectoryListEntry.flags], 0
    lea rdi, [rip + list_walker]
    lea rsi, [rip + list_buf + 40]
    mov edx, 48
    call client.init_directory_list_walker
    lea rdi, [rip + list_walker]
    lea rsi, [rip + parsed_entry]
    call client.parse_next_list_entry
    cmp eax, format.STATUS_INVALID
    je .t7
.t6_fail:
    mov edi, '6'
    jmp fail_step

// ============================================================================
// Test 7: TransferRequest/Reply, CloneRangeRequest, SetObjectInfoRequest,
//         ObjectInfo Reply, and Transaction Control (BEGIN / COMMIT / ABORT)
// ============================================================================
.t7:
    // --- 7a. Inline WRITE TransferRequest at >8 GiB 64-bit file offset ---
    lea rdi, [rip + xfer_params]
    mov esi, client.TransferParams.SIZE
    call zero_buf
    lea rbx, [rip + xfer_params]
    mov qword [rbx + client.TransferParams.request_id], 0x4001
    mov qword [rbx + client.TransferParams.object_id], 77
    mov qword [rbx + client.TransferParams.transaction_id], 55
    mov rax, 0x0000000200001000     // 8 GiB + 4 KiB
    mov [rbx + client.TransferParams.file_offset], rax
    mov qword [rbx + client.TransferParams.byte_count], 9
    lea rax, [rip + str_hello_gfs]
    mov [rbx + client.TransferParams.inline_write_data], rax
    mov dword [rbx + client.TransferParams.slab_id], 0
    mov word  [rbx + client.TransferParams.operation], proto.OPERATION_WRITE_BYTES
    mov word  [rbx + client.TransferParams.flags], proto.MESSAGE_FLAG_FORCE_MEDIA

    lea rdi, [rip + xfer_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_transfer_request
    cmp eax, format.STATUS_OK
    jne .t7_fail
    cmp rdx, 121                    // 48 + 64 + 9
    jne .t7_fail
    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.operation], proto.OPERATION_WRITE_BYTES
    jne .t7_fail
    cmp word [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_INLINE_DATA | proto.MESSAGE_FLAG_FORCE_MEDIA
    jne .t7_fail
    mov rax, 0x0000000200001000
    cmp [rbx + 48 + proto.TransferRequest.file_offset], rax
    jne .t7_fail
    lea rdi, [rbx + 112]
    lea rsi, [rip + str_hello_gfs]
    mov edx, 9
    call bytes_eq
    cmp eax, 1
    jne .t7_fail

    // --- 7b. Slab READ TransferRequest with 4 GiB 64-bit byte_count ---
    lea rbx, [rip + xfer_params]
    mov qword [rbx + client.TransferParams.request_id], 0x4002
    mov rax, 0x0000000100000000     // 4 GiB
    mov [rbx + client.TransferParams.byte_count], rax
    mov dword [rbx + client.TransferParams.slab_id], 11
    mov word  [rbx + client.TransferParams.operation], proto.OPERATION_READ_BYTES
    mov word  [rbx + client.TransferParams.flags], 0

    lea rdi, [rip + xfer_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_transfer_request
    cmp eax, format.STATUS_OK
    jne .t7_fail
    cmp rdx, 112                    // 48 + 64
    jne .t7_fail
    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_SLAB_DATA
    jne .t7_fail
    mov rax, 0x0000000100000000
    cmp [rbx + 48 + proto.TransferRequest.byte_count], rax
    jne .t7_fail

    // --- 7c. Parse TransferReply round-trip ---
    lea rdi, [rip + reply_buf]
    mov esi, 512
    call zero_buf
    lea rbx, [rip + reply_buf]
    mov rdi, rbx
    call proto.write_protocol_magic
    mov qword [rbx + proto.MessageHeader.request_id], 0x4001
    mov word  [rbx + proto.MessageHeader.operation], proto.OPERATION_WRITE_BYTES
    mov word  [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_REPLY
    mov dword [rbx + proto.MessageHeader.payload_bytes], proto.TransferReply.SIZE
    mov qword [rbx + 48 + proto.TransferReply.request_id], 0x4001
    mov qword [rbx + 48 + proto.TransferReply.bytes_transferred], 9
    mov rax, 0x0000000200001009
    mov [rbx + 48 + proto.TransferReply.updated_size], rax
    mov qword [rbx + 48 + proto.TransferReply.content_version], 17

    lea rdi, [rip + reply_buf]
    mov esi, 112
    mov rdx, 0x4001
    lea rcx, [rip + parsed_txrep]
    call client.parse_transfer_reply
    cmp eax, format.STATUS_OK
    jne .t7_fail
    lea rbx, [rip + parsed_txrep]
    cmp qword [rbx + proto.TransferReply.bytes_transferred], 9
    jne .t7_fail
    mov rax, 0x0000000200001009
    cmp [rbx + proto.TransferReply.updated_size], rax
    jne .t7_fail

    // --- 7d. CloneRangeRequest ---
    lea rdi, [rip + clone_params]
    mov esi, client.CloneRangeParams.SIZE
    call zero_buf
    lea rbx, [rip + clone_params]
    mov qword [rbx + client.CloneRangeParams.request_id], 0x4003
    mov qword [rbx + client.CloneRangeParams.target_object_id], 20
    mov qword [rbx + client.CloneRangeParams.transaction_id], 55
    mov qword [rbx + client.CloneRangeParams.source_object_id], 10
    mov qword [rbx + client.CloneRangeParams.source_file_offset], 4096
    mov qword [rbx + client.CloneRangeParams.target_file_offset], 8192
    mov rax, 0x0000000300000000     // 12 GiB zero-copy clone!
    mov [rbx + client.CloneRangeParams.byte_count], rax

    lea rdi, [rip + clone_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_clone_range_request
    cmp eax, format.STATUS_OK
    jne .t7_fail
    cmp rdx, 80                     // 48 + 32
    jne .t7_fail
    lea rbx, [rip + wire_buf]
    cmp word  [rbx + proto.MessageHeader.operation], proto.OPERATION_CLONE_RANGE
    jne .t7_fail
    cmp qword [rbx + proto.MessageHeader.object_id], 20
    jne .t7_fail
    cmp qword [rbx + 48 + proto.CloneRangeRequest.source_object_id], 10
    jne .t7_fail
    mov rax, 0x0000000300000000
    cmp [rbx + 48 + proto.CloneRangeRequest.byte_count], rax
    jne .t7_fail

    // --- 7e. SetObjectInfoRequest ---
    lea rdi, [rip + set_params]
    mov esi, client.SetObjectInfoParams.SIZE
    call zero_buf
    lea rbx, [rip + set_params]
    mov qword [rbx + client.SetObjectInfoParams.request_id], 0x4004
    mov qword [rbx + client.SetObjectInfoParams.object_id], 77
    mov qword [rbx + client.SetObjectInfoParams.transaction_id], 55
    mov qword [rbx + client.SetObjectInfoParams.info + proto.SetObjectInfoRequest.field_mask], client.SET_OBJECT_INFO_FIELD_MODIFIED | client.SET_OBJECT_INFO_FIELD_QUOTA
    mov rax, 1700000000000000000
    mov [rbx + client.SetObjectInfoParams.info + proto.SetObjectInfoRequest.modified_nanoseconds], rax
    mov rax, 0x0000000400000000     // 16 GiB subtree quota
    mov [rbx + client.SetObjectInfoParams.info + proto.SetObjectInfoRequest.subtree_quota_bytes], rax

    lea rdi, [rip + set_params]
    lea rsi, [rip + wire_buf]
    mov edx, 4096
    call client.build_set_object_info_request
    cmp eax, format.STATUS_OK
    jne .t7_fail
    cmp rdx, 96                     // 48 + 48
    jne .t7_fail
    lea rbx, [rip + wire_buf]
    cmp word  [rbx + proto.MessageHeader.operation], proto.OPERATION_SET_OBJECT_INFO
    jne .t7_fail
    mov rax, 1700000000000000000
    cmp [rbx + 48 + proto.SetObjectInfoRequest.modified_nanoseconds], rax
    jne .t7_fail

    // --- 7f. ObjectInfo Reply Parse ---
    lea rdi, [rip + reply_buf]
    mov esi, 512
    call zero_buf
    lea rbx, [rip + reply_buf]
    mov rdi, rbx
    call proto.write_protocol_magic
    mov qword [rbx + proto.MessageHeader.request_id], 0x4005
    mov word  [rbx + proto.MessageHeader.operation], proto.OPERATION_GET_OBJECT_INFO
    mov word  [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_REPLY
    mov dword [rbx + proto.MessageHeader.payload_bytes], proto.ObjectInfo.SIZE
    mov qword [rbx + 48 + proto.ObjectInfo.object_id], 77
    mov rax, 0x0000000200001009
    mov [rbx + 48 + proto.ObjectInfo.size_bytes], rax
    mov qword [rbx + 48 + proto.ObjectInfo.descendant_files], 1234
    mov word  [rbx + 48 + proto.ObjectInfo.kind], proto.OBJECT_KIND_FILE

    lea rdi, [rip + reply_buf]
    mov esi, 224                    // 48 + 176
    mov rdx, 0x4005
    lea rcx, [rip + parsed_obj]
    call client.parse_object_info_reply
    cmp eax, format.STATUS_OK
    jne .t7_fail
    lea rbx, [rip + parsed_obj]
    cmp qword [rbx + proto.ObjectInfo.object_id], 77
    jne .t7_fail
    cmp qword [rbx + proto.ObjectInfo.descendant_files], 1234
    jne .t7_fail
    cmp word [rbx + proto.ObjectInfo.kind], proto.OBJECT_KIND_FILE
    jne .t7_fail

    // --- 7g. Transaction Control (BEGIN / COMMIT / ABORT + negative validation) ---
    // BEGIN (tx_id = 0)
    mov rdi, 0x5001
    mov esi, proto.OPERATION_TRANSACTION_BEGIN
    xor edx, edx
    xor ecx, ecx
    lea r8,  [rip + wire_buf]
    mov r9d, 4096
    call client.build_transaction_control_request
    cmp eax, format.STATUS_OK
    jne .t7_fail
    cmp rdx, 48
    jne .t7_fail
    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.operation], proto.OPERATION_TRANSACTION_BEGIN
    jne .t7_fail

    // COMMIT (tx_id = 55, FORCE_MEDIA)
    mov rdi, 0x5002
    mov esi, proto.OPERATION_TRANSACTION_COMMIT
    mov edx, 55
    mov ecx, proto.MESSAGE_FLAG_FORCE_MEDIA
    lea r8,  [rip + wire_buf]
    mov r9d, 4096
    call client.build_transaction_control_request
    cmp eax, format.STATUS_OK
    jne .t7_fail
    lea rbx, [rip + wire_buf]
    cmp word  [rbx + proto.MessageHeader.operation], proto.OPERATION_TRANSACTION_COMMIT
    jne .t7_fail
    cmp qword [rbx + proto.MessageHeader.transaction_id], 55
    jne .t7_fail
    cmp word  [rbx + proto.MessageHeader.flags], proto.MESSAGE_FLAG_FORCE_MEDIA
    jne .t7_fail

    // ABORT (tx_id = 55)
    mov rdi, 0x5003
    mov esi, proto.OPERATION_TRANSACTION_ABORT
    mov edx, 55
    xor ecx, ecx
    lea r8,  [rip + wire_buf]
    mov r9d, 4096
    call client.build_transaction_control_request
    cmp eax, format.STATUS_OK
    jne .t7_fail
    lea rbx, [rip + wire_buf]
    cmp word [rbx + proto.MessageHeader.operation], proto.OPERATION_TRANSACTION_ABORT
    jne .t7_fail

    // Negative: BEGIN with non-zero tx_id -> STATUS_INVALID
    mov rdi, 0x5004
    mov esi, proto.OPERATION_TRANSACTION_BEGIN
    mov edx, 55
    xor ecx, ecx
    lea r8,  [rip + wire_buf]
    mov r9d, 4096
    call client.build_transaction_control_request
    cmp eax, format.STATUS_INVALID
    jne .t7_fail

    // Negative: COMMIT with zero tx_id -> STATUS_INVALID
    mov rdi, 0x5005
    mov esi, proto.OPERATION_TRANSACTION_COMMIT
    xor edx, edx
    xor ecx, ecx
    lea r8,  [rip + wire_buf]
    mov r9d, 4096
    call client.build_transaction_control_request
    cmp eax, format.STATUS_INVALID
    je .t8
.t7_fail:
    mov edi, '7'
    jmp fail_step

// ============================================================================
// Test 8: Granularity-Aware Timestamp Comparison (FAT32 2s vs GFS 1ns)
// ============================================================================
.t8:
    // GFS (1ns) vs FAT32 (2s): diff = 1.5s (< 2s) -> false (no false rebuild!)
    mov rdi, 1700000001500000000
    mov rsi, 1700000000000000000
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_fat32]
    call client.timestamps_differ_within_granularity
    cmp eax, 0
    jne .t8_fail

    // Reversed order (FAT32 vs GFS), diff = 2s - 1ns -> false!
    mov rdi, 1700000000000000000
    mov rsi, 1700000001999999999
    lea rdx, [rip + vol_fat32]
    lea rcx, [rip + vol_gfs_a]
    call client.timestamps_differ_within_granularity
    cmp eax, 0
    jne .t8_fail

    // GFS vs FAT32: diff = exactly 2.0s (>= 2s) -> true!
    mov rdi, 1700000002000000000
    mov rsi, 1700000000000000000
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_fat32]
    call client.timestamps_differ_within_granularity
    cmp eax, 1
    jne .t8_fail

    // GFS vs GFS (1ns): identical -> false; 1ns apart -> true!
    mov rdi, 1700000000000000000
    mov rsi, 1700000000000000000
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_gfs_b]
    call client.timestamps_differ_within_granularity
    cmp eax, 0
    jne .t8_fail

    mov rdi, 1700000000000000001
    mov rsi, 1700000000000000000
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_gfs_b]
    call client.timestamps_differ_within_granularity
    cmp eax, 1
    jne .t8_fail

    // Signed pre-1970 across epoch 0: -500ms vs +500ms (diff = 1.0s)
    // On FAT32 (2s) -> false; on GFS (1ns) -> true!
    mov rdi, -500000000
    mov rsi,  500000000
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_fat32]
    call client.timestamps_differ_within_granularity
    cmp eax, 0
    jne .t8_fail

    mov rdi, -500000000
    mov rsi,  500000000
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_gfs_b]
    call client.timestamps_differ_within_granularity
    cmp eax, 1
    jne .t8_fail

    // TIMESTAMP_UNKNOWN handling: UNKNOWN vs UNKNOWN -> false; UNKNOWN vs 0 -> true
    mov rdi, proto.TIMESTAMP_UNKNOWN
    mov rsi, proto.TIMESTAMP_UNKNOWN
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_fat32]
    call client.timestamps_differ_within_granularity
    cmp eax, 0
    jne .t8_fail

    mov rdi, proto.TIMESTAMP_UNKNOWN
    xor esi, esi
    lea rdx, [rip + vol_gfs_a]
    lea rcx, [rip + vol_fat32]
    call client.timestamps_differ_within_granularity
    cmp eax, 1
    je .all_ok
.t8_fail:
    mov edi, '8'
    jmp fail_step

.all_ok:
    mov eax, 1                      // sys_write
    mov edi, 1                      // stdout
    lea rsi, [rip + msg_pass]
    mov edx, MSG_PASS_LEN
    syscall
    mov eax, 60                     // sys_exit
    xor edi, edi
    syscall

emit proto.text
emit format.text
emit client.text
end

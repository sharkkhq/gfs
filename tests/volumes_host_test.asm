// user/gfs/tests/volumes_host_test.asm — Native Linux x86_64 Host Unit Test for user/gfs/service/volumes_core.asm
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o build/volumes_host_test.o user/gfs/tests/volumes_host_test.asm
//        ld -o build/volumes_host_test build/volumes_host_test.o
// Run:   ./build/volumes_host_test

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/format.asm" as format
import "user/gfs/protocol/storage_protocol.asm" as protocol
import "user/gfs/shim/shim_sdk.asm" as shim_sdk
import "user/gfs/service/volumes_core.asm" as volumes

bits 64
export _start

region rodata, alloc, align=8
    crc_test_vector:   byte "123456789"
    gpt_signature:     byte "EFI PART"

    // UEFI mixed-endian GUIDs (16 bytes each)
    // EFI System Partition: C12A7328-F81F-11D2-BA4B-00A0C93EC93B
    guid_esp_type:
        byte 0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11
        byte 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
    guid_esp_unique:
        byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77
        byte 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01

    // Ruby GeodeFS (GFS v1) Root Partition (distinct non-zero GUID)
    guid_gfs_type:
        byte 0x47, 0x46, 0x53, 0x31, 0x01, 0x00, 0x40, 0x00
        byte 0x80, 0x00, 0x47, 0x45, 0x4F, 0x44, 0x45, 0x31
    guid_gfs_unique:
        byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77
        byte 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02

    // Linux Filesystem Data: 0FC63DAF-8483-4772-8E79-3D69D8477DE4
    guid_linux_type:
        byte 0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47
        byte 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4
    guid_linux_unique:
        byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77
        byte 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03

    guid_disk:
        byte 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x40, 0x11
        byte 0x90, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88

    // Static magic fixtures
    magic_fat32_sig:   byte 0x55, 0xAA
    magic_fat32_label: byte "FAT32   "
    magic_exfat:       byte "EXFAT   "
    magic_ntfs:        byte "NTFS    "
    magic_apfs:        byte "NXSB"
    magic_iso9660:     byte "CD001"
    magic_head_mark:   byte "HEADMARK"
    magic_tail_mark:   byte "GENDTAIL"
    str_usb:           byte "USB"
    str_usb2:          byte "USB 2"
    str_volumes_fmt:   byte "volumes"

    msg_pass: byte "[GFS VOLUMES HOST TEST] ALL 8 CHECKS PASSED (IEEE_CRC32, GPT_VALID+1BIT+200, HOSTILE_GPT, MBR+PROT+OOB, MAGIC+7FS+TAIL, SUPERFLOPPY_VBR, OVERLAP_REJECT, /VOLUMES_OSP_ROUTER)\n"
    MSG_PASS_LEN = 174
    msg_fail: byte "[GFS VOLUMES HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 38
end

region bss, alloc, write, nobits, align=16
    gpt_header_buf:   reserve u8[512]
    gpt_entries_buf:  reserve u8[25600]     // Up to 200 * 128-byte entries
    gpt_info:         reserve u8[volumes.GptHeaderInfo.SIZE]
    part_desc:        reserve u8[volumes.PartitionDescriptor.SIZE]
    mbr_sector_buf:   reserve u8[512]
    mbr_descs:        reserve u8[volumes.PartitionDescriptor.SIZE * 4]
    probe_head_buf:   reserve u8[36864]     // 36 KiB (covers ISO9660 @ 32769)
    probe_tail_buf:   reserve u8[4096]
    probe_window:     reserve u8[volumes.ProbeWindow.SIZE]
    magic_checks:     reserve u8[volumes.MagicCheck.SIZE * 4]
    router_buf:       reserve u8[volumes.VolumesRouter.SIZE]
    dispatch_buf:     reserve u8[volumes.RouterDispatchContext.SIZE]
    osp_req_buf:      reserve u8[4096]
    osp_rep_buf:      reserve u8[4096]
    fail_ch:          reserve u8[4]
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

    // Helper: write a valid GPT header into gpt_header_buf and compute both CRCs.
    // Inputs: edi = entry_count, rsi = first_usable_lba, rdx = total_sectors
    build_valid_gpt_header:
        push rbx
        push r12
        push r13
        push r14
        mov r12d, edi               // entry_count
        mov r13, rsi                // first_usable_lba
        mov r14, rdx                // total_sectors

        lea rdi, [rip + gpt_header_buf]
        mov esi, 512
        call crypto.zero_bytes

        // Compute CRC32 over entry_count * 128 bytes of gpt_entries_buf
        lea rdi, [rip + gpt_entries_buf]
        mov rsi, r12
        shl rsi, 7                  // * 128
        call volumes.ieee_crc32
        mov ebx, eax                // ebx = entries CRC32

        lea rdi, [rip + gpt_header_buf]
        lea rsi, [rip + gpt_signature]
        mov edx, 8
        call crypto.copy_bytes

        lea rdi, [rip + gpt_header_buf]
        mov dword [rdi + 8], volumes.GPT_REVISION_1_0
        mov dword [rdi + 12], 92    // header_size
        mov dword [rdi + 16], 0     // header_crc32 (zero during calculation)
        mov dword [rdi + 20], 0     // reserved
        mov qword [rdi + 24], 1     // my_lba
        mov rax, r14
        sub rax, 1
        mov [rdi + 32], rax         // alternate_lba = total_sectors - 1
        mov [rdi + 40], r13         // first_usable_lba
        mov rax, r14
        sub rax, 34
        mov [rdi + 48], rax         // last_usable_lba = total_sectors - 34

        lea rdi, [rip + gpt_header_buf + 56]
        lea rsi, [rip + guid_disk]
        mov edx, 16
        call crypto.copy_bytes

        lea rdi, [rip + gpt_header_buf]
        mov qword [rdi + 72], 2     // partition_entry_lba
        mov dword [rdi + 80], r12d  // number_of_partition_entries
        mov dword [rdi + 84], 128   // size_of_partition_entry
        mov dword [rdi + 88], ebx   // partition_entry_array_crc32

        // Compute header CRC32 over 92 bytes with [16..20) zeroed
        lea rdi, [rip + gpt_header_buf]
        mov esi, 92
        call volumes.ieee_crc32
        lea rdi, [rip + gpt_header_buf]
        mov dword [rdi + 16], eax

        pop r14
        pop r13
        pop r12
        pop rbx
        ret

    // Helper: write a GPT partition entry into gpt_entries_buf[index]
    // Inputs: rdi = index, rsi = type_guid, rdx = unique_guid, rcx = first_lba, r8 = last_lba, r9 = attributes
    write_gpt_entry:
        push rbx
        push r12
        push r13
        push r14
        push r15
        shl rdi, 7                  // index * 128
        lea rbx, [rip + gpt_entries_buf]
        add rbx, rdi
        mov r12, rdx                // unique_guid
        mov r13, rcx                // first_lba
        mov r14, r8                 // last_lba
        mov r15, r9                 // attributes

        mov rdi, rbx
        mov edx, 16
        call crypto.copy_bytes

        lea rdi, [rbx + 16]
        mov rsi, r12
        mov edx, 16
        call crypto.copy_bytes

        mov [rbx + 32], r13
        mov [rbx + 40], r14
        mov [rbx + 48], r15

        pop r15
        pop r14
        pop r13
        pop r12
        pop rbx
        ret

_start:
    and rsp, -16

    // ========================================================================
    // Test 1: Official IEEE 802.3 CRC32 ("123456789" -> 0xCBF43926)
    // ========================================================================
.t1:
    lea rdi, [rip + crc_test_vector]
    mov esi, 9
    call volumes.ieee_crc32
    cmp eax, 0xCBF43926
    jne .t1_fail

    // Streaming incremental update: "1234" then "56789" -> 0xCBF43926
    xor edi, edi
    lea rsi, [rip + crc_test_vector]
    mov edx, 4
    call volumes.ieee_crc32_update
    mov edi, eax
    lea rsi, [rip + crc_test_vector + 4]
    mov edx, 5
    call volumes.ieee_crc32_update
    cmp eax, 0xCBF43926
    jne .t1_fail

    // Empty input -> 0x00000000
    lea rdi, [rip + crc_test_vector]
    xor esi, esi
    call volumes.ieee_crc32
    test eax, eax
    jz .t2
.t1_fail:
    mov edi, '1'
    jmp fail_step

    // ========================================================================
    // Test 2: Valid GPT (3 partitions: ESP + GFS v1 + ext4), 1-bit flips, & 200 entries
    // ========================================================================
.t2:
    lea rdi, [rip + gpt_entries_buf]
    mov esi, 25600
    call crypto.zero_bytes

    // Entry 0: EFI System Partition (2048..4095, 2048 sectors, attr=1)
    xor edi, edi
    lea rsi, [rip + guid_esp_type]
    lea rdx, [rip + guid_esp_unique]
    mov rcx, 2048
    mov r8, 4095
    mov r9, 1
    call write_gpt_entry

    // Entry 1: GFS v1 Root (4096..53247, 49152 sectors, attr=0)
    mov edi, 1
    lea rsi, [rip + guid_gfs_type]
    lea rdx, [rip + guid_gfs_unique]
    mov rcx, 4096
    mov r8, 53247
    xor r9d, r9d
    call write_gpt_entry

    // Entry 2 left all-zero (empty slot -> must be skipped cleanly)

    // Entry 3: Linux ext4 (53248..99966, 46719 sectors, attr=4)
    mov edi, 3
    lea rsi, [rip + guid_linux_type]
    lea rdx, [rip + guid_linux_unique]
    mov rcx, 53248
    mov r8, 99966
    mov r9, 4
    call write_gpt_entry

    // Build header for 128 entries, first_usable_lba=34, total_sectors=100000
    mov edi, 128
    mov rsi, 34
    mov rdx, 100000
    call build_valid_gpt_header

    // Validate GPT header + full partition entry array
    lea rdi, [rip + gpt_header_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + gpt_entries_buf]
    mov r8, 16384
    lea r9, [rip + gpt_info]
    call volumes.validate_gpt_header
    cmp eax, format.STATUS_OK
    jne .t2_fail

    // Verify GptHeaderInfo metadata
    lea rbx, [rip + gpt_info]
    cmp dword [rbx + volumes.GptHeaderInfo.partition_entry_count], 128
    jne .t2_fail
    cmp dword [rbx + volumes.GptHeaderInfo.partition_entry_bytes], 128
    jne .t2_fail
    cmp qword [rbx + volumes.GptHeaderInfo.first_usable_lba], 34
    jne .t2_fail
    cmp qword [rbx + volumes.GptHeaderInfo.last_usable_lba], 99966
    jne .t2_fail

    // Parse entry 0 (ESP)
    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    xor ecx, ecx
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, volumes.PARTITION_ENTRY_VALID
    jne .t2_fail
    lea rbx, [rip + part_desc]
    cmp qword [rbx + volumes.PartitionDescriptor.partition_index], 0
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.start_sector], 2048
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 2048
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.attributes], 1
    jne .t2_fail
    cmp byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_GPT
    jne .t2_fail
    lea rdi, [rbx + volumes.PartitionDescriptor.type_guid]
    lea rsi, [rip + guid_esp_type]
    call volumes.match_guid_equal
    cmp eax, 1
    jne .t2_fail

    // Parse entry 1 (GFS v1 root)
    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov ecx, 1
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, volumes.PARTITION_ENTRY_VALID
    jne .t2_fail
    lea rbx, [rip + part_desc]
    cmp qword [rbx + volumes.PartitionDescriptor.start_sector], 4096
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 49152
    jne .t2_fail
    lea rdi, [rbx + volumes.PartitionDescriptor.type_guid]
    lea rsi, [rip + guid_gfs_type]
    call volumes.match_guid_equal
    cmp eax, 1
    jne .t2_fail

    // Parse entry 2 (empty slot -> PARTITION_ENTRY_EMPTY)
    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov ecx, 2
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, volumes.PARTITION_ENTRY_EMPTY
    jne .t2_fail

    // Parse entry 3 (Linux ext4)
    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov ecx, 3
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, volumes.PARTITION_ENTRY_VALID
    jne .t2_fail
    lea rbx, [rip + part_desc]
    cmp qword [rbx + volumes.PartitionDescriptor.partition_index], 3
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.start_sector], 53248
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 46719
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.attributes], 4
    jne .t2_fail
    lea rdi, [rbx + volumes.PartitionDescriptor.type_guid]
    lea rsi, [rip + guid_linux_type]
    call volumes.match_guid_equal
    cmp eax, 1
    jne .t2_fail

    // Walk all 128 entries: must find exactly 3 valid partitions and 125 empty
    xor r12d, r12d                  // loop index
    xor r13d, r13d                  // valid count
.t2_walk_loop:
    cmp r12d, 128
    jae .t2_walk_done
    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov rcx, r12
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, 0
    jl .t2_fail
    cmp eax, volumes.PARTITION_ENTRY_VALID
    jne .t2_walk_next
    add r13d, 1
.t2_walk_next:
    add r12d, 1
    jmp .t2_walk_loop
.t2_walk_done:
    cmp r13d, 3
    jne .t2_fail

    // Flip 1 bit in GPT header (disk_guid[0]) -> MUST reject with STATUS_CORRUPT
    lea rbx, [rip + gpt_header_buf]
    xor byte [rbx + 56], 0x01
    lea rdi, [rip + gpt_header_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + gpt_entries_buf]
    mov r8, 16384
    lea r9, [rip + gpt_info]
    call volumes.validate_gpt_header
    cmp eax, format.STATUS_CORRUPT
    jne .t2_fail
    xor byte [rbx + 56], 0x01       // restore

    // Flip 1 bit in GPT partition array (last byte of entry 127) -> MUST reject with STATUS_CORRUPT
    lea rbx, [rip + gpt_entries_buf]
    xor byte [rbx + 16383], 0x80
    lea rdi, [rip + gpt_header_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + gpt_entries_buf]
    mov r8, 16384
    lea r9, [rip + gpt_info]
    call volumes.validate_gpt_header
    cmp eax, format.STATUS_CORRUPT
    jne .t2_fail
    xor byte [rbx + 16383], 0x80    // restore

    // Zero arbitrary limit check: 200 GPT entries (25600 B, 50 sectors -> first_usable_lba = 52)
    mov edi, 199
    lea rsi, [rip + guid_gfs_type]
    lea rdx, [rip + guid_gfs_unique]
    mov rcx, 60000
    mov r8, 60999
    xor r9d, r9d
    call write_gpt_entry

    mov edi, 200
    mov rsi, 52
    mov rdx, 100000
    call build_valid_gpt_header

    lea rdi, [rip + gpt_header_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + gpt_entries_buf]
    mov r8, 25600
    lea r9, [rip + gpt_info]
    call volumes.validate_gpt_header
    cmp eax, format.STATUS_OK
    jne .t2_fail

    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 25600
    mov ecx, 199
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, volumes.PARTITION_ENTRY_VALID
    jne .t2_fail
    lea rbx, [rip + part_desc]
    cmp qword [rbx + volumes.PartitionDescriptor.partition_index], 199
    jne .t2_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 1000
    je .t3
.t2_fail:
    mov edi, '2'
    jmp fail_step

    // ========================================================================
    // Test 3: Hostile / Malformed GPT Entries & Headers
    // ========================================================================
.t3:
    // Re-establish clean gpt_info (first_usable_lba=34, last_usable_lba=99966, count=128)
    lea rbx, [rip + gpt_info]
    mov dword [rbx + volumes.GptHeaderInfo.partition_entry_count], 128
    mov dword [rbx + volumes.GptHeaderInfo.partition_entry_bytes], 128
    mov qword [rbx + volumes.GptHeaderInfo.first_usable_lba], 34
    mov qword [rbx + volumes.GptHeaderInfo.last_usable_lba], 99966

    // 3a. Hostile entry: last_lba < first_lba (first=5000, last=4999) -> STATUS_INVALID
    mov edi, 4
    lea rsi, [rip + guid_gfs_type]
    lea rdx, [rip + guid_gfs_unique]
    mov rcx, 5000
    mov r8, 4999
    xor r9d, r9d
    call write_gpt_entry

    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov ecx, 4
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, format.STATUS_INVALID
    jne .t3_fail

    // 3b. Hostile entry: last_lba exceeds disk usable range (99967 > 99966) -> STATUS_OUT_OF_RANGE
    mov edi, 5
    lea rsi, [rip + guid_gfs_type]
    lea rdx, [rip + guid_gfs_unique]
    mov rcx, 5000
    mov r8, 99967
    xor r9d, r9d
    call write_gpt_entry

    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov ecx, 5
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t3_fail

    // 3c. Hostile entry: first_lba overlaps GPT header/array (first=10 < 34) -> STATUS_OUT_OF_RANGE
    mov edi, 6
    lea rsi, [rip + guid_gfs_type]
    lea rdx, [rip + guid_gfs_unique]
    mov rcx, 10
    mov r8, 100
    xor r9d, r9d
    call write_gpt_entry

    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov ecx, 6
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t3_fail

    // 3d. Hostile entry: u64 wrap overflow (first=0, last=u64::MAX -> sector_count would wrap to 0!)
    lea rbx, [rip + gpt_info]
    mov qword [rbx + volumes.GptHeaderInfo.first_usable_lba], 0
    mov rax, -1
    mov [rbx + volumes.GptHeaderInfo.last_usable_lba], rax

    mov edi, 7
    lea rsi, [rip + guid_gfs_type]
    lea rdx, [rip + guid_gfs_unique]
    xor ecx, ecx
    mov r8, -1
    xor r9d, r9d
    call write_gpt_entry

    lea rdi, [rip + gpt_info]
    lea rsi, [rip + gpt_entries_buf]
    mov rdx, 16384
    mov ecx, 7
    lea r8, [rip + part_desc]
    call volumes.parse_gpt_partition_entry
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t3_fail

    // 3e. Hostile GPT header: u64 overflow on entry_start_lba + entry_array_sectors
    lea rdi, [rip + gpt_header_buf]
    mov rax, -4                     // 0xFFFF_FFFF_FFFF_FFFC
    mov [rdi + 72], rax             // partition_entry_lba wraps when adding 50 sectors!
    mov dword [rdi + 16], 0
    mov esi, 92
    call volumes.ieee_crc32
    lea rdi, [rip + gpt_header_buf]
    mov dword [rdi + 16], eax

    lea rdi, [rip + gpt_header_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + gpt_entries_buf]
    mov r8, 25600
    lea r9, [rip + gpt_info]
    call volumes.validate_gpt_header
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t3_fail

    // 3f. Hostile GPT header: my_lba != 1 -> STATUS_INVALID
    mov edi, 128
    mov rsi, 34
    mov rdx, 100000
    call build_valid_gpt_header
    lea rdi, [rip + gpt_header_buf]
    mov qword [rdi + 24], 2         // bogus my_lba
    mov dword [rdi + 16], 0
    mov esi, 92
    call volumes.ieee_crc32
    lea rdi, [rip + gpt_header_buf]
    mov dword [rdi + 16], eax

    lea rdi, [rip + gpt_header_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + gpt_entries_buf]
    mov r8, 16384
    lea r9, [rip + gpt_info]
    call volumes.validate_gpt_header
    cmp eax, format.STATUS_INVALID
    je .t4
.t3_fail:
    mov edi, '3'
    jmp fail_step

    // ========================================================================
    // Test 4: Valid MBR + Protective MBR (0xEE) + Out-of-Range & Wrap Rejection
    // ========================================================================
.t4:
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    call crypto.zero_bytes

    lea rbx, [rip + mbr_sector_buf]
    mov byte [rbx + 510], 0x55
    mov byte [rbx + 511], 0xAA

    // Slot 0: FAT32 LBA (0x0C), start=2048, count=32768
    mov byte [rbx + 446 + 4], 0x0C
    mov dword [rbx + 446 + 8], 2048
    mov dword [rbx + 446 + 12], 32768

    // Slot 1: empty (0x00)

    // Slot 2: Linux (0x83), start=34816, count=65184 (ends at exactly 100000)
    mov byte [rbx + 446 + 32 + 4], 0x83
    mov dword [rbx + 446 + 32 + 8], 34816
    mov dword [rbx + 446 + 32 + 12], 65184

    // Not a protective MBR
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    call volumes.is_protective_mbr
    test eax, eax
    jnz .t4_fail

    // Parse valid MBR -> (MBR_RESULT_OK, 2)
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, volumes.MBR_RESULT_OK
    jne .t4_fail
    cmp rdx, 2
    jne .t4_fail

    // Check descriptor 0 (slot 0)
    lea rbx, [rip + mbr_descs]
    cmp qword [rbx + volumes.PartitionDescriptor.partition_index], 0
    jne .t4_fail
    cmp qword [rbx + volumes.PartitionDescriptor.start_sector], 2048
    jne .t4_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 32768
    jne .t4_fail
    cmp byte [rbx + volumes.PartitionDescriptor.mbr_type], 0x0C
    jne .t4_fail
    cmp byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_MBR
    jne .t4_fail

    // Check descriptor 1 (slot 2)
    lea rbx, [rip + mbr_descs + volumes.PartitionDescriptor.SIZE]
    cmp qword [rbx + volumes.PartitionDescriptor.partition_index], 2
    jne .t4_fail
    cmp qword [rbx + volumes.PartitionDescriptor.start_sector], 34816
    jne .t4_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 65184
    jne .t4_fail
    cmp byte [rbx + volumes.PartitionDescriptor.mbr_type], 0x83
    jne .t4_fail
    cmp byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_MBR
    jne .t4_fail

    // Out-of-range MBR (34816 + 65185 = 100001 > 100000) -> STATUS_OUT_OF_RANGE
    lea rbx, [rip + mbr_sector_buf]
    mov dword [rbx + 446 + 32 + 12], 65185
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t4_fail

    // 32-bit wrap-around hostile MBR (start=0xFFFFFFFF, count=10 -> 0x100000009 > 100000) -> STATUS_OUT_OF_RANGE
    lea rbx, [rip + mbr_sector_buf]
    mov dword [rbx + 446 + 32 + 8], 0xFFFFFFFF
    mov dword [rbx + 446 + 32 + 12], 10
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t4_fail

    // Bad boot signature -> STATUS_INVALID
    lea rbx, [rip + mbr_sector_buf]
    mov dword [rbx + 446 + 32 + 8], 34816
    mov dword [rbx + 446 + 32 + 12], 65184
    mov byte [rbx + 511], 0xAB
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, format.STATUS_INVALID
    jne .t4_fail

    // Protective MBR (0xEE) -> is_protective_mbr == 1 and parse_mbr_partitions == (MBR_RESULT_PROTECTIVE_GPT, 0)
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    call crypto.zero_bytes
    lea rbx, [rip + mbr_sector_buf]
    mov byte [rbx + 510], 0x55
    mov byte [rbx + 511], 0xAA
    mov byte [rbx + 446 + 4], volumes.MBR_TYPE_PROTECTIVE_GPT
    mov dword [rbx + 446 + 8], 1
    mov dword [rbx + 446 + 12], 0xFFFFFFFF

    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    call volumes.is_protective_mbr
    cmp eax, 1
    jne .t4_fail

    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, volumes.MBR_RESULT_PROTECTIVE_GPT
    jne .t4_fail
    test rdx, rdx
    jz .t5
.t4_fail:
    mov edi, '4'
    jmp fail_step

    // ========================================================================
    // Test 5: Static Magic Matching (GFS v1, FAT32, exFAT, ext4, APFS, NTFS, ISO9660 + Tail Check)
    // ========================================================================
.t5:
    // Helper init for probe_window: head = probe_head_buf (4096 B), tail = nil, volume = 1048576
    lea rdi, [rip + probe_window]
    mov esi, volumes.ProbeWindow.SIZE
    call crypto.zero_bytes
    lea rbx, [rip + probe_window]
    lea rax, [rip + probe_head_buf]
    mov [rbx + volumes.ProbeWindow.head_bytes], rax
    mov qword [rbx + volumes.ProbeWindow.head_length], 4096
    mov qword [rbx + volumes.ProbeWindow.volume_bytes], 1048576

    // 5a. GFS v1 ("GEODEFS1" @ 0 + format_version == 1 @ 8)
    lea rdi, [rip + probe_head_buf]
    mov esi, 4096
    call crypto.zero_bytes
    lea rdi, [rip + probe_head_buf]
    call format.write_superblock_magic
    lea rbx, [rip + probe_head_buf]
    mov dword [rbx + 8], format.FORMAT_VERSION_1

    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_GFS_V1
    jne .t5_fail

    // Wrong GFS format_version (2) -> FILESYSTEM_UNKNOWN
    lea rbx, [rip + probe_head_buf]
    mov dword [rbx + 8], 2
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_UNKNOWN
    jne .t5_fail

    // 5b. FAT32 (0x55AA @ 510 + "FAT32   " @ 82)
    lea rdi, [rip + probe_head_buf]
    mov esi, 4096
    call crypto.zero_bytes
    lea rbx, [rip + probe_head_buf]
    mov byte [rbx + 510], 0x55
    mov byte [rbx + 511], 0xAA
    lea rdi, [rbx + 82]
    lea rsi, [rip + magic_fat32_label]
    mov edx, 8
    call crypto.copy_bytes

    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_FAT32
    jne .t5_fail

    // Declarative 2-check FAT32 rule via evaluate_magic_rule
    lea rbx, [rip + magic_checks]
    mov qword [rbx + volumes.MagicCheck.offset], 510
    lea rax, [rip + magic_fat32_sig]
    mov [rbx + volumes.MagicCheck.expected_bytes], rax
    mov dword [rbx + volumes.MagicCheck.byte_count], 2
    mov dword [rbx + volumes.MagicCheck.reserved], 0

    add rbx, volumes.MagicCheck.SIZE
    mov qword [rbx + volumes.MagicCheck.offset], 82
    lea rax, [rip + magic_fat32_label]
    mov [rbx + volumes.MagicCheck.expected_bytes], rax
    mov dword [rbx + volumes.MagicCheck.byte_count], 8
    mov dword [rbx + volumes.MagicCheck.reserved], 0

    lea rdi, [rip + probe_window]
    lea rsi, [rip + magic_checks]
    mov edx, 2
    call volumes.evaluate_magic_rule
    cmp eax, 1
    jne .t5_fail

    // Flip 1 byte in FAT32 boot signature -> both rule and builtin recognizer must reject
    lea rbx, [rip + probe_head_buf]
    mov byte [rbx + 511], 0x00
    lea rdi, [rip + probe_window]
    lea rsi, [rip + magic_checks]
    mov edx, 2
    call volumes.evaluate_magic_rule
    test eax, eax
    jnz .t5_fail
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_UNKNOWN
    jne .t5_fail

    // 5c. exFAT ("EXFAT   " @ 3)
    lea rdi, [rip + probe_head_buf]
    mov esi, 4096
    call crypto.zero_bytes
    lea rdi, [rip + probe_head_buf + 3]
    lea rsi, [rip + magic_exfat]
    mov edx, 8
    call crypto.copy_bytes
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_EXFAT
    jne .t5_fail

    // 5d. ext4/ext2/ext3 (0xEF53 LE @ 1080)
    lea rdi, [rip + probe_head_buf]
    mov esi, 4096
    call crypto.zero_bytes
    lea rbx, [rip + probe_head_buf]
    mov word [rbx + 1080], 0xEF53
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_EXT
    jne .t5_fail

    // 5e. APFS ("NXSB" @ 32)
    lea rdi, [rip + probe_head_buf]
    mov esi, 4096
    call crypto.zero_bytes
    lea rdi, [rip + probe_head_buf + 32]
    lea rsi, [rip + magic_apfs]
    mov edx, 4
    call crypto.copy_bytes
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_APFS
    jne .t5_fail

    // 5f. NTFS ("NTFS    " @ 3)
    lea rdi, [rip + probe_head_buf]
    mov esi, 4096
    call crypto.zero_bytes
    lea rdi, [rip + probe_head_buf + 3]
    lea rsi, [rip + magic_ntfs]
    mov edx, 8
    call crypto.copy_bytes
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_NTFS
    jne .t5_fail

    // 5g. ISO9660 ("CD001" @ 32769) — needs 36 KiB head window; 4 KiB window must safely return UNKNOWN
    lea rdi, [rip + probe_head_buf]
    mov esi, 36864
    call crypto.zero_bytes
    lea rdi, [rip + probe_head_buf + 32769]
    lea rsi, [rip + magic_iso9660]
    mov edx, 5
    call crypto.copy_bytes

    // With 4 KiB head_length -> safely FILESYSTEM_UNKNOWN (bounds-checked)
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_UNKNOWN
    jne .t5_fail

    // Expand head_length to 36864 -> FILESYSTEM_ISO9660
    lea rbx, [rip + probe_window]
    mov qword [rbx + volumes.ProbeWindow.head_length], 36864
    lea rdi, [rip + probe_window]
    call volumes.identify_builtin_filesystem
    cmp eax, volumes.FILESYSTEM_ISO9660
    jne .t5_fail

    // 5h. Negative-offset tail magic check + combined head & tail rule
    lea rdi, [rip + probe_head_buf]
    mov esi, 4096
    call crypto.zero_bytes
    lea rdi, [rip + probe_tail_buf]
    mov esi, 4096
    call crypto.zero_bytes

    lea rdi, [rip + probe_head_buf]
    lea rsi, [rip + magic_head_mark]
    mov edx, 8
    call crypto.copy_bytes

    // Place "GENDTAIL" at offset -16 from end of 1 MiB volume -> probe_tail_buf[4096 - 16 = 4080]
    lea rdi, [rip + probe_tail_buf + 4080]
    lea rsi, [rip + magic_tail_mark]
    mov edx, 8
    call crypto.copy_bytes

    lea rbx, [rip + probe_window]
    lea rax, [rip + probe_head_buf]
    mov [rbx + volumes.ProbeWindow.head_bytes], rax
    mov qword [rbx + volumes.ProbeWindow.head_length], 4096
    lea rax, [rip + probe_tail_buf]
    mov [rbx + volumes.ProbeWindow.tail_bytes], rax
    mov qword [rbx + volumes.ProbeWindow.tail_length], 4096
    mov qword [rbx + volumes.ProbeWindow.volume_bytes], 1048576

    // Check 0: offset 0 == "HEADMARK" (8 B), Check 1: offset -16 == "GENDTAIL" (8 B)
    lea rbx, [rip + magic_checks]
    mov qword [rbx + volumes.MagicCheck.offset], 0
    lea rax, [rip + magic_head_mark]
    mov [rbx + volumes.MagicCheck.expected_bytes], rax
    mov dword [rbx + volumes.MagicCheck.byte_count], 8
    mov dword [rbx + volumes.MagicCheck.reserved], 0

    add rbx, volumes.MagicCheck.SIZE
    mov rax, -16
    mov [rbx + volumes.MagicCheck.offset], rax
    lea rax, [rip + magic_tail_mark]
    mov [rbx + volumes.MagicCheck.expected_bytes], rax
    mov dword [rbx + volumes.MagicCheck.byte_count], 8
    mov dword [rbx + volumes.MagicCheck.reserved], 0

    lea rdi, [rip + probe_window]
    lea rsi, [rip + magic_checks]
    mov edx, 2
    call volumes.evaluate_magic_rule
    cmp eax, 1
    jne .t5_fail

    // Negative-offset past end of volume (offset = -4, byte_count = 8) -> false
    lea rbx, [rip + magic_checks + volumes.MagicCheck.SIZE]
    mov rax, -4
    mov [rbx + volumes.MagicCheck.offset], rax
    lea rdi, [rip + probe_window]
    lea rsi, [rip + magic_checks]
    mov edx, 2
    call volumes.evaluate_magic_rule
    test eax, eax
    jnz .t5_fail

    // Hostile i64::MIN offset (0x8000000000000000) -> false (overflow-safe!)
    lea rbx, [rip + magic_checks + volumes.MagicCheck.SIZE]
    mov rax, 0x8000000000000000
    mov [rbx + volumes.MagicCheck.offset], rax
    lea rdi, [rip + probe_window]
    lea rsi, [rip + magic_checks]
    mov edx, 2
    call volumes.evaluate_magic_rule
    test eax, eax
    jnz .t5_fail

    // Empty check rule (check_count = 0) -> fail-closed false
    lea rdi, [rip + probe_window]
    lea rsi, [rip + magic_checks]
    xor edx, edx
    call volumes.evaluate_magic_rule
    test eax, eax
    jnz .t5_fail

    // match_guid_equal mismatch & null checks
    lea rdi, [rip + guid_esp_type]
    lea rsi, [rip + guid_gfs_type]
    call volumes.match_guid_equal
    test eax, eax
    jnz .t5_fail

    xor edi, edi
    lea rsi, [rip + guid_gfs_type]
    call volumes.match_guid_equal
    test eax, eax
    jz .t6
.t5_fail:
    mov edi, '5'
    jmp fail_step

    // ========================================================================
    // Test 6: Superfloppy Whole-Disk VBR Fallback (FAT32 mkfs.vfat -I & GFS v1)
    // ========================================================================
.t6:
    // 6a. Build a realistic FAT32 superfloppy VBR at LBA 0 with bogus x86 boot bytes at +446..+509
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    call crypto.zero_bytes

    lea rbx, [rip + mbr_sector_buf]
    mov byte [rbx + 0], 0xEB                // short jmp
    mov byte [rbx + 1], 0x58
    mov byte [rbx + 2], 0x90
    mov word [rbx + 11], 512                // bytes_per_sector = 512
    mov byte [rbx + 13], 8                  // sectors_per_cluster = 8
    mov word [rbx + 14], 32                 // reserved_sectors = 32
    mov byte [rbx + 16], 2                  // num_fats = 2
    mov word [rbx + 17], 0                  // root_entry_count = 0 (FAT32)
    mov word [rbx + 22], 0                  // fat_size_16 = 0
    mov dword [rbx + 36], 1024              // fat_size_32 = 1024
    mov dword [rbx + 44], 2                 // root_cluster = 2
    lea rdi, [rbx + 82]
    lea rsi, [rip + magic_fat32_label]
    mov edx, 8
    call crypto.copy_bytes
    mov byte [rbx + 510], 0x55
    mov byte [rbx + 511], 0xAA

    // Plant hostile/boot-code bytes inside MBR partition table slots +446..+477!
    lea rbx, [rip + mbr_sector_buf]
    mov byte [rbx + 446 + 4], 0x0C          // looks like FAT32 MBR type
    mov dword [rbx + 446 + 8], 999999       // out-of-range bogus LBA
    mov dword [rbx + 446 + 12], 888888      // bogus size
    mov byte [rbx + 446 + 16 + 4], 0x83     // second bogus entry
    mov dword [rbx + 446 + 16 + 8], 123456
    mov dword [rbx + 446 + 16 + 12], 654321

    // detect_superfloppy_vbr MUST recognize FAT32 superfloppy and emit [0, 65536)
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 65536
    lea rcx, [rip + part_desc]
    call volumes.detect_superfloppy_vbr
    cmp eax, 1
    jne .t6_fail
    lea rbx, [rip + part_desc]
    cmp qword [rbx + volumes.PartitionDescriptor.start_sector], 0
    jne .t6_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 65536
    jne .t6_fail
    cmp byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_SUPERFLOPPY
    jne .t6_fail

    // parse_mbr_partitions MUST emit 1 whole-disk slice [0, 65536) instead of misparsing +446..+509!
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 65536
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, volumes.MBR_RESULT_OK
    jne .t6_fail
    cmp rdx, 1
    jne .t6_fail
    lea rbx, [rip + mbr_descs]
    cmp qword [rbx + volumes.PartitionDescriptor.start_sector], 0
    jne .t6_fail
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 65536
    jne .t6_fail
    cmp byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_SUPERFLOPPY
    jne .t6_fail

    // 6b. Whole-disk GFS v1 superblock ("GEODEFS1" @ +0, version == 1 @ +8, no 0x55AA)
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    call crypto.zero_bytes
    lea rdi, [rip + mbr_sector_buf]
    call format.write_superblock_magic
    lea rbx, [rip + mbr_sector_buf]
    mov dword [rbx + 8], format.FORMAT_VERSION_1

    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 131072
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, volumes.MBR_RESULT_OK
    jne .t6_fail
    cmp rdx, 1
    jne .t6_fail
    lea rbx, [rip + mbr_descs]
    cmp qword [rbx + volumes.PartitionDescriptor.sector_count], 131072
    jne .t6_fail
    cmp byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_SUPERFLOPPY
    je .t7
.t6_fail:
    mov edi, '6'
    jmp fail_step

    // ========================================================================
    // Test 7: Pairwise MBR & GPT Overlapping Partition Rejection
    // ========================================================================
.t7:
    // 7a. Overlapping MBR partitions: [2048, 34816) and [30000, 40000) -> STATUS_CORRUPT
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    call crypto.zero_bytes
    lea rbx, [rip + mbr_sector_buf]
    mov byte [rbx + 510], 0x55
    mov byte [rbx + 511], 0xAA
    mov byte [rbx + 446 + 4], 0x0C
    mov dword [rbx + 446 + 8], 2048
    mov dword [rbx + 446 + 12], 32768
    mov byte [rbx + 446 + 16 + 4], 0x0C
    mov dword [rbx + 446 + 16 + 8], 30000
    mov dword [rbx + 446 + 16 + 12], 10000

    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, format.STATUS_CORRUPT
    jne .t7_fail
    test rdx, rdx
    jnz .t7_fail

    // 7b. Exact adjacent non-overlapping boundary [2048, 34816) and [34816, 44816) -> MBR_RESULT_OK, 2
    lea rbx, [rip + mbr_sector_buf]
    mov dword [rbx + 446 + 16 + 8], 34816
    lea rdi, [rip + mbr_sector_buf]
    mov esi, 512
    mov rdx, 100000
    lea rcx, [rip + mbr_descs]
    mov r8, 4
    call volumes.parse_mbr_partitions
    cmp eax, volumes.MBR_RESULT_OK
    jne .t7_fail
    cmp rdx, 2
    jne .t7_fail

    // 7c. Overlapping GPT PartitionDescriptors: [4096, 14096) and [10000, 15000) -> STATUS_CORRUPT
    lea rdi, [rip + mbr_descs]
    mov esi, volumes.PartitionDescriptor.SIZE * 2
    call crypto.zero_bytes
    lea rbx, [rip + mbr_descs]
    mov qword [rbx + volumes.PartitionDescriptor.start_sector], 4096
    mov qword [rbx + volumes.PartitionDescriptor.sector_count], 10000
    mov byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_GPT
    add rbx, volumes.PartitionDescriptor.SIZE
    mov qword [rbx + volumes.PartitionDescriptor.start_sector], 10000
    mov qword [rbx + volumes.PartitionDescriptor.sector_count], 5000
    mov byte [rbx + volumes.PartitionDescriptor.scheme], volumes.SCHEME_GPT

    lea rdi, [rip + mbr_descs]
    mov esi, 2
    call volumes.reject_overlapping_partitions
    cmp eax, format.STATUS_CORRUPT
    jne .t7_fail

    // 7d. u64 overflow in descriptor slice -> STATUS_CORRUPT
    lea rbx, [rip + mbr_descs]
    mov rax, -16
    mov qword [rbx + volumes.PartitionDescriptor.start_sector], rax
    mov qword [rbx + volumes.PartitionDescriptor.sector_count], 32
    lea rdi, [rip + mbr_descs]
    mov esi, 2
    call volumes.reject_overlapping_partitions
    cmp eax, format.STATUS_CORRUPT
    jne .t7_fail

    // 7e. Non-overlapping GPT descriptors: [2048, 4096) and [4096, 53248) -> STATUS_OK
    lea rbx, [rip + mbr_descs]
    mov qword [rbx + volumes.PartitionDescriptor.start_sector], 2048
    mov qword [rbx + volumes.PartitionDescriptor.sector_count], 2048
    add rbx, volumes.PartitionDescriptor.SIZE
    mov qword [rbx + volumes.PartitionDescriptor.start_sector], 4096
    mov qword [rbx + volumes.PartitionDescriptor.sector_count], 49152
    lea rdi, [rip + mbr_descs]
    mov esi, 2
    call volumes.reject_overlapping_partitions
    cmp eax, format.STATUS_OK
    je .t8
.t7_fail:
    mov edi, '7'
    jmp fail_step

    // ========================================================================
    // Test 8: /Volumes OSP v1 ("GSTOR001") Router (Dedup, List, Open, Route, Noexec, RO, Unmount)
    // ========================================================================
.t8:
    lea rdi, [rip + router_buf]
    call volumes.volumes_router_init

    // 8a. Mount 2 volumes both labeled "USB" -> vol_id 1 ("USB", RW) and vol_id 2 ("USB 2", RO)
    lea rdi, [rip + router_buf]
    lea rsi, [rip + str_usb]
    mov edx, 3
    mov ecx, volumes.FILESYSTEM_FAT32
    xor r8d, r8d                            // read_only = 0
    mov r9, 0xAA01                          // mock shim_chan_h 1
    call volumes.volumes_router_mount
    cmp eax, 1
    jne .t8_fail

    lea rdi, [rip + router_buf]
    lea rsi, [rip + str_usb]
    mov edx, 3
    mov ecx, volumes.FILESYSTEM_FAT32
    mov r8d, 1                              // read_only = 1
    mov r9, 0xBB02                          // mock shim_chan_h 2
    call volumes.volumes_router_mount
    cmp eax, 2
    jne .t8_fail

    // 8b. GET_VOLUME_INFO(1) with RIGHT_EXEC included in session_rights -> must strip RIGHT_EXEC & RIGHT_WRITE
    lea rdi, [rip + osp_req_buf]
    mov esi, 256
    call crypto.zero_bytes
    lea rdi, [rip + osp_req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 101
    mov qword [rbx + protocol.MessageHeader.object_id], 1
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_GET_VOLUME_INFO

    lea rbx, [rip + dispatch_buf]
    lea rax, [rip + osp_req_buf]
    mov [rbx + volumes.RouterDispatchContext.request_buffer], rax
    lea rax, [rip + osp_rep_buf]
    mov [rbx + volumes.RouterDispatchContext.reply_buffer], rax
    mov dword [rbx + volumes.RouterDispatchContext.request_bytes], protocol.MessageHeader.SIZE
    mov dword [rbx + volumes.RouterDispatchContext.reply_capacity], 4096
    mov eax, volumes.DEFAULT_VOLUMES_RIGHTS_RW | shim_sdk.RIGHT_EXEC
    mov [rbx + volumes.RouterDispatchContext.session_rights], eax

    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_REPLY_LOCAL
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    cmp dword [rbx + protocol.MessageHeader.status], format.STATUS_OK
    jne .t8_fail
    // Verify active_rights has RIGHT_EXEC == 0 and RIGHT_WRITE == 0
    mov eax, [rbx + protocol.MessageHeader.SIZE + protocol.VolumeInfo.active_rights]
    test eax, shim_sdk.RIGHT_EXEC | shim_sdk.RIGHT_WRITE
    jnz .t8_fail
    // Verify format_name == "volumes" (7 bytes)
    cmp dword [rbx + protocol.MessageHeader.SIZE + protocol.VolumeInfo.format_name_bytes], 7
    jne .t8_fail
    lea rdi, [rbx + protocol.MessageHeader.SIZE + protocol.VolumeInfo.SIZE]
    lea rsi, [rip + str_volumes_fmt]
    mov edx, 7
    call crypto.compare_bytes
    test eax, eax
    jnz .t8_fail

    // 8c. LIST_DIRECTORY(1) -> must return 2 entries: "USB" ((1<<48)|1) and "USB 2" ((2<<48)|1)
    lea rdi, [rip + osp_req_buf]
    mov esi, 256
    call crypto.zero_bytes
    lea rdi, [rip + osp_req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 102
    mov qword [rbx + protocol.MessageHeader.object_id], 1
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_LIST_DIRECTORY
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.ListDirectoryRequest.SIZE

    lea rbx, [rip + dispatch_buf]
    mov dword [rbx + volumes.RouterDispatchContext.request_bytes], protocol.MessageHeader.SIZE + protocol.ListDirectoryRequest.SIZE
    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_REPLY_LOCAL
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    cmp dword [rbx + protocol.MessageHeader.status], format.STATUS_OK
    jne .t8_fail
    cmp dword [rbx + protocol.MessageHeader.auxiliary], 2
    jne .t8_fail

    // Check entry 0: object_id == (1<<48)|1, name == "USB" (3B, padded to 8B -> entry stride = 32+8 = 40)
    lea rbx, [rip + osp_rep_buf + protocol.MessageHeader.SIZE + protocol.DirectoryCursor.SIZE]
    mov rax, 0x0001000000000001
    cmp qword [rbx + protocol.DirectoryListEntry.object_id], rax
    jne .t8_fail
    cmp qword [rbx + protocol.DirectoryListEntry.name_bytes], 3
    jne .t8_fail
    lea rdi, [rbx + protocol.DirectoryListEntry.SIZE]
    lea rsi, [rip + str_usb]
    mov edx, 3
    call crypto.compare_bytes
    test eax, eax
    jnz .t8_fail

    // Check entry 1 at +40: object_id == (2<<48)|1, name == "USB 2" (5B)
    add rbx, protocol.DirectoryListEntry.SIZE + 8
    mov rax, 0x0002000000000001
    cmp qword [rbx + protocol.DirectoryListEntry.object_id], rax
    jne .t8_fail
    cmp qword [rbx + protocol.DirectoryListEntry.name_bytes], 5
    jne .t8_fail
    lea rdi, [rbx + protocol.DirectoryListEntry.SIZE]
    lea rsi, [rip + str_usb2]
    mov edx, 5
    call crypto.compare_bytes
    test eax, eax
    jnz .t8_fail

    // 8d. READ_DIRECTORY_ENTRY_NAME(1, cookie=2) -> returns "USB 2"
    lea rdi, [rip + osp_req_buf]
    mov esi, 256
    call crypto.zero_bytes
    lea rdi, [rip + osp_req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 103
    mov qword [rbx + protocol.MessageHeader.object_id], 1
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_READ_DIRECTORY_ENTRY_NAME
    mov dword [rbx + protocol.MessageHeader.payload_bytes], volumes.VolumesReadDirEntryNameReq.SIZE
    mov qword [rbx + protocol.MessageHeader.SIZE + volumes.VolumesReadDirEntryNameReq.entry_cookie], 2
    mov qword [rbx + protocol.MessageHeader.SIZE + volumes.VolumesReadDirEntryNameReq.byte_offset], 0
    mov qword [rbx + protocol.MessageHeader.SIZE + volumes.VolumesReadDirEntryNameReq.byte_count], 64

    lea rbx, [rip + dispatch_buf]
    mov dword [rbx + volumes.RouterDispatchContext.request_bytes], protocol.MessageHeader.SIZE + volumes.VolumesReadDirEntryNameReq.SIZE
    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_REPLY_LOCAL
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    cmp dword [rbx + protocol.MessageHeader.status], format.STATUS_OK
    jne .t8_fail
    cmp dword [rbx + protocol.MessageHeader.payload_bytes], 5
    jne .t8_fail
    lea rdi, [rbx + protocol.MessageHeader.SIZE]
    lea rsi, [rip + str_usb2]
    mov edx, 5
    call crypto.compare_bytes
    test eax, eax
    jnz .t8_fail

    // 8e. OPEN_CHILD(1, "USB") -> returns (1 << 48) | 1 with RIGHT_EXEC stripped
    lea rdi, [rip + osp_req_buf]
    mov esi, 256
    call crypto.zero_bytes
    lea rdi, [rip + osp_req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 104
    mov qword [rbx + protocol.MessageHeader.object_id], 1
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_OPEN_CHILD
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.OpenChildRequest.SIZE + 3
    mov qword [rbx + protocol.MessageHeader.SIZE + protocol.OpenChildRequest.name + protocol.NameSpan.byte_count], 3
    lea rdi, [rbx + protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE]
    lea rsi, [rip + str_usb]
    mov edx, 3
    call crypto.copy_bytes

    lea rbx, [rip + dispatch_buf]
    mov dword [rbx + volumes.RouterDispatchContext.request_bytes], protocol.MessageHeader.SIZE + protocol.OpenChildRequest.SIZE + 3
    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_REPLY_LOCAL
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    cmp dword [rbx + protocol.MessageHeader.status], format.STATUS_OK
    jne .t8_fail
    mov rax, 0x0001000000000001
    cmp qword [rbx + protocol.MessageHeader.object_id], rax
    jne .t8_fail
    mov eax, [rbx + protocol.MessageHeader.SIZE + protocol.ObjectInfo.effective_rights]
    test eax, shim_sdk.RIGHT_EXEC
    jnz .t8_fail

    // 8f. OPEN_CHILD(1, "USB") with requested_rights = RIGHT_EXEC -> STATUS_ACCESS_DENIED
    lea rbx, [rip + osp_req_buf]
    mov dword [rbx + protocol.MessageHeader.SIZE + protocol.OpenChildRequest.requested_rights], shim_sdk.RIGHT_EXEC
    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_REPLY_LOCAL
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    cmp dword [rbx + protocol.MessageHeader.status], format.STATUS_ACCESS_DENIED
    jne .t8_fail

    // 8g. CREATE_OBJECT on /Volumes root (object_id == 1) -> STATUS_READ_ONLY
    lea rdi, [rip + osp_req_buf]
    mov esi, 256
    call crypto.zero_bytes
    lea rdi, [rip + osp_req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 105
    mov qword [rbx + protocol.MessageHeader.object_id], 1
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_CREATE_OBJECT
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.CreateObjectRequest.SIZE

    lea rbx, [rip + dispatch_buf]
    mov dword [rbx + volumes.RouterDispatchContext.request_bytes], protocol.MessageHeader.SIZE + protocol.CreateObjectRequest.SIZE
    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_REPLY_LOCAL
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    cmp dword [rbx + protocol.MessageHeader.status], volumes.STATUS_READ_ONLY
    jne .t8_fail

    // 8h. Composite object_id routing round-trip: GET_OBJECT_INFO((1<<48)|42) -> FORWARD_SHIM + reply rewrite
    lea rdi, [rip + osp_req_buf]
    mov esi, 256
    call crypto.zero_bytes
    lea rdi, [rip + osp_req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 106
    mov rax, 0x000100000000002A             // (1 << 48) | 42
    mov qword [rbx + protocol.MessageHeader.object_id], rax
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_GET_OBJECT_INFO

    lea rbx, [rip + dispatch_buf]
    mov dword [rbx + volumes.RouterDispatchContext.request_bytes], protocol.MessageHeader.SIZE
    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_FORWARD_SHIM
    jne .t8_fail
    lea rbx, [rip + dispatch_buf]
    cmp dword [rbx + volumes.RouterDispatchContext.out_target_vol_id], 1
    jne .t8_fail
    cmp qword [rbx + volumes.RouterDispatchContext.out_shim_chan_h], 0xAA01
    jne .t8_fail
    // Request header object_id MUST be rewritten to child_id == 42!
    lea rbx, [rip + osp_req_buf]
    cmp qword [rbx + protocol.MessageHeader.object_id], 42
    jne .t8_fail

    // Simulate shim reply for child_id=42 (with rogue RIGHT_EXEC set by untrusted shim!)
    lea rdi, [rip + osp_rep_buf]
    mov esi, protocol.MessageHeader.SIZE + protocol.ObjectInfo.SIZE
    call crypto.zero_bytes
    lea rdi, [rip + osp_rep_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_rep_buf]
    mov qword [rbx + protocol.MessageHeader.object_id], 42
    mov dword [rbx + protocol.MessageHeader.status], format.STATUS_OK
    mov qword [rbx + protocol.MessageHeader.SIZE + protocol.ObjectInfo.object_id], 42
    mov qword [rbx + protocol.MessageHeader.SIZE + protocol.ObjectInfo.parent_object_id], 1
    mov eax, volumes.DEFAULT_VOLUMES_RIGHTS_RW | shim_sdk.RIGHT_EXEC
    mov dword [rbx + protocol.MessageHeader.SIZE + protocol.ObjectInfo.effective_rights], eax

    mov edi, 1
    mov esi, protocol.OPERATION_GET_OBJECT_INFO
    lea rdx, [rip + osp_rep_buf]
    mov ecx, protocol.MessageHeader.SIZE + protocol.ObjectInfo.SIZE
    call volumes.volumes_router_rewrite_shim_reply
    cmp eax, format.STATUS_OK
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    mov rax, 0x000100000000002A
    cmp qword [rbx + protocol.MessageHeader.object_id], rax
    jne .t8_fail
    cmp qword [rbx + protocol.MessageHeader.SIZE + protocol.ObjectInfo.object_id], rax
    jne .t8_fail
    mov rax, 0x0001000000000001
    cmp qword [rbx + protocol.MessageHeader.SIZE + protocol.ObjectInfo.parent_object_id], rax
    jne .t8_fail
    mov eax, [rbx + protocol.MessageHeader.SIZE + protocol.ObjectInfo.effective_rights]
    test eax, shim_sdk.RIGHT_EXEC
    jnz .t8_fail

    // 8i. Unmount vol_id 1 -> LIST_DIRECTORY(1) returns only 1 entry ("USB 2")!
    lea rdi, [rip + router_buf]
    mov esi, 1
    call volumes.volumes_router_unmount
    cmp eax, format.STATUS_OK
    jne .t8_fail

    lea rdi, [rip + osp_req_buf]
    mov esi, 256
    call crypto.zero_bytes
    lea rdi, [rip + osp_req_buf]
    call protocol.write_protocol_magic
    lea rbx, [rip + osp_req_buf]
    mov qword [rbx + protocol.MessageHeader.request_id], 107
    mov qword [rbx + protocol.MessageHeader.object_id], 1
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_LIST_DIRECTORY
    mov dword [rbx + protocol.MessageHeader.payload_bytes], protocol.ListDirectoryRequest.SIZE

    lea rbx, [rip + dispatch_buf]
    mov dword [rbx + volumes.RouterDispatchContext.request_bytes], protocol.MessageHeader.SIZE + protocol.ListDirectoryRequest.SIZE
    lea rdi, [rip + router_buf]
    lea rsi, [rip + dispatch_buf]
    call volumes.volumes_router_handle_request
    cmp eax, volumes.ROUTER_ACTION_REPLY_LOCAL
    jne .t8_fail
    lea rbx, [rip + osp_rep_buf]
    cmp dword [rbx + protocol.MessageHeader.status], format.STATUS_OK
    jne .t8_fail
    cmp dword [rbx + protocol.MessageHeader.auxiliary], 1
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

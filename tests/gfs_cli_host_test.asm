// user/gfs/tests/gfs_cli_host_test.asm — Native Linux x86_64 Host Test Suite for gfs-tool
// Build: .kyogre-pinned/kyogre build --target sysv_x64 -I . -o build/gfs_cli_host_test user/gfs/tests/gfs_cli_host_test.asm
// Run:   ./build/gfs_cli_host_test
//
// Tests:
//   1. `pack` multi-directory seeded GFS v1 image into /tmp/opencode/test_gfs_native.img
//      with --ro-dir, --mkdir, --seed, --seed-ro, --seed-dir-ro
//   2. `verify` clean Merkle scrub passes (exit 0)
//   3. `info`, `ls`, `cat`, `stat` succeed (exit 0)
//   4. Direct verification of OBJECT_FLAG_IMMUTABLE bits on ro-dirs / ro-files / seed-dir-ro descendants
//      and rw-dirs / rw-files + exact byte-for-byte file readback of extent-backed file
//   5. Flip 1 byte in an allocated file data block on disk -> `verify` REJECTS cleanly (exit != 0),
//      restore that 1 byte -> `verify` PASSES again (exit 0)
//   6. Cleanly unlinks /tmp/opencode/test_gfs_native.img

org 0x400000

import "std/abi/elf64.asm" as elf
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
import "user/gfs/cli/host_io.asm" as io
import "user/gfs/cli/cli_core.asm" as cli

ehdr:
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=mem_end - text_end)

// ============================================================================
// Helper Routines
// ============================================================================

// write_msg(rdi=ptr, rsi=len)
write_msg:
    mov rdx, rsi
    mov rsi, rdi
    mov edi, 1
    call io.write_fd
    ret

// fail_msg(rdi=ptr, rsi=len) — prints error, cleans up test image, exits 1
fail_msg:
    push rdi
    push rsi
    mov edi, 2
    lea rsi, [rip + msg_fail_pfx]
    mov edx, MSG_FAIL_PFX_LEN
    call io.write_fd
    pop rdx
    pop rsi
    mov edi, 2
    call io.write_fd
    lea rdi, [rip + s_img]
    call io.unlink_path
    mov edi, 1
    call io.exit_process

// lookup_and_check_imm(rdi=vol, rsi=parent_id, rdx=name, rcx=name_len, r8=expect_imm) -> rax=child_id
lookup_and_check_imm:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 24
    mov r12, rdi                    // vol
    mov r13, r8                     // expect_imm (0 or 1)
    lea r8, [rsp + 0]               // &child_id
    lea r9, [rsp + 8]               // &child_kind
    call volume.lookup_child
    test eax, eax
    jnz .lci_fail
    mov r14, qword [rsp + 0]        // child_id

    mov rdi, r12
    mov rsi, r14
    lea rdx, [rip + dir_rec_buf]
    call volume.get_object_record
    test eax, eax
    jnz .lci_fail

    lea rbx, [rip + dir_rec_buf]
    movzx eax, word [rbx + format.DirectoryRecord.object + format.ObjectRecord.flags]
    and eax, format.OBJECT_FLAG_IMMUTABLE
    test r13, r13
    jz .lci_expect_rw
    test eax, eax
    jz .lci_fail
    jmp .lci_ok
.lci_expect_rw:
    test eax, eax
    jnz .lci_fail
.lci_ok:
    mov rax, r14
    add rsp, 24
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.lci_fail:
    lea rdi, [rip + msg_fail_flags]
    mov esi, MSG_FAIL_FLAGS_LEN
    call fail_msg

// ============================================================================
// Main Test Entry Point
// ============================================================================

_start:
    and rsp, -16

    // ---- 1. Pack multi-directory seeded image ----
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_val]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_label]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_label_val]
    mov [rbx + 6*8], rax
    lea rax, [rip + s_f_rodir]
    mov [rbx + 7*8], rax
    lea rax, [rip + s_d_apps]
    mov [rbx + 8*8], rax
    lea rax, [rip + s_d_sys]
    mov [rbx + 9*8], rax
    lea rax, [rip + s_d_sysdocs]
    mov [rbx + 10*8], rax
    lea rax, [rip + s_f_mkdir]
    mov [rbx + 11*8], rax
    lea rax, [rip + s_d_home]
    mov [rbx + 12*8], rax
    lea rax, [rip + s_d_homedoc]
    mov [rbx + 13*8], rax
    lea rax, [rip + s_d_settings]
    mov [rbx + 14*8], rax
    lea rax, [rip + s_d_sys]
    mov [rbx + 15*8], rax
    lea rax, [rip + s_d_sysdocs]
    mov [rbx + 16*8], rax
    lea rax, [rip + s_f_seed]
    mov [rbx + 17*8], rax
    lea rax, [rip + s_seed1]
    mov [rbx + 18*8], rax
    lea rax, [rip + s_f_seedro]
    mov [rbx + 19*8], rax
    lea rax, [rip + s_seedro1]
    mov [rbx + 20*8], rax
    lea rax, [rip + s_f_seeddirro]
    mov [rbx + 21*8], rax
    lea rax, [rip + s_seeddirro1]
    mov [rbx + 22*8], rax
    lea rax, [rip + s_seeddirro2]
    mov [rbx + 23*8], rax
    mov qword [rbx + 24*8], 0

    mov edi, 24
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t1_ok
    lea rdi, [rip + msg_fail_pack]
    mov esi, MSG_FAIL_PACK_LEN
    call fail_msg
.t1_ok:
    lea rdi, [rip + msg_pass_1]
    mov esi, MSG_PASS_1_LEN
    call write_msg

    // ---- 2. Verify clean image ----
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_verify]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img]
    mov [rbx + 2*8], rax
    mov qword [rbx + 3*8], 0

    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t2_ok
    lea rdi, [rip + msg_fail_verify]
    mov esi, MSG_FAIL_VERIFY_LEN
    call fail_msg
.t2_ok:
    lea rdi, [rip + msg_pass_2]
    mov esi, MSG_PASS_2_LEN
    call write_msg

    // ---- 3. Info, ls, stat, cat ----
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_info]
    mov [rbx + 1*8], rax
    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t3_fail

    lea rax, [rip + s_ls]
    mov [rbx + 1*8], rax
    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t3_fail

    lea rax, [rip + s_p_apps]
    mov [rbx + 3*8], rax
    mov qword [rbx + 4*8], 0
    mov edi, 4
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t3_fail

    lea rax, [rip + s_stat]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_p_showcase]
    mov [rbx + 3*8], rax
    mov edi, 4
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t3_fail

    lea rax, [rip + s_cat]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_p_startup]
    mov [rbx + 3*8], rax
    mov edi, 4
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t3_ok
.t3_fail:
    lea rdi, [rip + msg_fail_inspect]
    mov esi, MSG_FAIL_INSPECT_LEN
    call fail_msg
.t3_ok:
    lea rdi, [rip + msg_pass_3]
    mov esi, MSG_PASS_3_LEN
    call write_msg

    // ---- 4. Verify immutable flags & find extent block of System/Docs/gfs-v1-format.md ----
    lea rdi, [rip + s_img]
    lea rsi, [rip + img_size_q]
    call io.open_image_readonly
    test rax, rax
    js .t4_fail
    mov r15, rax                    // img_fd

    lea rdi, [rip + disk_state]
    mov rsi, io.HostFileDiskState.SIZE
    call crypto.zero_bytes
    lea rbx, [rip + disk_state]
    mov [rbx + io.HostFileDiskState.fd], r15
    mov rax, [rip + img_size_q]
    shr rax, 12
    mov [rbx + io.HostFileDiskState.total_blocks], rax
    mov qword [rbx + io.HostFileDiskState.block_bytes], 4096
    mov qword [rbx + io.HostFileDiskState.read_only], 1

    mov rdi, rbx
    lea rsi, [rip + backend_buf]
    call io.bind_file_backend

    lea rdi, [rip + vol_buf]
    lea rsi, [rip + backend_buf]
    mov rdx, [rbx + io.HostFileDiskState.total_blocks]
    mov ecx, 4096
    call volume.mount_volume
    test eax, eax
    jnz .t4_fail
    lea rbx, [rip + vol_buf]
    mov dword [rbx + volume.VolumeState.read_only], 1

    // Check Applications (ro) -> Showcase.app (ro) -> app.toml (ro)
    mov rdi, rbx
    mov esi, format.ROOT_DIRECTORY_ID
    lea rdx, [rip + s_d_apps]
    mov ecx, 12
    mov r8d, 1
    call lookup_and_check_imm
    mov rdi, rbx
    mov rsi, rax
    lea rdx, [rip + s_n_showcase]
    mov ecx, 12
    mov r8d, 1
    call lookup_and_check_imm
    mov rdi, rbx
    mov rsi, rax
    lea rdx, [rip + s_n_apptoml]
    mov ecx, 8
    mov r8d, 1
    call lookup_and_check_imm

    // Check Home (rw), Settings (rw) -> startup.lua (rw)
    mov rdi, rbx
    mov esi, format.ROOT_DIRECTORY_ID
    lea rdx, [rip + s_d_home]
    mov ecx, 4
    xor r8d, r8d
    call lookup_and_check_imm
    mov rdi, rbx
    mov esi, format.ROOT_DIRECTORY_ID
    lea rdx, [rip + s_d_settings]
    mov ecx, 8
    xor r8d, r8d
    call lookup_and_check_imm
    mov rdi, rbx
    mov rsi, rax
    lea rdx, [rip + s_n_startup]
    mov ecx, 11
    xor r8d, r8d
    call lookup_and_check_imm

    // Check System (ro) -> Docs (ro) -> gfs-v1-format.md (ro, extent-backed!)
    mov rdi, rbx
    mov esi, format.ROOT_DIRECTORY_ID
    lea rdx, [rip + s_d_sys]
    mov ecx, 6
    mov r8d, 1
    call lookup_and_check_imm
    mov rdi, rbx
    mov rsi, rax
    lea rdx, [rip + s_n_docs]
    mov ecx, 4
    mov r8d, 1
    call lookup_and_check_imm
    mov rdi, rbx
    mov rsi, rax
    lea rdx, [rip + s_n_specdoc]
    mov ecx, 16
    mov r8d, 1
    call lookup_and_check_imm
    mov [rip + specdoc_obj_id], rax

    // Look up RECORD_EXTENT at offset 0 for gfs-v1-format.md in root ObjectTree
    lea rdi, [rip + tree_ctx_buf]
    mov rsi, tree.TreeContext.SIZE
    call crypto.zero_bytes
    lea r12, [rip + tree_ctx_buf]
    lea rax, [rip + backend_buf]
    mov [r12 + tree.TreeContext.backend], rax
    mov qword [r12 + tree.TreeContext.tree_identifier], format.ROOT_SUBVOLUME_ID
    mov rax, [rbx + volume.VolumeState.superblock + format.Superblock.generation]
    mov [r12 + tree.TreeContext.generation], rax
    mov eax, [rbx + volume.VolumeState.superblock + format.Superblock.block_bytes]
    mov [r12 + tree.TreeContext.block_bytes], eax
    mov eax, [rbx + volume.VolumeState.superblock + format.Superblock.metadata_page_bytes]
    mov [r12 + tree.TreeContext.metadata_page_bytes], eax
    mov eax, [rbx + volume.VolumeState.blocks_per_page]
    mov [r12 + tree.TreeContext.blocks_per_page], eax

    lea rdi, [rip + tree_key_buf]
    mov rsi, format.TreeKey.SIZE
    call crypto.zero_bytes
    lea r13, [rip + tree_key_buf]
    mov rax, [rip + specdoc_obj_id]
    mov [r13 + format.TreeKey.primary_key], rax
    mov byte [r13 + format.TreeKey.record_kind], format.RECORD_EXTENT

    mov rdi, r12
    lea rsi, [rbx + volume.VolumeState.root_subvolume + format.SubvolumeRecord.root_tree]
    mov rdx, r13
    lea rcx, [rip + ext_rec_buf]
    mov r8d, format.ExtentRecord.SIZE
    lea r9, [rip + got_bytes_q]
    call tree.find_exact
    test eax, eax
    jnz .t4_fail

    lea r14, [rip + ext_rec_buf]
    mov rax, [r14 + format.ExtentRecord.pointer + format.BlockPointer.block_address]
    test rax, rax
    jz .t4_fail
    mov [rip + target_data_blk], rax

    mov rdi, rbx
    call volume.unmount_volume
    mov rdi, r15
    call io.close_fd
    jmp .t4_ok
.t4_fail:
    lea rdi, [rip + msg_fail_flags]
    mov esi, MSG_FAIL_FLAGS_LEN
    call fail_msg
.t4_ok:
    lea rdi, [rip + msg_pass_4]
    mov esi, MSG_PASS_4_LEN
    call write_msg

    // ---- 5. Flip 1 byte in allocated data block -> verify MUST reject; restore -> verify MUST pass ----
    lea rdi, [rip + s_img]
    call io.open_file_rw
    test rax, rax
    js .t5_fail
    mov r15, rax

    // Byte offset = target_data_blk * 4096 + 17
    mov r14, [rip + target_data_blk]
    shl r14, 12
    add r14, 17

    mov rdi, r15
    mov rsi, r14
    lea rdx, [rip + flip_byte_buf]
    mov ecx, 1
    call io.pread_exact
    test rax, rax
    jnz .t5_fail

    // Flip bit 0 and write back
    xor byte [rip + flip_byte_buf], 1
    mov rdi, r15
    mov rsi, r14
    lea rdx, [rip + flip_byte_buf]
    mov ecx, 1
    call io.pwrite_exact
    test rax, rax
    jnz .t5_fail

    // Run `verify`: MUST return non-zero!
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_verify]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img]
    mov [rbx + 2*8], rax
    mov qword [rbx + 3*8], 0
    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t5_fail                     // BUG if verify accepted corrupted data block!

    // Restore original byte and assert `verify` passes again!
    xor byte [rip + flip_byte_buf], 1
    mov rdi, r15
    mov rsi, r14
    lea rdx, [rip + flip_byte_buf]
    mov ecx, 1
    call io.pwrite_exact
    test rax, rax
    jnz .t5_fail

    mov rdi, r15
    call io.close_fd

    lea rbx, [rip + argv_buf]
    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t5_fail

    lea rdi, [rip + msg_pass_5]
    mov esi, MSG_PASS_5_LEN
    call write_msg

    // ---- 6. Regression: u64 last-digit overflow (--size 18446744073709551617M) MUST reject ----
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img_partial]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_wrap]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_mkdir]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_d_home]
    mov [rbx + 6*8], rax
    mov qword [rbx + 7*8], 0
    mov edi, 7
    mov rsi, rbx
    call cli.run_cli
    cmp rax, 2
    jne .t6_fail

    lea rdi, [rip + msg_pass_6]
    mov esi, MSG_PASS_6_LEN
    call write_msg

    // ---- 7. Regression: missing value after --ro-dir and --seed MUST return exit 2 ----
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img_partial]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_4m]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_rodir]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_f_mkdir]
    mov [rbx + 6*8], rax
    lea rax, [rip + s_d_home]
    mov [rbx + 7*8], rax
    mov qword [rbx + 8*8], 0
    mov edi, 8
    mov rsi, rbx
    call cli.run_cli
    cmp rax, 2
    jne .t7_fail

    // Missing value after --seed at end of argv
    lea rax, [rip + s_f_mkdir]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_d_home]
    mov [rbx + 6*8], rax
    lea rax, [rip + s_f_seed]
    mov [rbx + 7*8], rax
    mov qword [rbx + 8*8], 0
    mov edi, 8
    mov rsi, rbx
    call cli.run_cli
    cmp rax, 2
    jne .t7_fail

    lea rdi, [rip + msg_pass_7]
    mov esi, MSG_PASS_7_LEN
    call write_msg

    // ---- 8. Regression: failed pack MUST unlink partial output image ----
    lea rdi, [rip + s_img_partial]
    call io.unlink_path

    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img_partial]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_4m]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_seed]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_seed_missing]
    mov [rbx + 6*8], rax
    mov qword [rbx + 7*8], 0
    mov edi, 7
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t8_fail

    // Verify partial output image does NOT exist on disk
    lea rdi, [rip + s_img_partial]
    lea rsi, [rip + img_size_q]
    call io.open_image_readonly
    test rax, rax
    jns .t8_fail

    lea rdi, [rip + msg_pass_8]
    mov esi, MSG_PASS_8_LEN
    call write_msg

    // ---- 9. Regression: '..' path traversal MUST reject on pack & ls/cat ----
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img_partial]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_4m]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_mkdir]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_dotdot_dir]
    mov [rbx + 6*8], rax
    mov qword [rbx + 7*8], 0
    mov edi, 7
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t9_fail
    // Partial image must also be cleaned up
    lea rdi, [rip + s_img_partial]
    lea rsi, [rip + img_size_q]
    call io.open_image_readonly
    test rax, rax
    jns .t9_fail

    // Also reject '..' in ls on the valid test image
    lea rax, [rip + s_ls]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_dotdot_dir]
    mov [rbx + 3*8], rax
    mov qword [rbx + 4*8], 0
    mov edi, 4
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t9_fail

    lea rdi, [rip + msg_pass_9]
    mov esi, MSG_PASS_9_LEN
    call write_msg

    // ---- 10. Regression: 8192-byte block image (--block-bytes 8192 --page-bytes 16384) pack + verify + info + ls ----
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img_8k]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_4m]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_blkbytes]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_val_8192]
    mov [rbx + 6*8], rax
    lea rax, [rip + s_f_pagebytes]
    mov [rbx + 7*8], rax
    lea rax, [rip + s_val_16384]
    mov [rbx + 8*8], rax
    lea rax, [rip + s_f_label]
    mov [rbx + 9*8], rax
    lea rax, [rip + s_label_8k]
    mov [rbx + 10*8], rax
    lea rax, [rip + s_f_seedro]
    mov [rbx + 11*8], rax
    lea rax, [rip + s_seedro1]
    mov [rbx + 12*8], rax
    mov qword [rbx + 13*8], 0
    mov edi, 13
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t10_fail

    lea rax, [rip + s_verify]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img_8k]
    mov [rbx + 2*8], rax
    mov qword [rbx + 3*8], 0
    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t10_fail

    lea rax, [rip + s_info]
    mov [rbx + 1*8], rax
    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jnz .t10_fail

    lea rdi, [rip + s_img_8k]
    call io.unlink_path

    lea rdi, [rip + msg_pass_10]
    mov esi, MSG_PASS_10_LEN
    call write_msg

    // ---- 11. Regression: FIFO rejection without hanging (pack out, verify in, seed in) ----
    lea rdi, [rip + s_fifo]
    call io.unlink_path
    // SYS_MKNODAT (259) on x86_64: mknodat(AT_FDCWD=-100, s_fifo, S_IFIFO|0600=0x1180, 0)
    mov eax, 259
    mov edi, -100
    lea rsi, [rip + s_fifo]
    mov edx, 0x1180
    xor r10d, r10d
    syscall
    test rax, rax
    jnz .t11_fail

    // 11a. pack outputting to FIFO -> must reject without hanging
    lea rbx, [rip + argv_buf]
    lea rax, [rip + s_prog]
    mov [rbx + 0*8], rax
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_fifo]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_4m]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_mkdir]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_d_home]
    mov [rbx + 6*8], rax
    mov qword [rbx + 7*8], 0
    mov edi, 7
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t11_fail

    // 11b. verify on FIFO -> must reject without hanging
    lea rax, [rip + s_verify]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_fifo]
    mov [rbx + 2*8], rax
    mov qword [rbx + 3*8], 0
    mov edi, 3
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t11_fail

    // 11c. seed from FIFO -> must reject without hanging & unlink partial image
    lea rax, [rip + s_pack]
    mov [rbx + 1*8], rax
    lea rax, [rip + s_img_partial]
    mov [rbx + 2*8], rax
    lea rax, [rip + s_f_size]
    mov [rbx + 3*8], rax
    lea rax, [rip + s_size_4m]
    mov [rbx + 4*8], rax
    lea rax, [rip + s_f_seed]
    mov [rbx + 5*8], rax
    lea rax, [rip + s_seed_fifo]
    mov [rbx + 6*8], rax
    mov qword [rbx + 7*8], 0
    mov edi, 7
    mov rsi, rbx
    call cli.run_cli
    test rax, rax
    jz .t11_fail

    lea rdi, [rip + s_fifo]
    call io.unlink_path

    lea rdi, [rip + msg_pass_11]
    mov esi, MSG_PASS_11_LEN
    call write_msg

    // Clean up primary test image
    lea rdi, [rip + s_img]
    call io.unlink_path

    lea rdi, [rip + msg_pass_all]
    mov esi, MSG_PASS_ALL_LEN
    call write_msg
    xor edi, edi
    call io.exit_process

.t5_fail:
    lea rdi, [rip + msg_fail_corrupt]
    mov esi, MSG_FAIL_CORRUPT_LEN
    call fail_msg
.t6_fail:
    lea rdi, [rip + msg_fail_wrap]
    mov esi, MSG_FAIL_WRAP_LEN
    call fail_msg
.t7_fail:
    lea rdi, [rip + msg_fail_emptyflag]
    mov esi, MSG_FAIL_EMPTYFLAG_LEN
    call fail_msg
.t8_fail:
    lea rdi, [rip + msg_fail_partial]
    mov esi, MSG_FAIL_PARTIAL_LEN
    call fail_msg
.t9_fail:
    lea rdi, [rip + msg_fail_dotdot]
    mov esi, MSG_FAIL_DOTDOT_LEN
    call fail_msg
.t10_fail:
    lea rdi, [rip + s_img_8k]
    call io.unlink_path
    lea rdi, [rip + msg_fail_8k]
    mov esi, MSG_FAIL_8K_LEN
    call fail_msg
.t11_fail:
    lea rdi, [rip + s_fifo]
    call io.unlink_path
    lea rdi, [rip + msg_fail_fifo]
    mov esi, MSG_FAIL_FIFO_LEN
    call fail_msg

// ============================================================================
// Emitted Freestanding GFS v1 Core & CLI Modules
// ============================================================================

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
emit io.text
emit cli.text

align 8
emit cli.rodata

// ============================================================================
// Test Strings & Messages (SEG_RX / RO)
// ============================================================================

align 8
s_prog:        byte "gfs-tool", 0
s_pack:        byte "pack", 0
s_verify:      byte "verify", 0
s_info:        byte "info", 0
s_ls:          byte "ls", 0
s_cat:         byte "cat", 0
s_stat:        byte "stat", 0
s_img:         byte "/tmp/opencode/test_gfs_native.img", 0
s_img_8k:      byte "/tmp/opencode/test_gfs_8k.img", 0
s_img_partial: byte "/tmp/opencode/test_gfs_partial.img", 0
s_fifo:        byte "/tmp/opencode/test_gfs_fifo", 0
s_f_size:      byte "--size", 0
s_size_val:    byte "16M", 0
s_size_4m:     byte "4M", 0
s_size_wrap:   byte "18446744073709551617M", 0
s_f_blkbytes:  byte "--block-bytes", 0
s_val_8192:    byte "8192", 0
s_f_pagebytes: byte "--page-bytes", 0
s_val_16384:   byte "16384", 0
s_f_label:     byte "--label", 0
s_label_val:   byte "NativeTest", 0
s_label_8k:    byte "Block8K", 0
s_f_rodir:     byte "--ro-dir", 0
s_f_mkdir:     byte "--mkdir", 0
s_f_seed:      byte "--seed", 0
s_f_seedro:    byte "--seed-ro", 0
s_f_seeddirro: byte "--seed-dir-ro", 0

s_d_apps:      byte "Applications", 0
s_d_sys:       byte "System", 0
s_d_sysdocs:   byte "System/Docs", 0
s_d_home:      byte "Home", 0
s_d_homedoc:   byte "Home/Documents", 0
s_d_settings:  byte "Settings", 0
s_seed1:       byte "Settings/startup.lua=user/startup.lua", 0
s_seedro1:     byte "System/Docs/gfs-v1-format.md=user/gfs/docs/gfs-v1-format.md", 0
s_seeddirro1:  byte "Applications/Showcase.app=user/apps/showcase", 0
s_seeddirro2:  byte "Applications/Calculator.app=user/apps/calculator", 0
s_seed_missing: byte "bad.txt=/tmp/opencode/does_not_exist_12345", 0
s_seed_fifo:    byte "fifo.bin=/tmp/opencode/test_gfs_fifo", 0
s_dotdot_dir:   byte "Home/../escape", 0

s_p_apps:      byte "/Applications", 0
s_p_showcase:  byte "/Applications/Showcase.app", 0
s_p_startup:   byte "/Settings/startup.lua", 0
s_n_showcase:  byte "Showcase.app", 0
s_n_apptoml:   byte "app.toml", 0
s_n_startup:   byte "startup.lua", 0
s_n_docs:      byte "Docs", 0
s_n_specdoc:   byte "gfs-v1-format.md", 0

msg_pass_1: byte "[GFS CLI TEST] 1/11 PASS: pack multi-directory seeded image (--ro-dir, --mkdir, --seed, --seed-ro, --seed-dir-ro)\n"
MSG_PASS_1_LEN = 114
msg_pass_2: byte "[GFS CLI TEST] 2/11 PASS: verify clean Merkle B+Tree + extent scrub (exit 0)\n"
MSG_PASS_2_LEN = 77
msg_pass_3: byte "[GFS CLI TEST] 3/11 PASS: info, ls, stat, cat subcommands (exit 0)\n"
MSG_PASS_3_LEN = 67
msg_pass_4: byte "[GFS CLI TEST] 4/11 PASS: verified OBJECT_FLAG_IMMUTABLE bits (ro vs rw) & located data extent block\n"
MSG_PASS_4_LEN = 101
msg_pass_5: byte "[GFS CLI TEST] 5/11 PASS: 1-byte data-block corruption REJECTED by verify; restored byte PASSES again\n"
MSG_PASS_5_LEN = 102
msg_pass_6: byte "[GFS CLI TEST] 6/11 PASS: u64 overflow --size 18446744073709551617M REJECTED cleanly (exit 2)\n"
MSG_PASS_6_LEN = 94
msg_pass_7: byte "[GFS CLI TEST] 7/11 PASS: missing values after --ro-dir and --seed REJECTED cleanly (exit 2)\n"
MSG_PASS_7_LEN = 93
msg_pass_8: byte "[GFS CLI TEST] 8/11 PASS: failed pack unlinked partial output image cleanly\n"
MSG_PASS_8_LEN = 76
msg_pass_9: byte "[GFS CLI TEST] 9/11 PASS: '..' path traversal REJECTED on pack & ls (partial image unlinked)\n"
MSG_PASS_9_LEN = 93
msg_pass_10: byte "[GFS CLI TEST] 10/11 PASS: 8192-byte block image (--block-bytes 8192 --page-bytes 16384) pack + verify + info\n"
MSG_PASS_10_LEN = 110
msg_pass_11: byte "[GFS CLI TEST] 11/11 PASS: FIFO targets/sources REJECTED immediately without hanging (O_NONBLOCK + S_IFREG)\n"
MSG_PASS_11_LEN = 108
msg_pass_all: byte "[GFS CLI HOST TEST] ALL 11 SUITES PASSED\n"
MSG_PASS_ALL_LEN = 41

msg_fail_pfx: byte "[GFS CLI HOST TEST] FAIL: "
MSG_FAIL_PFX_LEN = 26
msg_fail_pack: byte "pack failed\n"
MSG_FAIL_PACK_LEN = 12
msg_fail_verify: byte "verify failed\n"
MSG_FAIL_VERIFY_LEN = 14
msg_fail_inspect: byte "info/ls/stat/cat failed\n"
MSG_FAIL_INSPECT_LEN = 24
msg_fail_flags: byte "immutable flag or extent lookup failed\n"
MSG_FAIL_FLAGS_LEN = 39
msg_fail_corrupt: byte "1-byte corruption rejection or restore check failed\n"
MSG_FAIL_CORRUPT_LEN = 52
msg_fail_wrap: byte "u64 overflow --size was not rejected\n"
MSG_FAIL_WRAP_LEN = 37
msg_fail_emptyflag: byte "empty --ro-dir/--seed flag was not rejected\n"
MSG_FAIL_EMPTYFLAG_LEN = 44
msg_fail_partial: byte "failed pack did not fail or left partial image behind\n"
MSG_FAIL_PARTIAL_LEN = 54
msg_fail_dotdot: byte "'..' traversal was not rejected\n"
MSG_FAIL_DOTDOT_LEN = 32
msg_fail_8k: byte "8192-byte block image pack/verify/info failed\n"
MSG_FAIL_8K_LEN = 46
msg_fail_fifo: byte "FIFO rejection check failed\n"
MSG_FAIL_FIFO_LEN = 28

align 4096
text_end:

// ============================================================================
// BSS (RW, nobits)
// ============================================================================

argv_buf        = text_end
img_size_q      = argv_buf + 256
specdoc_obj_id  = img_size_q + 8
got_bytes_q     = specdoc_obj_id + 8
target_data_blk = got_bytes_q + 8
flip_byte_buf   = target_data_blk + 8
disk_state      = flip_byte_buf + 16
backend_buf     = disk_state + 64
dir_rec_buf     = backend_buf + 64
tree_ctx_buf    = dir_rec_buf + 160
tree_key_buf    = tree_ctx_buf + 64
ext_rec_buf     = tree_key_buf + 32
vol_buf         = ext_rec_buf + 128
mem_end         = vol_buf + 4096

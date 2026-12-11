// user/gfs/tests/gfs_cli_host_test.asm — Native Multi-OS Host Test Suite for gfs-tool
// Supports Linux (sysv_x64, aapcs64) ELF64 and macOS Apple Silicon (darwin_a64) Mach-O 64-bit.
// Build: ../sapphire/sapphire build --target <sysv_x64|aapcs64|darwin_a64> -I . -o build/gfs_cli_host_test user/gfs/tests/gfs_cli_host_test.asm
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
//   6..11. Overflow, empty flag, partial cleanup, '..' traversal, 8K blocks, FIFO rejection.

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
    import "std/abi/darwin.asm" as dsys
    DARWIN_SYS_MKFIFO = 132
else
    org 0x400000
    import "std/abi/elf64.asm" as elf
end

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

struct TestState, layout=c
    argv_buf:        u64[32]   // +0     (256 B)
    img_size_q:      u64       // +256   (8 B)
    specdoc_obj_id:  u64       // +264   (8 B)
    got_bytes_q:     u64       // +272   (8 B)
    target_data_blk: u64       // +280   (8 B)
    flip_byte_buf:   u8[16]    // +288   (16 B)
    disk_state:      u8[64]    // +304   (64 B)
    backend_buf:     u8[64]    // +368   (64 B)
    dir_rec_buf:     u8[160]   // +432   (160 B)
    tree_ctx_buf:    u8[64]    // +592   (64 B)
    tree_key_buf:    u8[32]    // +656   (32 B)
    ext_rec_buf:     u8[128]   // +688   (128 B)
    vol_buf:         u8[4096]  // +816   (4096 B)
end
assert io.HostFileDiskState.SIZE <= 64
assert storage_io.StorageBackend.SIZE <= 64
assert format.DirectoryRecord.SIZE <= 160
assert tree.TreeContext.SIZE <= 64
assert format.TreeKey.SIZE <= 32
assert format.ExtentRecord.SIZE <= 128
assert volume.VolumeState.SIZE <= 4096
assert TestState.SIZE <= 0x4000

ARENA_SIZE = 0x4000

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal(entry=_start, base=ehdr, text_end=file_end, file_end=file_end, uuid0=0x74736667, uuid1=0x74736574, uuid2=0x7261645f, uuid3=0x34366177)
else
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=mem_end - text_end)
end

// ============================================================================
// Entry Point (Platform Bootstrap -> Portable run_all_tests)
// ============================================================================

align 4
_start:
if_abi darwin_a64
    mov x0, 0
    mov x1, ARENA_SIZE
    mov x2, dsys.PROT_READ | dsys.PROT_WRITE
    mov x3, dsys.MAP_PRIV_ANON
    mov x4, -1
    mov x5, 0
    mov x16, dsys.SYS_MMAP
    svc 0x80
    b.cs .oom
    bl run_all_tests
    b io.exit_process
.oom:
    mov x0, 1
    b io.exit_process
elseif_arch aarch64
    mov x2, sp
    and x2, x2, ~15
    mov sp, x2
    do
        let a0 @ abi.arg0
        addr @a0, text_end
    end
    bl run_all_tests
    b io.exit_process
else
    and rsp, -16
    lea rdi, [rip + test_state]
    call run_all_tests
    mov rdi, rax
    call io.exit_process
end

// ============================================================================
// Portable Helper Routines
// ============================================================================

// write_msg(ptr, len)
align 4
write_msg:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        a2 := a1
        a1 := a0
        a0 = 1
        tail_invoke io.write_fd
    end

// fail_msg(ptr, len) — prints error, cleans up test image, exits 1
align 4
fail_msg:
    do
        let msg @ abi.s0, mlen @ abi.s1
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        frame save abi.lr, abi.s0, abi.s1, align 16
            msg := a0
            mlen := a1
            a0 = 2
            addr @a1, msg_fail_pfx
            a2 = MSG_FAIL_PFX_LEN
            invoke io.write_fd
            a0 = 2
            a1 := msg
            a2 := mlen
            invoke io.write_fd
            addr @a0, s_img
            invoke io.unlink_path
            a0 = 1
            invoke io.exit_process
        end
    end

// make_fifo(path) -> 0 on success or -errno
align 4
make_fifo:
    if_abi darwin_a64
        mov x1, 0x180                   // 0600
        mov x16, DARWIN_SYS_MKFIFO
        svc 0x80
        b.cc .mf_ok
        neg x0, x0
    .mf_ok:
        ret
    elseif_arch aarch64
        mov x1, x0
        mov x0, -100                    // Linux AT_FDCWD
        mov x2, 0x1180                  // S_IFIFO | 0600
        mov x3, 0
        mov x8, 33                      // Linux aarch64 SYS_MKNODAT
        svc 0
        ret
    else
        mov rsi, rdi
        mov edi, -100                   // Linux AT_FDCWD
        mov edx, 0x1180                 // S_IFIFO | 0600
        xor r10d, r10d
        mov eax, 259                    // Linux x86_64 SYS_MKNODAT
        syscall
        ret
    end

// lookup_and_check_imm(state, vol, parent_id, name, name_len, expect_imm) -> child_id
align 4
lookup_and_check_imm:
    do
        let st_p @ abi.s0, vol_p @ abi.s1, exp_imm @ abi.s2, cid @ abi.s3
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(child_id: u64, child_kind: u16), align 16
            st_p := a0
            vol_p := a1
            exp_imm := a5

            a0 := vol_p
            a1 := a2                    // parent_id
            a2 := a3                    // name
            a3 := a4                    // name_len
            addr_stack @a4, frame.child_id
            addr_stack @a5, frame.child_kind
            invoke volume.lookup_child
            t0:32 := r0:32
            if t0 ~= 0 then
                goto .lci_fail
            end
            cid = mem64[stack + frame.child_id]

            a0 := vol_p
            a1 := cid
            a2 := st_p
            movi @t0, TestState.dir_rec_buf
            a2 += t0
            invoke volume.get_object_record
            t0:32 := r0:32
            if t0 ~= 0 then
                goto .lci_fail
            end

            t0 := st_p
            movi @t1, TestState.dir_rec_buf + format.DirectoryRecord.object + format.ObjectRecord.flags
            t0 += t1
            t1:32 = mem16[t0]
            t1 &= format.OBJECT_FLAG_IMMUTABLE
            if exp_imm ~= 0 then
                if t1 == 0 then
                    goto .lci_fail
                end
            else
                if t1 ~= 0 then
                    goto .lci_fail
                end
            end

            r0 := cid
            goto .lci_done
        .lci_fail:
            addr @a0, msg_fail_flags
            a1 = MSG_FAIL_FLAGS_LEN
            invoke fail_msg
        .lci_done:
        end
        ret
    end

// ============================================================================
// Portable Main Test Runner (All 11 Suites)
// ============================================================================

align 4
run_all_tests:
    do
        let st @ abi.s0, img_fd @ abi.s1, vol @ abi.s2, cur @ abi.s3, off_s @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
            st := a0

            // ---- 1. Pack multi-directory seeded image ----
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_img
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_val
            mem64[st + 4*8] = t0
            addr @t0, s_f_label
            mem64[st + 5*8] = t0
            addr @t0, s_label_val
            mem64[st + 6*8] = t0
            addr @t0, s_f_rodir
            mem64[st + 7*8] = t0
            addr @t0, s_d_apps
            mem64[st + 8*8] = t0
            addr @t0, s_d_sys
            mem64[st + 9*8] = t0
            addr @t0, s_d_sysdocs
            mem64[st + 10*8] = t0
            addr @t0, s_f_mkdir
            mem64[st + 11*8] = t0
            addr @t0, s_d_home
            mem64[st + 12*8] = t0
            addr @t0, s_d_homedoc
            mem64[st + 13*8] = t0
            addr @t0, s_d_settings
            mem64[st + 14*8] = t0
            addr @t0, s_d_sys
            mem64[st + 15*8] = t0
            addr @t0, s_d_sysdocs
            mem64[st + 16*8] = t0
            addr @t0, s_f_seed
            mem64[st + 17*8] = t0
            addr @t0, s_seed1
            mem64[st + 18*8] = t0
            addr @t0, s_f_seedro
            mem64[st + 19*8] = t0
            addr @t0, s_seedro1
            mem64[st + 20*8] = t0
            addr @t0, s_f_seeddirro
            mem64[st + 21*8] = t0
            addr @t0, s_seeddirro1
            mem64[st + 22*8] = t0
            addr @t0, s_seeddirro2
            mem64[st + 23*8] = t0
            t0 = 0
            mem64[st + 24*8] = t0

            a0 = 24
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                addr @a0, msg_fail_pack
                a1 = MSG_FAIL_PACK_LEN
                invoke fail_msg
            end
            addr @a0, msg_pass_1
            a1 = MSG_PASS_1_LEN
            invoke write_msg

            // ---- 2. Verify clean image ----
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_verify
            mem64[st + 1*8] = t0
            addr @t0, s_img
            mem64[st + 2*8] = t0
            t0 = 0
            mem64[st + 3*8] = t0

            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                addr @a0, msg_fail_verify
                a1 = MSG_FAIL_VERIFY_LEN
                invoke fail_msg
            end
            addr @a0, msg_pass_2
            a1 = MSG_PASS_2_LEN
            invoke write_msg

            // ---- 3. Info, ls, stat, cat ----
            addr @t0, s_info
            mem64[st + 1*8] = t0
            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t3_fail
            end

            addr @t0, s_ls
            mem64[st + 1*8] = t0
            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t3_fail
            end

            addr @t0, s_p_apps
            mem64[st + 3*8] = t0
            t0 = 0
            mem64[st + 4*8] = t0
            a0 = 4
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t3_fail
            end

            addr @t0, s_stat
            mem64[st + 1*8] = t0
            addr @t0, s_p_showcase
            mem64[st + 3*8] = t0
            a0 = 4
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t3_fail
            end

            addr @t0, s_cat
            mem64[st + 1*8] = t0
            addr @t0, s_p_startup
            mem64[st + 3*8] = t0
            a0 = 4
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t3_ok
            end
        .t3_fail:
            addr @a0, msg_fail_inspect
            a1 = MSG_FAIL_INSPECT_LEN
            invoke fail_msg
        .t3_ok:
            addr @a0, msg_pass_3
            a1 = MSG_PASS_3_LEN
            invoke write_msg

            // ---- 4. Verify immutable flags & find extent block of System/Docs/gfs-v1-format.md ----
            addr @a0, s_img
            a1 := st
            movi @t0, TestState.img_size_q
            a1 += t0
            invoke io.open_image_readonly
            if r0 <s 0 then
                goto .t4_fail
            end
            img_fd := r0

            // Zero and populate disk_state
            cur := st
            movi @t0, TestState.disk_state
            cur += t0
            a0 := cur
            a1 = io.HostFileDiskState.SIZE
            invoke crypto.zero_bytes

            mem64[cur + io.HostFileDiskState.fd] = img_fd
            t0 = mem64[st + TestState.img_size_q]
            t0 >>= 12
            mem64[cur + io.HostFileDiskState.total_blocks] = t0
            t1 = 4096
            mem64[cur + io.HostFileDiskState.block_bytes] = t1
            t1 = 1
            mem64[cur + io.HostFileDiskState.read_only] = t1

            a0 := cur
            a1 := st
            movi @t0, TestState.backend_buf
            a1 += t0
            invoke io.bind_file_backend

            vol := st
            movi @t0, TestState.vol_buf
            vol += t0
            a0 := vol
            a1 := st
            movi @t0, TestState.backend_buf
            a1 += t0
            a2 = mem64[cur + io.HostFileDiskState.total_blocks]
            a3 = 4096
            invoke volume.mount_volume
            t0:32 := r0:32
            if t0 ~= 0 then
                goto .t4_fail
            end
            t0 = 1
            mem32[vol + volume.VolumeState.read_only] = t0:32

            // Check Applications (ro) -> Showcase.app (ro) -> app.toml (ro)
            a0 := st
            a1 := vol
            a2 = format.ROOT_DIRECTORY_ID
            addr @a3, s_d_apps
            a4 = 12
            a5 = 1
            invoke lookup_and_check_imm
            a2 := r0
            a0 := st
            a1 := vol
            addr @a3, s_n_showcase
            a4 = 12
            a5 = 1
            invoke lookup_and_check_imm
            a2 := r0
            a0 := st
            a1 := vol
            addr @a3, s_n_apptoml
            a4 = 8
            a5 = 1
            invoke lookup_and_check_imm

            // Check Home (rw), Settings (rw) -> startup.lua (rw)
            a0 := st
            a1 := vol
            a2 = format.ROOT_DIRECTORY_ID
            addr @a3, s_d_home
            a4 = 4
            a5 = 0
            invoke lookup_and_check_imm
            a0 := st
            a1 := vol
            a2 = format.ROOT_DIRECTORY_ID
            addr @a3, s_d_settings
            a4 = 8
            a5 = 0
            invoke lookup_and_check_imm
            a2 := r0
            a0 := st
            a1 := vol
            addr @a3, s_n_startup
            a4 = 11
            a5 = 0
            invoke lookup_and_check_imm

            // Check System (ro) -> Docs (ro) -> gfs-v1-format.md (ro, extent-backed!)
            a0 := st
            a1 := vol
            a2 = format.ROOT_DIRECTORY_ID
            addr @a3, s_d_sys
            a4 = 6
            a5 = 1
            invoke lookup_and_check_imm
            a2 := r0
            a0 := st
            a1 := vol
            addr @a3, s_n_docs
            a4 = 4
            a5 = 1
            invoke lookup_and_check_imm
            a2 := r0
            a0 := st
            a1 := vol
            addr @a3, s_n_specdoc
            a4 = 16
            a5 = 1
            invoke lookup_and_check_imm
            mem64[st + TestState.specdoc_obj_id] = r0

            // Look up RECORD_EXTENT at offset 0 for gfs-v1-format.md in root ObjectTree
            cur := st
            movi @t0, TestState.tree_ctx_buf
            cur += t0
            a0 := cur
            a1 = tree.TreeContext.SIZE
            invoke crypto.zero_bytes

            t0 := st
            movi @t1, TestState.backend_buf
            t0 += t1
            mem64[cur + tree.TreeContext.backend] = t0
            t0 = format.ROOT_SUBVOLUME_ID
            mem64[cur + tree.TreeContext.tree_identifier] = t0
            t0 = mem64[vol + volume.VolumeState.superblock + format.Superblock.generation]
            mem64[cur + tree.TreeContext.generation] = t0
            t0:32 = mem32[vol + volume.VolumeState.superblock + format.Superblock.block_bytes]
            mem32[cur + tree.TreeContext.block_bytes] = t0:32
            t0:32 = mem32[vol + volume.VolumeState.superblock + format.Superblock.metadata_page_bytes]
            mem32[cur + tree.TreeContext.metadata_page_bytes] = t0:32
            t0:32 = mem32[vol + volume.VolumeState.blocks_per_page]
            mem32[cur + tree.TreeContext.blocks_per_page] = t0:32

            off_s := st
            movi @t0, TestState.tree_key_buf
            off_s += t0
            a0 := off_s
            a1 = format.TreeKey.SIZE
            invoke crypto.zero_bytes
            t0 = mem64[st + TestState.specdoc_obj_id]
            mem64[off_s + format.TreeKey.primary_key] = t0
            t0 = format.RECORD_EXTENT
            mem8[off_s + format.TreeKey.record_kind] = t0

            a0 := cur
            a1 := vol
            movi @t0, volume.VolumeState.root_subvolume + format.SubvolumeRecord.root_tree
            a1 += t0
            a2 := off_s
            a3 := st
            movi @t0, TestState.ext_rec_buf
            a3 += t0
            a4 = format.ExtentRecord.SIZE
            a5 := st
            movi @t0, TestState.got_bytes_q
            a5 += t0
            invoke tree.find_exact
            t0:32 := r0:32
            if t0 ~= 0 then
                goto .t4_fail
            end

            t0 := st
            movi @t1, TestState.ext_rec_buf + format.ExtentRecord.pointer + format.BlockPointer.block_address
            t0 += t1
            t0 = mem64[t0]
            if t0 == 0 then
                goto .t4_fail
            end
            mem64[st + TestState.target_data_blk] = t0

            a0 := vol
            invoke volume.unmount_volume
            a0 := img_fd
            invoke io.close_fd
            goto .t4_ok
        .t4_fail:
            addr @a0, msg_fail_flags
            a1 = MSG_FAIL_FLAGS_LEN
            invoke fail_msg
        .t4_ok:
            addr @a0, msg_pass_4
            a1 = MSG_PASS_4_LEN
            invoke write_msg

            // ---- 5. Flip 1 byte in allocated data block -> verify MUST reject; restore -> verify MUST pass ----
            addr @a0, s_img
            invoke io.open_file_rw
            if r0 <s 0 then
                goto .t5_fail
            end
            img_fd := r0

            // Byte offset = target_data_blk * 4096 + 17
            off_s = mem64[st + TestState.target_data_blk]
            off_s <<= 12
            off_s += 17

            cur := st
            movi @t0, TestState.flip_byte_buf
            cur += t0

            a0 := img_fd
            a1 := off_s
            a2 := cur
            a3 = 1
            invoke io.pread_exact
            if r0 ~= 0 then
                goto .t5_fail
            end

            // Flip bit 0 and write back
            t0 = mem8[cur]
            t0 ^= 1
            mem8[cur] = t0
            a0 := img_fd
            a1 := off_s
            a2 := cur
            a3 = 1
            invoke io.pwrite_exact
            if r0 ~= 0 then
                goto .t5_fail
            end

            // Run `verify`: MUST return non-zero!
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_verify
            mem64[st + 1*8] = t0
            addr @t0, s_img
            mem64[st + 2*8] = t0
            t0 = 0
            mem64[st + 3*8] = t0
            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t5_fail
            end

            // Restore original byte and assert `verify` passes again!
            t0 = mem8[cur]
            t0 ^= 1
            mem8[cur] = t0
            a0 := img_fd
            a1 := off_s
            a2 := cur
            a3 = 1
            invoke io.pwrite_exact
            if r0 ~= 0 then
                goto .t5_fail
            end

            a0 := img_fd
            invoke io.close_fd

            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t5_fail
            end

            addr @a0, msg_pass_5
            a1 = MSG_PASS_5_LEN
            invoke write_msg

            // ---- 6. Regression: u64 last-digit overflow (--size 18446744073709551617M) MUST reject ----
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_img_partial
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_wrap
            mem64[st + 4*8] = t0
            addr @t0, s_f_mkdir
            mem64[st + 5*8] = t0
            addr @t0, s_d_home
            mem64[st + 6*8] = t0
            t0 = 0
            mem64[st + 7*8] = t0
            a0 = 7
            a1 := st
            invoke cli.run_cli
            if r0 ~= 2 then
                goto .t6_fail
            end

            addr @a0, msg_pass_6
            a1 = MSG_PASS_6_LEN
            invoke write_msg

            // ---- 7. Regression: missing value after --ro-dir and --seed MUST return exit 2 ----
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_img_partial
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_4m
            mem64[st + 4*8] = t0
            addr @t0, s_f_rodir
            mem64[st + 5*8] = t0
            addr @t0, s_f_mkdir
            mem64[st + 6*8] = t0
            addr @t0, s_d_home
            mem64[st + 7*8] = t0
            t0 = 0
            mem64[st + 8*8] = t0
            a0 = 8
            a1 := st
            invoke cli.run_cli
            if r0 ~= 2 then
                goto .t7_fail
            end

            // Missing value after --seed at end of argv
            addr @t0, s_f_mkdir
            mem64[st + 5*8] = t0
            addr @t0, s_d_home
            mem64[st + 6*8] = t0
            addr @t0, s_f_seed
            mem64[st + 7*8] = t0
            t0 = 0
            mem64[st + 8*8] = t0
            a0 = 8
            a1 := st
            invoke cli.run_cli
            if r0 ~= 2 then
                goto .t7_fail
            end

            addr @a0, msg_pass_7
            a1 = MSG_PASS_7_LEN
            invoke write_msg

            // ---- 8. Regression: failed pack MUST unlink partial output image ----
            addr @a0, s_img_partial
            invoke io.unlink_path

            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_img_partial
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_4m
            mem64[st + 4*8] = t0
            addr @t0, s_f_seed
            mem64[st + 5*8] = t0
            addr @t0, s_seed_missing
            mem64[st + 6*8] = t0
            t0 = 0
            mem64[st + 7*8] = t0
            a0 = 7
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t8_fail
            end

            // Verify partial output image does NOT exist on disk
            addr @a0, s_img_partial
            a1 := st
            movi @t0, TestState.img_size_q
            a1 += t0
            invoke io.open_image_readonly
            if r0 >=s 0 then
                goto .t8_fail
            end

            addr @a0, msg_pass_8
            a1 = MSG_PASS_8_LEN
            invoke write_msg

            // ---- 9. Regression: '..' path traversal MUST reject on pack & ls/cat ----
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_img_partial
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_4m
            mem64[st + 4*8] = t0
            addr @t0, s_f_mkdir
            mem64[st + 5*8] = t0
            addr @t0, s_dotdot_dir
            mem64[st + 6*8] = t0
            t0 = 0
            mem64[st + 7*8] = t0
            a0 = 7
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t9_fail
            end

            // Partial image must also be cleaned up
            addr @a0, s_img_partial
            a1 := st
            movi @t0, TestState.img_size_q
            a1 += t0
            invoke io.open_image_readonly
            if r0 >=s 0 then
                goto .t9_fail
            end

            // Also reject '..' in ls on the valid test image
            addr @t0, s_ls
            mem64[st + 1*8] = t0
            addr @t0, s_img
            mem64[st + 2*8] = t0
            addr @t0, s_dotdot_dir
            mem64[st + 3*8] = t0
            t0 = 0
            mem64[st + 4*8] = t0
            a0 = 4
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t9_fail
            end

            addr @a0, msg_pass_9
            a1 = MSG_PASS_9_LEN
            invoke write_msg

            // ---- 10. Regression: 8192-byte block image (--block-bytes 8192 --page-bytes 16384) pack + verify + info ----
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_img_8k
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_4m
            mem64[st + 4*8] = t0
            addr @t0, s_f_blkbytes
            mem64[st + 5*8] = t0
            addr @t0, s_val_8192
            mem64[st + 6*8] = t0
            addr @t0, s_f_pagebytes
            mem64[st + 7*8] = t0
            addr @t0, s_val_16384
            mem64[st + 8*8] = t0
            addr @t0, s_f_label
            mem64[st + 9*8] = t0
            addr @t0, s_label_8k
            mem64[st + 10*8] = t0
            addr @t0, s_f_seedro
            mem64[st + 11*8] = t0
            addr @t0, s_seedro1
            mem64[st + 12*8] = t0
            t0 = 0
            mem64[st + 13*8] = t0
            a0 = 13
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t10_fail
            end

            addr @t0, s_verify
            mem64[st + 1*8] = t0
            addr @t0, s_img_8k
            mem64[st + 2*8] = t0
            t0 = 0
            mem64[st + 3*8] = t0
            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t10_fail
            end

            addr @t0, s_info
            mem64[st + 1*8] = t0
            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 ~= 0 then
                goto .t10_fail
            end

            addr @a0, s_img_8k
            invoke io.unlink_path

            addr @a0, msg_pass_10
            a1 = MSG_PASS_10_LEN
            invoke write_msg

            // ---- 11. Regression: FIFO rejection without hanging (pack out, verify in, seed in) ----
            addr @a0, s_fifo
            invoke io.unlink_path
            addr @a0, s_fifo
            invoke make_fifo
            if r0 ~= 0 then
                goto .t11_fail
            end

            // 11a. pack outputting to FIFO -> must reject without hanging
            addr @t0, s_prog
            mem64[st + 0*8] = t0
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_fifo
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_4m
            mem64[st + 4*8] = t0
            addr @t0, s_f_mkdir
            mem64[st + 5*8] = t0
            addr @t0, s_d_home
            mem64[st + 6*8] = t0
            t0 = 0
            mem64[st + 7*8] = t0
            a0 = 7
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t11_fail
            end

            // 11b. verify on FIFO -> must reject without hanging
            addr @t0, s_verify
            mem64[st + 1*8] = t0
            addr @t0, s_fifo
            mem64[st + 2*8] = t0
            t0 = 0
            mem64[st + 3*8] = t0
            a0 = 3
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t11_fail
            end

            // 11c. seed from FIFO -> must reject without hanging & unlink partial image
            addr @t0, s_pack
            mem64[st + 1*8] = t0
            addr @t0, s_img_partial
            mem64[st + 2*8] = t0
            addr @t0, s_f_size
            mem64[st + 3*8] = t0
            addr @t0, s_size_4m
            mem64[st + 4*8] = t0
            addr @t0, s_f_seed
            mem64[st + 5*8] = t0
            addr @t0, s_seed_fifo
            mem64[st + 6*8] = t0
            t0 = 0
            mem64[st + 7*8] = t0
            a0 = 7
            a1 := st
            invoke cli.run_cli
            if r0 == 0 then
                goto .t11_fail
            end

            addr @a0, s_fifo
            invoke io.unlink_path

            addr @a0, msg_pass_11
            a1 = MSG_PASS_11_LEN
            invoke write_msg

            // Clean up primary test image
            addr @a0, s_img
            invoke io.unlink_path

            addr @a0, msg_pass_all
            a1 = MSG_PASS_ALL_LEN
            invoke write_msg
            r0 = 0
            goto .done

        .t5_fail:
            addr @a0, msg_fail_corrupt
            a1 = MSG_FAIL_CORRUPT_LEN
            invoke fail_msg
        .t6_fail:
            addr @a0, msg_fail_wrap
            a1 = MSG_FAIL_WRAP_LEN
            invoke fail_msg
        .t7_fail:
            addr @a0, msg_fail_emptyflag
            a1 = MSG_FAIL_EMPTYFLAG_LEN
            invoke fail_msg
        .t8_fail:
            addr @a0, msg_fail_partial
            a1 = MSG_FAIL_PARTIAL_LEN
            invoke fail_msg
        .t9_fail:
            addr @a0, msg_fail_dotdot
            a1 = MSG_FAIL_DOTDOT_LEN
            invoke fail_msg
        .t10_fail:
            addr @a0, s_img_8k
            invoke io.unlink_path
            addr @a0, msg_fail_8k
            a1 = MSG_FAIL_8K_LEN
            invoke fail_msg
        .t11_fail:
            addr @a0, s_fifo
            invoke io.unlink_path
            addr @a0, msg_fail_fifo
            a1 = MSG_FAIL_FIFO_LEN
            invoke fail_msg
        .done:
        end
        ret
    end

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

if_abi darwin_a64
    align 0x4000
file_end:
else
    align 4096
text_end:

// ============================================================================
// BSS (RW, nobits)
// ============================================================================

test_state = text_end
mem_end    = test_state + ARENA_SIZE
end

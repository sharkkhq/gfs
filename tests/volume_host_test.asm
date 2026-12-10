// user/gfs/tests/volume_host_test.asm — Native Zero-Libc Linux x86_64 Host + Power-Cut + Cross-Oracle Test
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o /tmp/opencode/gfs_volume_host_test.o user/gfs/tests/volume_host_test.asm
//        ld -o /tmp/opencode/gfs_volume_host_test /tmp/opencode/gfs_volume_host_test.o
// Run:   /tmp/opencode/gfs_volume_host_test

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

bits 64
export _start

// ============================================================================
// Constants & Fault-Injection Modes
// ============================================================================

DISK_BLOCK_BYTES       = 4096
DISK_PAGE_BYTES        = 16384
VOL1_BLOCKS            = 4096            // 16 MiB
VOL1_BYTES             = VOL1_BLOCKS * DISK_BLOCK_BYTES
VOL3_BLOCKS            = 2048            // 8 MiB
VOL3_BYTES             = VOL3_BLOCKS * DISK_BLOCK_BYTES
VOL4_BLOCKS            = 1024            // 4 MiB
VOL4_BYTES             = VOL4_BLOCKS * DISK_BLOCK_BYTES

BIG_FILE_BYTES         = 1572864         // 1.5 MiB (1 MiB + 512 KiB = 2 extents)
LZ4_FILE_BYTES         = 65536           // 64 KiB highly compressible
EXT_NAME_BYTES         = 5000            // > metadata_page_bytes / 4 (4096) -> ENTRY_FLAG_EXTERNAL_NAME
EXT_ATTR_BYTES         = 6000            // > metadata_page_bytes / 4 (4096) -> ATTRIBUTE_FLAG_EXTERNAL_VALUE
DEEP_DIR_LEVELS        = 150             // Strictly iterative 150-level directory chain
NESTED_DIR_COUNT       = 10              // 10 dirs x 20 files = 200 nested files + 10 dirs
FILES_PER_DIR          = 20

CUT_NONE               = 0
CUT_PRE_FLUSH1         = 1
CUT_TORN_SUPERBLOCK    = 2
CUT_PRE_FLUSH2         = 3

SYS_READ               = 0
SYS_WRITE              = 1
SYS_OPEN               = 2
SYS_CLOSE              = 3
SYS_LSEEK              = 8
SYS_MMAP               = 9
SYS_MUNMAP             = 11
SYS_EXIT               = 60

PROT_READ_WRITE        = 3
MAP_PRIVATE_ANON       = 0x22
O_RDONLY               = 0
O_WRONLY_CREAT_TRUNC   = 0x241           // O_WRONLY (1) | O_CREAT (0x40) | O_TRUNC (0x200)
FILE_MODE_0644         = 0x1A4           // 0644 octal
SEEK_SET               = 0
SEEK_END               = 2

struct RamDiskState, layout=c
    volatile_ptr:     u64 // +0x00 live write-cache backing image
    durable_ptr:      u64 // +0x08 durable media image (updated on flush_media)
    total_blocks:     u64 // +0x10 total blocks
    block_bytes:      u64 // +0x18 block size in bytes
    live_alloc_count: u64 // +0x20 active heap mmap count (must return to 0!)
    live_alloc_bytes: u64 // +0x28 active heap mmap bytes (must return to 0!)
    clock_ns:         u64 // +0x30 monotonic fake nanosecond clock
    cut_mode:         u64 // +0x38 CUT_NONE | CUT_PRE_FLUSH1 | CUT_TORN_SUPERBLOCK | CUT_PRE_FLUSH2
    flush_stage:      u64 // +0x40 flush counter within armed fault window
    cut_triggered:    u64 // +0x48 non-zero once fault fired
end

region rodata, alloc, align=8
    path_hydro_written: byte "/tmp/opencode/gfs_hydro_written.img", 0
    path_py_packed:     byte "/tmp/opencode/gfs_py_packed.img", 0
    path_py_mutated:    byte "/tmp/opencode/gfs_py_mutated.img", 0

    str_vol_label:      byte "Ruby-Hydro-Volume"
    STR_VOL_LABEL_LEN = 17
    str_attr_label:     byte "volume.label"
    STR_ATTR_LABEL_LEN = 12
    str_attr_big:       byte "user.huge_metadata"
    STR_ATTR_BIG_LEN = 18
    str_attr_added:     byte "added.by"
    STR_ATTR_ADDED_LEN = 8
    str_attr_added_val: byte "volume.hydro"
    STR_ATTR_ADDED_VAL_LEN = 12

    str_tiny_name:      byte "tiny_inline.txt"
    STR_TINY_NAME_LEN = 15
    str_tiny_data:      byte "Hello from GFS v1 inline fast path!"
    STR_TINY_DATA_LEN = 35
    str_big_name:       byte "multi_extent_1_5m.bin"
    STR_BIG_NAME_LEN = 21
    str_lz4_name:       byte "compressible_lz4.bin"
    STR_LZ4_NAME_LEN = 20
    str_leaf_name:      byte "deep_leaf.txt"
    STR_LEAF_NAME_LEN = 13
    str_leaf_data:      byte "Bottom of 150-level iterative tree"
    STR_LEAF_DATA_LEN = 34
    str_ext_data:       byte "External 5000B filename payload"
    STR_EXT_DATA_LEN = 31

    str_branch_a:       byte "branchA"
    STR_BRANCH_A_LEN = 7
    str_branch_b:       byte "branchB"
    STR_BRANCH_B_LEN = 7
    str_sub_a:          byte "subA"
    STR_SUB_A_LEN = 4
    str_sub_b:          byte "subB"
    STR_SUB_B_LEN = 4
    str_moved_sub_a:    byte "moved_subA"
    STR_MOVED_SUB_A_LEN = 10
    str_cycle_bad:      byte "cycle_bad"
    STR_CYCLE_BAD_LEN = 9
    str_move_file:      byte "payload_16k.bin"
    STR_MOVE_FILE_LEN = 15
    str_quota_dir:      byte "quota_box"
    STR_QUOTA_DIR_LEN = 9
    str_quota_file:     byte "qfile.bin"
    STR_QUOTA_FILE_LEN = 9
    str_sparse_file:    byte "sparse.bin"
    STR_SPARSE_FILE_LEN = 10

    str_file_a:         byte "file_a.bin"
    STR_FILE_A_LEN = 10
    str_file_b:         byte "file_b.bin"
    STR_FILE_B_LEN = 10

    str_file_x:         byte "tx_x.bin"
    STR_FILE_X_LEN = 8
    str_file_y:         byte "tx_y.bin"
    STR_FILE_Y_LEN = 8

    str_base_bin:       byte "base.bin"
    STR_BASE_BIN_LEN = 8
    str_f1_bin:         byte "f1_preflush1.bin"
    STR_F1_BIN_LEN = 16
    str_f2_bin:         byte "f2_tornsb.bin"
    STR_F2_BIN_LEN = 13
    str_f3_bin:         byte "f3_preflush2.bin"
    STR_F3_BIN_LEN = 16

    str_py_hello:       byte "hello.txt"
    STR_PY_HELLO_LEN = 9
    str_py_hello_exp:   byte "Hello from gfs_tool.py pack!"
    STR_PY_HELLO_EXP_LEN = 28
    str_py_sub:         byte "sub"
    STR_PY_SUB_LEN = 3
    str_py_nested:      byte "nested.txt"
    STR_PY_NESTED_LEN = 10
    str_py_nested_exp:  byte "Nested reverse cross-oracle payload."
    STR_PY_NESTED_EXP_LEN = 36
    str_hydro_added:    byte "hydro_added.bin"
    STR_HYDRO_ADDED_LEN = 15

    // Suite 7 strings (Wave 2: RENAME_FLAG_REPLACE, real abort_transaction rollback, list_snapshots & rollback_subtree)
    str_w2_dir_a:       byte "w2_dir_a"
    STR_W2_DIR_A_LEN = 8
    str_w2_dir_b:       byte "w2_dir_b"
    STR_W2_DIR_B_LEN = 8
    str_w2_src:         byte "src.bin"
    STR_W2_SRC_LEN = 7
    str_w2_dst:         byte "dst.bin"
    STR_W2_DST_LEN = 7
    str_w2_cross_dst:   byte "cross_dst.bin"
    STR_W2_CROSS_DST_LEN = 13
    str_w2_nonempty:    byte "nonempty_dir"
    STR_W2_NONEMPTY_LEN = 12
    str_w2_empty_dir:   byte "empty_dir"
    STR_W2_EMPTY_DIR_LEN = 9
    str_w2_child:       byte "child.txt"
    STR_W2_CHILD_LEN = 9
    str_w2_aborted_dir: byte "tx_aborted_dir"
    STR_W2_ABORTED_DIR_LEN = 14
    str_w2_aborted_bin: byte "aborted_payload.bin"
    STR_W2_ABORTED_BIN_LEN = 19
    str_w2_aborted_ren: byte "aborted_renamed.bin"
    STR_W2_ABORTED_REN_LEN = 19
    str_w2_survived:    byte "after_abort_ok.txt"
    STR_W2_SURVIVED_LEN = 18
    str_w2_survived_d:  byte "survived-cleanly"
    STR_W2_SURVIVED_D_LEN = 16
    str_w2_system:      byte "System"
    STR_W2_SYSTEM_LEN = 6
    str_w2_home:        byte "Home"
    STR_W2_HOME_LEN = 4
    str_w2_app_exe:     byte "app.exe"
    STR_W2_APP_EXE_LEN = 7
    str_w2_extra_bad:   byte "extra_bad.txt"
    STR_W2_EXTRA_BAD_LEN = 13
    str_w2_notes:       byte "notes.txt"
    STR_W2_NOTES_LEN = 9
    str_w2_before:      byte "before"
    STR_W2_BEFORE_LEN = 6
    str_w2_after_user:  byte "after-concurrent-write"
    STR_W2_AFTER_USER_LEN = 22
    str_w2_missing:     byte "NoSuchSubtree"
    STR_W2_MISSING_LEN = 13

    msg_s1: byte "[GFS VOLUME TEST] 1/7 PASS: 210+ nested objects, 5000B external name, 150-level dir, 1.5MiB multi-extent, 6000B ext attr, LZ4 & export\n"
    MSG_S1_LEN = 135
    msg_s2: byte "[GFS VOLUME TEST] 2/7 PASS: Remount readback, cross-dir rename LCA stats, cycle rejection, quota enforcement, truncate/sparse & delete\n"
    MSG_S2_LEN = 135
    msg_s3: byte "[GFS VOLUME TEST] 3/7 PASS: O(1) snapshots (old vs live), O(1) reflinks, snapshot delete, CoW overwrite & audit_free_trees 0 leaks\n"
    MSG_S3_LEN = 131
    msg_s4: byte "[GFS VOLUME TEST] 4/7 PASS: MVCC transactions (disjoint commits OK, concurrent same-object conflicts -> STATUS_CONFLICT, abort OK)\n"
    MSG_S4_LEN = 131
    msg_s5: byte "[GFS VOLUME TEST] 5/7 PASS: Hostile power-cut torture (pre-flush1, torn Slot-0 superblock, pre-flush2 -> atomic recovery + scrub OK)\n"
    MSG_S5_LEN = 133
    msg_s6: byte "[GFS VOLUME TEST] 6/7 PASS: Reverse cross-oracle + aborted mid-update tx (gfs_tool.py pack -> volume.hydro -> exported for verify)\n"
    MSG_S6_LEN = 131
    msg_s7: byte "[GFS VOLUME TEST] 7/7 PASS: Wave 2 RENAME_FLAG_REPLACE, real abort_transaction rollback, list_snapshots & scoped rollback_subtree\n"
    MSG_S7_LEN = 130
    msg_all: byte "[GFS VOLUME HOST TEST] ALL 7 SUITES PASSED (0 memory leaks)\n"
    MSG_ALL_LEN = 60
    msg_fail: byte "[GFS VOLUME HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 37
end

region bss, alloc, write, nobits, align=16
    disk_state:         reserve u8[RamDiskState.SIZE]
    backend:            reserve u8[storage_io.StorageBackend.SIZE]
    vol_state:          reserve u8[volume.VolumeState.SIZE]
    fmt_opts:           reserve u8[volume.FormatOptions.SIZE]
    dir_rec:            reserve u8[format.DirectoryRecord.SIZE]
    dir_rec2:           reserve u8[format.DirectoryRecord.SIZE]
    dir_cursor:         reserve u8[volume.DirectoryCursor.SIZE]
    entry_info:         reserve u8[volume.DirectoryEntryInfo.SIZE]
    rename_req:         reserve u8[volume.RenameParams.SIZE]
    attr_req:           reserve u8[volume.AttributeParams.SIZE]
    clone_req:          reserve u8[volume.CloneParams.SIZE]
    snap_read_req:      reserve u8[volume.SnapshotReadParams.SIZE]

    // Reusable work buffers
    name_buf:           reserve u8[64]
    ext_name_buf:       reserve u8[EXT_NAME_BYTES]
    ext_name_read_buf:  reserve u8[EXT_NAME_BYTES]
    ext_attr_write_buf: reserve u8[EXT_ATTR_BYTES]
    ext_attr_read_buf:  reserve u8[EXT_ATTR_BYTES]
    small_read_buf:     reserve u8[65536]
    small_write_buf:    reserve u8[65536]
    lz4_write_buf:      reserve u8[LZ4_FILE_BYTES]
    lz4_read_buf:       reserve u8[LZ4_FILE_BYTES]
    big_write_ptr:      reserve u8[8]
    big_read_ptr:       reserve u8[8]

    // Saved object IDs & counters
    id_tiny_file:       reserve u8[8]
    id_big_file:        reserve u8[8]
    id_lz4_file:        reserve u8[8]
    id_ext_file:        reserve u8[8]
    id_deep_leaf:       reserve u8[8]
    id_branch_a:        reserve u8[8]
    id_branch_b:        reserve u8[8]
    id_sub_a:           reserve u8[8]
    id_sub_b:           reserve u8[8]
    id_move_file:       reserve u8[8]
    id_quota_dir:       reserve u8[8]
    id_quota_file:      reserve u8[8]
    id_sparse_file:     reserve u8[8]
    id_tmp:             reserve u8[8]
    kind_tmp:           reserve u8[8]
    bytes_read_tmp:     reserve u8[8]
    checked_pages:      reserve u8[8]
    checked_objects:    reserve u8[8]
    audit_extents:      reserve u8[8]
    audit_free_blocks:  reserve u8[8]
    tx1_id:             reserve u8[8]
    tx2_id:             reserve u8[8]
    snap1_id:           reserve u8[8]
    id_file_a:          reserve u8[8]
    id_file_b:          reserve u8[8]
    id_file_x:          reserve u8[8]
    id_file_y:          reserve u8[8]
    snap_list_buf:      reserve u8[volume.SnapshotInfo.SIZE * 4]
    snap_list_count:    reserve u8[8]
    free_before_w2:     reserve u8[8]
    id_w2_sys:          reserve u8[8]
    id_w2_home:         reserve u8[8]
    id_w2_app:          reserve u8[8]
    id_w2_notes:        reserve u8[8]
    id_w2_extra:        reserve u8[8]
    fail_buf:           reserve u8[8]
end

region text, alloc, exec, align=16

    // ========================================================================
    // Diagnostic & Memory Helpers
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

    // mmap_anon(rdi = byte_count) -> rax = ptr (or 0)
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

    // munmap_anon(rdi = ptr, rsi = byte_count)
    munmap_anon:
        test rdi, rdi
        jz .mu_done
        mov eax, SYS_MUNMAP
        syscall
    .mu_done:
        ret

    // ========================================================================
    // StorageBackend Callbacks (With Dual Durable/Volatile Power-Cut Simulator)
    // ========================================================================

    // ram_read_blocks(rdi=ctx, rsi=block_address, rdx=block_count, rcx=destination) -> eax
    ram_read_blocks:
        push rbx
        mov r8, [rdi + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .rb_err
        cmp rax, r8
        ja .rb_err
        mov r9, [rdi + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        add r10, [rdi + RamDiskState.volatile_ptr]
        mov r11, rdx
        imul r11, r9
        mov rdi, rcx
        mov rsi, r10
        mov rdx, r11
        call crypto.copy_bytes
        xor eax, eax
        pop rbx
        ret
    .rb_err:
        mov eax, format.STATUS_IO_ERROR
        pop rbx
        ret

    // ram_write_blocks(rdi=ctx, rsi=block_address, rdx=block_count, rcx=source, r8d=flags) -> eax
    ram_write_blocks:
        push rbx
        push r12
        push r13
        mov r12, rdi
        mov r9, [r12 + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .wb_err
        cmp rax, r9
        ja .wb_err

        // Hostile fault: CUT_TORN_SUPERBLOCK intercepts WRITE_FLAG_FORCE_MEDIA after FLUSH 1!
        cmp qword [r12 + RamDiskState.cut_mode], CUT_TORN_SUPERBLOCK
        jne .wb_normal
        test r8d, storage_io.WRITE_FLAG_FORCE_MEDIA
        jz .wb_normal
        cmp qword [r12 + RamDiskState.flush_stage], 1
        jb .wb_normal
        // Tear superblock write directly into durable_ptr: write first 512 bytes and invert byte 1000!
        mov r9, [r12 + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        add r10, [r12 + RamDiskState.durable_ptr]
        mov rdi, r10
        mov rsi, rcx
        mov edx, 512
        call crypto.copy_bytes
        xor byte [r10 + 1000], 0xFF
        mov qword [r12 + RamDiskState.cut_triggered], 1
        mov eax, format.STATUS_IO_ERROR
        pop r13
        pop r12
        pop rbx
        ret

    .wb_normal:
        mov r9, [r12 + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        mov r13, r10                        // save byte offset
        add r10, [r12 + RamDiskState.volatile_ptr]
        mov r11, rdx
        imul r11, r9
        push r11
        push rcx
        push r8
        mov rdi, r10
        mov rsi, rcx
        mov rdx, r11
        call crypto.copy_bytes
        pop r8
        pop rcx
        pop r11

        // For CUT_PRE_FLUSH2: simulate superblock reaching durable media before FLUSH 2 cuts power!
        cmp qword [r12 + RamDiskState.cut_mode], CUT_PRE_FLUSH2
        jne .wb_ok
        test r8d, storage_io.WRITE_FLAG_FORCE_MEDIA
        jz .wb_ok
        mov rdi, [r12 + RamDiskState.durable_ptr]
        add rdi, r13
        mov rsi, rcx
        mov rdx, r11
        call crypto.copy_bytes

    .wb_ok:
        xor eax, eax
        pop r13
        pop r12
        pop rbx
        ret
    .wb_err:
        mov eax, format.STATUS_IO_ERROR
        pop r13
        pop r12
        pop rbx
        ret

    // ram_flush_media(rdi=ctx) -> eax
    ram_flush_media:
        push rbx
        mov rbx, rdi
        mov rax, [rbx + RamDiskState.cut_mode]
        cmp rax, CUT_PRE_FLUSH1
        je .fl_cut_pre1
        cmp rax, CUT_PRE_FLUSH2
        je .fl_cut_pre2
        jmp .fl_commit

    .fl_cut_pre1:
        mov qword [rbx + RamDiskState.cut_triggered], 1
        mov eax, format.STATUS_IO_ERROR
        pop rbx
        ret

    .fl_cut_pre2:
        cmp qword [rbx + RamDiskState.flush_stage], 0
        je .fl_commit                       // Allow FLUSH 1 to complete!
        mov qword [rbx + RamDiskState.cut_triggered], 1
        mov eax, format.STATUS_IO_ERROR     // Cut right before FLUSH 2!
        pop rbx
        ret

    .fl_commit:
        add qword [rbx + RamDiskState.flush_stage], 1
        mov rdi, [rbx + RamDiskState.durable_ptr]
        mov rsi, [rbx + RamDiskState.volatile_ptr]
        mov rdx, [rbx + RamDiskState.total_blocks]
        imul rdx, [rbx + RamDiskState.block_bytes]
        call crypto.copy_bytes
        xor eax, eax
        pop rbx
        ret

    ram_discard_blocks:
        xor eax, eax
        ret

    // host_allocate_memory(rdi=ctx, rsi=byte_count) -> rax=*u8
    host_allocate_memory:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rsi
        test r12, r12
        jz .ha_null
        mov rdi, r12
        call mmap_anon
        test rax, rax
        jz .ha_null
        add qword [rbx + RamDiskState.live_alloc_count], 1
        add [rbx + RamDiskState.live_alloc_bytes], r12
        pop r12
        pop rbx
        ret
    .ha_null:
        xor eax, eax
        pop r12
        pop rbx
        ret

    // host_free_memory(rdi=ctx, rsi=ptr, rdx=byte_count)
    host_free_memory:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rdx
        test rsi, rsi
        jz .hf_done
        mov rdi, rsi
        mov rsi, r12
        call munmap_anon
        sub qword [rbx + RamDiskState.live_alloc_count], 1
        sub [rbx + RamDiskState.live_alloc_bytes], r12
    .hf_done:
        pop r12
        pop rbx
        ret

    // host_now_nanoseconds(rdi=ctx) -> rax=i64
    host_now_nanoseconds:
        add qword [rdi + RamDiskState.clock_ns], 1000
        mov rax, [rdi + RamDiskState.clock_ns]
        ret

    // ========================================================================
    // RAM Disk Lifecycle & File I/O Helpers
    // ========================================================================

    // init_ramdisk(rdi = total_blocks)
    init_ramdisk:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rbx
        imul r12, DISK_BLOCK_BYTES

        lea rdi, [rip + disk_state]
        mov esi, RamDiskState.SIZE
        call crypto.zero_bytes

        mov rdi, r12
        call mmap_anon
        test rax, rax
        jz .ir_fail
        mov [rip + disk_state + RamDiskState.volatile_ptr], rax

        mov rdi, r12
        call mmap_anon
        test rax, rax
        jz .ir_fail
        mov [rip + disk_state + RamDiskState.durable_ptr], rax

        mov [rip + disk_state + RamDiskState.total_blocks], rbx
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
        lea rax, [rip + host_allocate_memory]
        mov [rdi + storage_io.StorageBackend.allocate_memory_fn], rax
        lea rax, [rip + host_free_memory]
        mov [rdi + storage_io.StorageBackend.free_memory_fn], rax
        lea rax, [rip + host_now_nanoseconds]
        mov [rdi + storage_io.StorageBackend.now_nanoseconds_fn], rax

        pop r12
        pop rbx
        ret
    .ir_fail:
        mov edi, 0x3049                     // "I0"
        jmp fail_step

    // destroy_ramdisk() — verifies 0 heap memory leaks and unmaps disk buffers.
    destroy_ramdisk:
        push rbx
        cmp qword [rip + disk_state + RamDiskState.live_alloc_count], 0
        jne .dr_leak
        cmp qword [rip + disk_state + RamDiskState.live_alloc_bytes], 0
        jne .dr_leak
        mov rbx, [rip + disk_state + RamDiskState.total_blocks]
        imul rbx, [rip + disk_state + RamDiskState.block_bytes]
        mov rdi, [rip + disk_state + RamDiskState.volatile_ptr]
        mov rsi, rbx
        call munmap_anon
        mov rdi, [rip + disk_state + RamDiskState.durable_ptr]
        mov rsi, rbx
        call munmap_anon
        pop rbx
        ret
    .dr_leak:
        mov edi, 0x4C4D                     // "ML" (Memory Leak)
        jmp fail_step

    // simulate_power_loss(): resets volatile cache from durable media and clears cut_mode.
    simulate_power_loss:
        mov rdi, [rip + disk_state + RamDiskState.volatile_ptr]
        mov rsi, [rip + disk_state + RamDiskState.durable_ptr]
        mov rdx, [rip + disk_state + RamDiskState.total_blocks]
        imul rdx, [rip + disk_state + RamDiskState.block_bytes]
        call crypto.copy_bytes
        mov qword [rip + disk_state + RamDiskState.cut_mode], CUT_NONE
        mov qword [rip + disk_state + RamDiskState.flush_stage], 0
        mov qword [rip + disk_state + RamDiskState.cut_triggered], 0
        ret

    // dump_durable_to_file(rdi = path_cstr)
    dump_durable_to_file:
        push rbx
        push r12
        push r13
        mov eax, SYS_OPEN
        mov esi, O_WRONLY_CREAT_TRUNC
        mov edx, FILE_MODE_0644
        syscall
        test rax, rax
        js .df_fail
        mov rbx, rax                        // fd
        mov r12, [rip + disk_state + RamDiskState.durable_ptr]
        mov r13, [rip + disk_state + RamDiskState.total_blocks]
        imul r13, [rip + disk_state + RamDiskState.block_bytes]
    .df_loop:
        test r13, r13
        jz .df_close
        mov eax, SYS_WRITE
        mov rdi, rbx
        mov rsi, r12
        mov rdx, r13
        syscall
        test rax, rax
        jle .df_fail
        add r12, rax
        sub r13, rax
        jmp .df_loop
    .df_close:
        mov eax, SYS_CLOSE
        mov rdi, rbx
        syscall
        pop r13
        pop r12
        pop rbx
        ret
    .df_fail:
        mov edi, 0x4644                     // "DF"
        jmp fail_step

    // load_file_to_ramdisk(rdi = path_cstr) -> rax = total_blocks
    load_file_to_ramdisk:
        push rbx
        push r12
        push r13
        mov eax, SYS_OPEN
        xor esi, esi                        // O_RDONLY
        xor edx, edx
        syscall
        test rax, rax
        js .lf_fail
        mov rbx, rax                        // fd

        mov eax, SYS_LSEEK
        mov rdi, rbx
        xor esi, esi
        mov edx, SEEK_END
        syscall
        test rax, rax
        jle .lf_fail
        mov r13, rax                        // file_bytes

        mov eax, SYS_LSEEK
        mov rdi, rbx
        xor esi, esi
        mov edx, SEEK_SET
        syscall

        mov rdi, r13
        shr rdi, 12                         // total_blocks = file_bytes / 4096
        call init_ramdisk

        mov r12, [rip + disk_state + RamDiskState.volatile_ptr]
        mov r10, r13
    .lf_loop:
        test r10, r10
        jz .lf_done
        push r10
        mov eax, SYS_READ
        mov rdi, rbx
        mov rsi, r12
        mov rdx, r10
        syscall
        pop r10
        test rax, rax
        jle .lf_fail
        add r12, rax
        sub r10, rax
        jmp .lf_loop
    .lf_done:
        mov eax, SYS_CLOSE
        mov rdi, rbx
        syscall
        // Mirror loaded image to durable_ptr too.
        mov rdi, [rip + disk_state + RamDiskState.durable_ptr]
        mov rsi, [rip + disk_state + RamDiskState.volatile_ptr]
        mov rdx, r13
        call crypto.copy_bytes
        mov rax, [rip + disk_state + RamDiskState.total_blocks]
        pop r13
        pop r12
        pop rbx
        ret
    .lf_fail:
        mov edi, 0x464C                     // "LF"
        jmp fail_step

    // format_indexed_name(rdi = prefix_char, rsi = index_0_to_999) -> rdi = &name_buf, rsi = 5
    // Produces "<prefix>_XYZ" (5 bytes, e.g. "d_003" or "f_019").
    format_indexed_name:
        lea r8, [rip + name_buf]
        mov [r8], dil
        mov byte [r8 + 1], '_'
        mov rax, rsi
        xor edx, edx
        mov ecx, 100
        div ecx                             // eax = hundreds, edx = rem
        add al, '0'
        mov [r8 + 2], al
        mov eax, edx
        xor edx, edx
        mov ecx, 10
        div ecx                             // eax = tens, edx = ones
        add al, '0'
        add dl, '0'
        mov [r8 + 3], al
        mov [r8 + 4], dl
        mov rdi, r8
        mov esi, 5
        ret

    // fill_pattern(rdi = buf, rsi = len, rdx = seed_byte)
    fill_pattern:
        xor ecx, ecx
    .fp_loop:
        cmp rcx, rsi
        jae .fp_done
        mov rax, rcx
        imul rax, 131
        mov r8, rcx
        shr r8, 8
        xor rax, r8
        xor rax, rdx
        mov [rdi + rcx], al
        inc rcx
        jmp .fp_loop
    .fp_done:
        ret

    // ========================================================================
    // _start — Executes All 6 Comprehensive Suites
    // ========================================================================

    _start:
        // Allocate 1.5 MiB reusable big file buffers
        mov rdi, BIG_FILE_BYTES
        call mmap_anon
        test rax, rax
        jz .boot_fail
        mov [rip + big_write_ptr], rax
        mov rdi, BIG_FILE_BYTES
        call mmap_anon
        test rax, rax
        jz .boot_fail
        mov [rip + big_read_ptr], rax

        // ====================================================================
        // SUITE 1: Unlimited Scale + Export to gfs_tool.py verify + LZ4 Test
        // ====================================================================
        mov edi, VOL1_BLOCKS
        call init_ramdisk

        lea rdi, [rip + fmt_opts]
        mov esi, volume.FormatOptions.SIZE
        call crypto.zero_bytes
        mov qword [rip + fmt_opts + volume.FormatOptions.total_blocks], VOL1_BLOCKS
        mov dword [rip + fmt_opts + volume.FormatOptions.block_bytes], DISK_BLOCK_BYTES
        mov dword [rip + fmt_opts + volume.FormatOptions.metadata_page_bytes], DISK_PAGE_BYTES
        mov rax, 0x1122334455667788
        mov [rip + fmt_opts + volume.FormatOptions.directory_hash_salt], rax
        lea rax, [rip + str_vol_label]
        mov [rip + fmt_opts + volume.FormatOptions.label], rax
        mov qword [rip + fmt_opts + volume.FormatOptions.label_bytes], STR_VOL_LABEL_LEN

        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        lea rdx, [rip + fmt_opts]
        call volume.format_volume
        test eax, eax
        jnz .s1_fail_fmt

        // 1a. Create 10 nested directories x 20 files = 210 objects!
        xor r12d, r12d                      // dir index 0..9
    .s1_dir_loop:
        cmp r12, NESTED_DIR_COUNT
        jae .s1_dirs_done
        mov edi, 'd'
        mov rsi, r12
        call format_indexed_name            // rdi=&name_buf, rsi=5
        mov rdx, rdi
        mov rcx, rsi
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea r8, [rip + id_tmp]
        call volume.create_directory
        test eax, eax
        jnz .s1_fail_dir
        mov r13, [rip + id_tmp]             // current dir_id

        xor r14d, r14d                      // file index 0..19
    .s1_file_loop:
        cmp r14, FILES_PER_DIR
        jae .s1_next_dir
        mov edi, 'f'
        mov rsi, r14
        call format_indexed_name
        mov rdx, rdi
        mov rcx, rsi
        lea rdi, [rip + vol_state]
        mov rsi, r13
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s1_fail_file

        // Write small unique inline content (32 bytes) to each nested file
        lea rdi, [rip + small_write_buf]
        mov esi, 32
        mov rdx, r12
        shl rdx, 4
        add rdx, r14
        call fill_pattern

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 32
        call volume.write_file
        test eax, eax
        jnz .s1_fail_file

        inc r14
        jmp .s1_file_loop
    .s1_next_dir:
        inc r12
        jmp .s1_dir_loop
    .s1_dirs_done:

        // 1b. Create 5,000-byte external filename (ENTRY_FLAG_EXTERNAL_NAME)!
        lea rdi, [rip + ext_name_buf]
        xor ecx, ecx
    .s1_mk_extname:
        cmp rcx, EXT_NAME_BYTES
        jae .s1_extname_ready
        mov rax, rcx
        and eax, 15
        add al, 'a'
        mov [rdi + rcx], al
        inc rcx
        jmp .s1_mk_extname
    .s1_extname_ready:
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + ext_name_buf]
        mov ecx, EXT_NAME_BYTES
        lea r8, [rip + id_ext_file]
        call volume.create_file
        test eax, eax
        jnz .s1_fail_ext

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_ext_file]
        xor edx, edx
        lea rcx, [rip + str_ext_data]
        mov r8d, STR_EXT_DATA_LEN
        call volume.write_file
        test eax, eax
        jnz .s1_fail_ext

        // Verify lookup_child finds the 5,000-byte external filename!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + ext_name_buf]
        mov ecx, EXT_NAME_BYTES
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        test eax, eax
        jnz .s1_fail_ext
        mov rax, [rip + id_tmp]
        cmp rax, [rip + id_ext_file]
        jne .s1_fail_ext

        // 1c. Create 150-level deep directory chain (strictly iterative!) + leaf file at depth 150!
        mov r13d, format.ROOT_DIRECTORY_ID
        xor r12d, r12d
    .s1_deep_loop:
        cmp r12, DEEP_DIR_LEVELS
        jae .s1_deep_leaf
        mov edi, 'L'
        mov rsi, r12
        call format_indexed_name
        mov rdx, rdi
        mov rcx, rsi
        lea rdi, [rip + vol_state]
        mov rsi, r13
        lea r8, [rip + id_tmp]
        call volume.create_directory
        test eax, eax
        jnz .s1_fail_deep
        mov r13, [rip + id_tmp]
        inc r12
        jmp .s1_deep_loop
    .s1_deep_leaf:
        lea rdi, [rip + vol_state]
        mov rsi, r13
        lea rdx, [rip + str_leaf_name]
        mov ecx, STR_LEAF_NAME_LEN
        lea r8, [rip + id_deep_leaf]
        call volume.create_file
        test eax, eax
        jnz .s1_fail_deep
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_deep_leaf]
        xor edx, edx
        lea rcx, [rip + str_leaf_data]
        mov r8d, STR_LEAF_DATA_LEN
        call volume.write_file
        test eax, eax
        jnz .s1_fail_deep

        // 1d. Create tiny inline file
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_tiny_name]
        mov ecx, STR_TINY_NAME_LEN
        lea r8, [rip + id_tiny_file]
        call volume.create_file
        test eax, eax
        jnz .s1_fail_tiny
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tiny_file]
        xor edx, edx
        lea rcx, [rip + str_tiny_data]
        mov r8d, STR_TINY_DATA_LEN
        call volume.write_file
        test eax, eax
        jnz .s1_fail_tiny

        // 1e. Create 1.5 MiB multi-extent file (2 extents: 1 MiB + 512 KiB)
        mov rdi, [rip + big_write_ptr]
        mov esi, BIG_FILE_BYTES
        mov edx, 0x37
        call fill_pattern

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_big_name]
        mov ecx, STR_BIG_NAME_LEN
        lea r8, [rip + id_big_file]
        call volume.create_file
        test eax, eax
        jnz .s1_fail_big
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_big_file]
        xor edx, edx
        mov rcx, [rip + big_write_ptr]
        mov r8d, BIG_FILE_BYTES
        call volume.write_file
        test eax, eax
        jnz .s1_fail_big

        // 1f. Set large 6,000-byte external attribute on Root Directory (in addition to volume.label)!
        lea rdi, [rip + ext_attr_write_buf]
        mov esi, EXT_ATTR_BYTES
        mov edx, 0x5A
        call fill_pattern

        lea rdi, [rip + attr_req]
        mov esi, volume.AttributeParams.SIZE
        call crypto.zero_bytes
        lea rax, [rip + str_attr_big]
        mov [rip + attr_req + volume.AttributeParams.name], rax
        mov qword [rip + attr_req + volume.AttributeParams.name_bytes], STR_ATTR_BIG_LEN
        lea rax, [rip + ext_attr_write_buf]
        mov [rip + attr_req + volume.AttributeParams.value], rax
        mov qword [rip + attr_req + volume.AttributeParams.value_bytes], EXT_ATTR_BYTES
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + attr_req]
        call volume.set_attribute
        test eax, eax
        jnz .s1_fail_attr

        // Verify volume.label attribute reads back accurately!
        lea rdi, [rip + attr_req]
        mov esi, volume.AttributeParams.SIZE
        call crypto.zero_bytes
        lea rax, [rip + str_attr_label]
        mov [rip + attr_req + volume.AttributeParams.name], rax
        mov qword [rip + attr_req + volume.AttributeParams.name_bytes], STR_ATTR_LABEL_LEN
        lea rax, [rip + small_read_buf]
        mov [rip + attr_req + volume.AttributeParams.value_buffer], rax
        mov qword [rip + attr_req + volume.AttributeParams.value_capacity], 256
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + attr_req]
        call volume.get_attribute
        test eax, eax
        jnz .s1_fail_attr
        cmp qword [rip + attr_req + volume.AttributeParams.value_bytes], STR_VOL_LABEL_LEN
        jne .s1_fail_attr
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + str_vol_label]
        mov edx, STR_VOL_LABEL_LEN
        call crypto.compare_bytes
        test eax, eax
        jnz .s1_fail_attr

        // Verify list_directory_next enumerates all root entries including the 5,000B external name!
        lea rdi, [rip + dir_cursor]
        mov esi, volume.DirectoryCursor.SIZE
        call crypto.zero_bytes
        xor r12d, r12d                      // count listed entries
        xor r13d, r13d                      // saw 5000B external entry flag
    .s1_list_loop:
        lea rdi, [rip + entry_info]
        mov esi, volume.DirectoryEntryInfo.SIZE
        call crypto.zero_bytes
        lea rax, [rip + ext_name_read_buf]
        mov [rip + entry_info + volume.DirectoryEntryInfo.name_buffer], rax
        mov qword [rip + entry_info + volume.DirectoryEntryInfo.name_capacity], EXT_NAME_BYTES
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + dir_cursor]
        lea rcx, [rip + entry_info]
        call volume.list_directory_next
        cmp eax, format.STATUS_NOT_FOUND
        je .s1_list_done
        test eax, eax
        jnz .s1_fail_list
        inc r12
        cmp qword [rip + entry_info + volume.DirectoryEntryInfo.name_bytes], EXT_NAME_BYTES
        jne .s1_list_loop
        lea rdi, [rip + ext_name_read_buf]
        lea rsi, [rip + ext_name_buf]
        mov edx, EXT_NAME_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .s1_fail_list
        mov r13d, 1
        jmp .s1_list_loop
    .s1_list_done:
        // Root must have: 10 nested dirs + 1 ext file + 1 deep root dir + 1 tiny file + 1 big file = 14 entries!
        cmp r12, 14
        jne .s1_fail_list
        cmp r13, 1
        jne .s1_fail_list

        // Checkpoint, verify_volume, unmount cleanly, check 0 leaks, and dump /tmp/opencode/gfs_hydro_written.img!
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s1_fail_cp

        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s1_fail_cp

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s1_fail_cp

        cmp qword [rip + disk_state + RamDiskState.live_alloc_count], 0
        jne .s1_fail_leak

        lea rdi, [rip + path_hydro_written]
        call dump_durable_to_file

        // 1g. Remount and create + test LZ4-compressed file (proving COMPRESSION_LZ4 block savings & round-trip)!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        mov edx, VOL1_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call volume.mount_volume
        test eax, eax
        jnz .s1_fail_lz4

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_lz4_name]
        mov ecx, STR_LZ4_NAME_LEN
        lea r8, [rip + id_lz4_file]
        call volume.create_file
        test eax, eax
        jnz .s1_fail_lz4

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_lz4_file]
        mov edx, format.OBJECT_FLAG_COMPRESS_LZ4
        call volume.set_object_flags
        test eax, eax
        jnz .s1_fail_lz4

        // Fill 64 KiB repeating 32-byte pattern (compresses cleanly from 16 blocks down to 1 block!)
        lea rdi, [rip + lz4_write_buf]
        xor ecx, ecx
    .s1_mk_lz4:
        cmp rcx, LZ4_FILE_BYTES
        jae .s1_lz4_write
        mov eax, ecx
        and eax, 31
        add al, 0x41
        mov [rdi + rcx], al
        inc rcx
        jmp .s1_mk_lz4
    .s1_lz4_write:
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_lz4_file]
        xor edx, edx
        lea rcx, [rip + lz4_write_buf]
        mov r8d, LZ4_FILE_BYTES
        call volume.write_file
        test eax, eax
        jnz .s1_fail_lz4

        // Verify allocated_bytes < size_bytes (proving LZ4 compression saved blocks!)
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_lz4_file]
        lea rdx, [rip + dir_rec]
        call volume.get_object_record
        test eax, eax
        jnz .s1_fail_lz4
        mov rax, [rip + dir_rec + format.DirectoryRecord.object + format.ObjectRecord.size_bytes]
        cmp rax, LZ4_FILE_BYTES
        jne .s1_fail_lz4
        mov rcx, [rip + dir_rec + format.DirectoryRecord.object + format.ObjectRecord.allocated_bytes]
        test rcx, rcx
        jz .s1_fail_lz4
        cmp rcx, LZ4_FILE_BYTES
        jae .s1_fail_lz4

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s1_fail_lz4

        lea rdi, [rip + msg_s1]
        mov esi, MSG_S1_LEN
        call write_stdout

        // ====================================================================
        // SUITE 2: Remount, Readback, Rename LCA, Cycle Reject, Quota & Truncate
        // ====================================================================
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        mov edx, VOL1_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call volume.mount_volume
        test eax, eax
        jnz .s2_fail_mnt

        // 2a. Verify byte-for-byte readback of 1.5 MiB multi-extent file!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_big_file]
        xor edx, edx
        mov rcx, [rip + big_read_ptr]
        mov r8d, BIG_FILE_BYTES
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s2_fail_rb
        cmp qword [rip + bytes_read_tmp], BIG_FILE_BYTES
        jne .s2_fail_rb
        mov rdi, [rip + big_read_ptr]
        mov rsi, [rip + big_write_ptr]
        mov edx, BIG_FILE_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .s2_fail_rb

        // 2b. Verify byte-for-byte readback of LZ4-compressed file after remount!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_lz4_file]
        xor edx, edx
        lea rcx, [rip + lz4_read_buf]
        mov r8d, LZ4_FILE_BYTES
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s2_fail_rb
        cmp qword [rip + bytes_read_tmp], LZ4_FILE_BYTES
        jne .s2_fail_rb
        lea rdi, [rip + lz4_read_buf]
        lea rsi, [rip + lz4_write_buf]
        mov edx, LZ4_FILE_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .s2_fail_rb

        // 2c. Verify 6,000-byte external attribute readback!
        lea rdi, [rip + attr_req]
        mov esi, volume.AttributeParams.SIZE
        call crypto.zero_bytes
        lea rax, [rip + str_attr_big]
        mov [rip + attr_req + volume.AttributeParams.name], rax
        mov qword [rip + attr_req + volume.AttributeParams.name_bytes], STR_ATTR_BIG_LEN
        lea rax, [rip + ext_attr_read_buf]
        mov [rip + attr_req + volume.AttributeParams.value_buffer], rax
        mov qword [rip + attr_req + volume.AttributeParams.value_capacity], EXT_ATTR_BYTES
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + attr_req]
        call volume.get_attribute
        test eax, eax
        jnz .s2_fail_rb
        cmp qword [rip + attr_req + volume.AttributeParams.value_bytes], EXT_ATTR_BYTES
        jne .s2_fail_rb
        lea rdi, [rip + ext_attr_read_buf]
        lea rsi, [rip + ext_attr_write_buf]
        mov edx, EXT_ATTR_BYTES
        call crypto.compare_bytes
        test eax, eax
        jnz .s2_fail_rb

        // 2d. Verify 150-level deep leaf file readback & root DirectoryStatistics!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_deep_leaf]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 256
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s2_fail_rb
        cmp qword [rip + bytes_read_tmp], STR_LEAF_DATA_LEN
        jne .s2_fail_rb
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + str_leaf_data]
        mov edx, STR_LEAF_DATA_LEN
        call crypto.compare_bytes
        test eax, eax
        jnz .s2_fail_rb

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + dir_rec]
        call volume.get_object_record
        test eax, eax
        jnz .s2_fail_rb
        // Root must have: descendant_files = 200 + 1(ext) + 1(deep) + 1(tiny) + 1(big) + 1(lz4) = 205
        // descendant_directories = 10 + 150 = 160
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_files], 205
        jne .s2_fail_stat
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_directories], 160
        jne .s2_fail_stat

        // 2e. Cross-directory rename LCA test + cycle rejection!
        // Create branchA/subA/payload_16k.bin (16 KiB) and branchB/subB
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_branch_a]
        mov ecx, STR_BRANCH_A_LEN
        lea r8, [rip + id_branch_a]
        call volume.create_directory
        test eax, eax
        jnz .s2_fail_ren

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_a]
        lea rdx, [rip + str_sub_a]
        mov ecx, STR_SUB_A_LEN
        lea r8, [rip + id_sub_a]
        call volume.create_directory
        test eax, eax
        jnz .s2_fail_ren

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_sub_a]
        lea rdx, [rip + str_move_file]
        mov ecx, STR_MOVE_FILE_LEN
        lea r8, [rip + id_move_file]
        call volume.create_file
        test eax, eax
        jnz .s2_fail_ren

        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0x22
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_move_file]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s2_fail_ren

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_branch_b]
        mov ecx, STR_BRANCH_B_LEN
        lea r8, [rip + id_branch_b]
        call volume.create_directory
        test eax, eax
        jnz .s2_fail_ren

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_b]
        lea rdx, [rip + str_sub_b]
        mov ecx, STR_SUB_B_LEN
        lea r8, [rip + id_sub_b]
        call volume.create_directory
        test eax, eax
        jnz .s2_fail_ren

        // Rename branchA/subA -> branchB/subB/moved_subA!
        mov rax, [rip + id_branch_a]
        mov [rip + rename_req + volume.RenameParams.source_directory_id], rax
        lea rax, [rip + str_sub_a]
        mov [rip + rename_req + volume.RenameParams.source_name], rax
        mov qword [rip + rename_req + volume.RenameParams.source_name_bytes], STR_SUB_A_LEN
        mov rax, [rip + id_sub_b]
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rax, [rip + str_moved_sub_a]
        mov [rip + rename_req + volume.RenameParams.target_name], rax
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_MOVED_SUB_A_LEN

        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        call volume.rename_child
        test eax, eax
        jnz .s2_fail_ren

        // Verify branchA stats are now 0 files, 0 dirs, 0 logical_bytes!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_a]
        lea rdx, [rip + dir_rec]
        call volume.get_object_record
        test eax, eax
        jnz .s2_fail_ren
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.direct_child_count], 0
        jne .s2_fail_ren
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_files], 0
        jne .s2_fail_ren
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_directories], 0
        jne .s2_fail_ren
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.logical_bytes], 0
        jne .s2_fail_ren

        // Verify branchB stats are now 1 file, 2 dirs (subB + moved_subA), 16384 logical_bytes!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_b]
        lea rdx, [rip + dir_rec]
        call volume.get_object_record
        test eax, eax
        jnz .s2_fail_ren
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_files], 1
        jne .s2_fail_ren
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_directories], 2
        jne .s2_fail_ren
        cmp qword [rip + dir_rec + format.DirectoryRecord.statistics + format.DirectoryStatistics.logical_bytes], 16384
        jne .s2_fail_ren

        // Cycle move MUST fail with STATUS_INVALID: try moving branchB into moved_subA!
        mov qword [rip + rename_req + volume.RenameParams.source_directory_id], format.ROOT_DIRECTORY_ID
        lea rax, [rip + str_branch_b]
        mov [rip + rename_req + volume.RenameParams.source_name], rax
        mov qword [rip + rename_req + volume.RenameParams.source_name_bytes], STR_BRANCH_B_LEN
        mov rax, [rip + id_sub_a]
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rax, [rip + str_cycle_bad]
        mov [rip + rename_req + volume.RenameParams.target_name], rax
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_CYCLE_BAD_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        call volume.rename_child
        cmp eax, format.STATUS_INVALID
        jne .s2_fail_cyc

        // 2f. Subtree quota enforcement (STATUS_QUOTA)!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_quota_dir]
        mov ecx, STR_QUOTA_DIR_LEN
        lea r8, [rip + id_quota_dir]
        call volume.create_directory
        test eax, eax
        jnz .s2_fail_quo

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_quota_dir]
        mov edx, 32768
        call volume.set_subtree_quota
        test eax, eax
        jnz .s2_fail_quo

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_quota_dir]
        lea rdx, [rip + str_quota_file]
        mov ecx, STR_QUOTA_FILE_LEN
        lea r8, [rip + id_quota_file]
        call volume.create_file
        test eax, eax
        jnz .s2_fail_quo

        // Write 16 KiB -> OK
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_quota_file]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s2_fail_quo

        // Try writing 32 KiB at offset 16384 (total 48 KiB > 32 KiB quota) -> STATUS_QUOTA!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_quota_file]
        mov edx, 16384
        lea rcx, [rip + small_write_buf]
        mov r8d, 32768
        call volume.write_file
        cmp eax, format.STATUS_QUOTA
        jne .s2_fail_quo

        // 2g. Truncate, sparse extend & delete_child (including STATUS_BUSY on non-empty dir)!
        // Deleting non-empty branchB MUST fail with STATUS_BUSY!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_branch_b]
        mov ecx, STR_BRANCH_B_LEN
        call volume.delete_child
        cmp eax, format.STATUS_BUSY
        jne .s2_fail_del

        // Truncate 1.5 MiB file down to 8,192 bytes and verify content!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_big_file]
        mov edx, 8192
        call volume.set_file_size
        test eax, eax
        jnz .s2_fail_del

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_big_file]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 16384
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s2_fail_del
        cmp qword [rip + bytes_read_tmp], 8192
        jne .s2_fail_del
        lea rdi, [rip + small_read_buf]
        mov rsi, [rip + big_write_ptr]
        mov edx, 8192
        call crypto.compare_bytes
        test eax, eax
        jnz .s2_fail_del

        // Sparse-extend a new file to 20,000 bytes and verify zero-filled reads!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_sparse_file]
        mov ecx, STR_SPARSE_FILE_LEN
        lea r8, [rip + id_sparse_file]
        call volume.create_file
        test eax, eax
        jnz .s2_fail_del
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_sparse_file]
        mov edx, 20000
        call volume.set_file_size
        test eax, eax
        jnz .s2_fail_del
        lea rdi, [rip + small_read_buf]
        mov esi, 20000
        mov edx, 0xFF
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_sparse_file]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 20000
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s2_fail_del
        cmp qword [rip + bytes_read_tmp], 20000
        jne .s2_fail_del
        xor ecx, ecx
        lea rdi, [rip + small_read_buf]
    .s2_chk_zero:
        cmp rcx, 20000
        jae .s2_zero_ok
        cmp byte [rdi + rcx], 0
        jne .s2_fail_del
        inc rcx
        jmp .s2_chk_zero
    .s2_zero_ok:

        // Delete empty branchA and quota_file cleanly!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_branch_a]
        mov ecx, STR_BRANCH_A_LEN
        call volume.delete_child
        test eax, eax
        jnz .s2_fail_del

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_quota_dir]
        lea rdx, [rip + str_quota_file]
        mov ecx, STR_QUOTA_FILE_LEN
        call volume.delete_child
        test eax, eax
        jnz .s2_fail_del

        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s2_fail_del

        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s2_fail_del

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s2_fail_del
        call destroy_ramdisk

        lea rdi, [rip + msg_s2]
        mov esi, MSG_S2_LEN
        call write_stdout

        // ====================================================================
        // SUITE 3: O(1) Snapshots & O(1) Reflinks + 0-Leak Free Audit
        // ====================================================================
        mov edi, VOL3_BLOCKS
        call init_ramdisk

        lea rdi, [rip + fmt_opts]
        mov esi, volume.FormatOptions.SIZE
        call crypto.zero_bytes
        mov qword [rip + fmt_opts + volume.FormatOptions.total_blocks], VOL3_BLOCKS
        mov dword [rip + fmt_opts + volume.FormatOptions.block_bytes], DISK_BLOCK_BYTES
        mov dword [rip + fmt_opts + volume.FormatOptions.metadata_page_bytes], DISK_PAGE_BYTES
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        lea rdx, [rip + fmt_opts]
        call volume.format_volume
        test eax, eax
        jnz .s3_fail

        // Create file A and write 32 KiB pattern P1 (seed 0xA1)
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_file_a]
        mov ecx, STR_FILE_A_LEN
        lea r8, [rip + id_file_a]
        call volume.create_file
        test eax, eax
        jnz .s3_fail

        lea rdi, [rip + small_write_buf]
        mov esi, 32768
        mov edx, 0xA1
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_a]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 32768
        call volume.write_file
        test eax, eax
        jnz .s3_fail

        // Take O(1) Snapshot S1
        lea rdi, [rip + vol_state]
        lea rsi, [rip + snap1_id]
        call volume.create_snapshot
        test eax, eax
        jnz .s3_fail

        // Overwrite Live A with 32 KiB pattern P2 (seed 0xB2)
        lea rdi, [rip + lz4_write_buf]
        mov esi, 32768
        mov edx, 0xB2
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_a]
        xor edx, edx
        lea rcx, [rip + lz4_write_buf]
        mov r8d, 32768
        call volume.write_file
        test eax, eax
        jnz .s3_fail

        // Verify Snapshot S1 STILL reads old pattern P1 (0xA1)!
        mov rax, [rip + snap1_id]
        mov [rip + snap_read_req + volume.SnapshotReadParams.snapshot_id], rax
        mov rax, [rip + id_file_a]
        mov [rip + snap_read_req + volume.SnapshotReadParams.object_id], rax
        mov qword [rip + snap_read_req + volume.SnapshotReadParams.byte_offset], 0
        lea rax, [rip + small_read_buf]
        mov [rip + snap_read_req + volume.SnapshotReadParams.out_buffer], rax
        mov qword [rip + snap_read_req + volume.SnapshotReadParams.byte_count], 32768
        lea rax, [rip + bytes_read_tmp]
        mov [rip + snap_read_req + volume.SnapshotReadParams.out_bytes_read], rax
        lea rdi, [rip + vol_state]
        lea rsi, [rip + snap_read_req]
        call volume.read_snapshot_file
        test eax, eax
        jnz .s3_fail
        cmp qword [rip + bytes_read_tmp], 32768
        jne .s3_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + small_write_buf]    // P1
        mov edx, 32768
        call crypto.compare_bytes
        test eax, eax
        jnz .s3_fail

        // Verify Live A reads new pattern P2 (0xB2)!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_a]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 32768
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s3_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + lz4_write_buf]      // P2
        mov edx, 32768
        call crypto.compare_bytes
        test eax, eax
        jnz .s3_fail

        // Create file B and O(1) clone A -> B via clone_file_range!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_file_b]
        mov ecx, STR_FILE_B_LEN
        lea r8, [rip + id_file_b]
        call volume.create_file
        test eax, eax
        jnz .s3_fail

        mov rax, [rip + id_file_a]
        mov [rip + clone_req + volume.CloneParams.source_object_id], rax
        mov qword [rip + clone_req + volume.CloneParams.source_offset], 0
        mov rax, [rip + id_file_b]
        mov [rip + clone_req + volume.CloneParams.target_object_id], rax
        mov qword [rip + clone_req + volume.CloneParams.target_offset], 0
        mov qword [rip + clone_req + volume.CloneParams.byte_count], 32768
        lea rdi, [rip + vol_state]
        lea rsi, [rip + clone_req]
        call volume.clone_file_range
        test eax, eax
        jnz .s3_fail

        // Verify B reads P2!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_b]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 32768
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s3_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + lz4_write_buf]
        mov edx, 32768
        call crypto.compare_bytes
        test eax, eax
        jnz .s3_fail

        // Delete Snapshot S1!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + snap1_id]
        call volume.delete_snapshot
        test eax, eax
        jnz .s3_fail

        // Overwrite B with pattern P3 (0xC3) — A must remain 100% untouched (P2)!
        lea rdi, [rip + lz4_read_buf]
        mov esi, 32768
        mov edx, 0xC3
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_b]
        xor edx, edx
        lea rcx, [rip + lz4_read_buf]
        mov r8d, 32768
        call volume.write_file
        test eax, eax
        jnz .s3_fail

        // Verify A is untouched (P2) and B has P3!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_a]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 32768
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s3_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + lz4_write_buf]      // P2
        mov edx, 32768
        call crypto.compare_bytes
        test eax, eax
        jnz .s3_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_b]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 32768
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s3_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + lz4_read_buf]       // P3
        mov edx, 32768
        call crypto.compare_bytes
        test eax, eax
        jnz .s3_fail

        // Checkpoint twice to satisfy Invariant P1 + audit_free_trees 0 leaks!
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s3_fail
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s3_fail
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s3_fail

        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s3_fail

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s3_fail

        // Remount and run allocator.audit_free_trees directly to confirm 0 leaks!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        mov edx, VOL3_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call volume.mount_volume
        test eax, eax
        jnz .s3_fail
        lea rdi, [rip + vol_state + volume.VolumeState.allocator]
        lea rsi, [rip + audit_extents]
        lea rdx, [rip + audit_free_blocks]
        call allocator.audit_free_trees
        test eax, eax
        jnz .s3_fail
        // Check that pending_free_count is 0 and free blocks are well above 2000 (A+B = 16 data blocks + a few tree pages)
        cmp qword [rip + audit_free_blocks], 2000
        jb .s3_fail

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s3_fail
        call destroy_ramdisk

        lea rdi, [rip + msg_s3]
        mov esi, MSG_S3_LEN
        call write_stdout

        // ====================================================================
        // SUITE 4: Optimistic Per-Object MVCC Transactions
        // ====================================================================
        mov edi, VOL4_BLOCKS
        call init_ramdisk

        lea rdi, [rip + fmt_opts]
        mov esi, volume.FormatOptions.SIZE
        call crypto.zero_bytes
        mov qword [rip + fmt_opts + volume.FormatOptions.total_blocks], VOL4_BLOCKS
        mov dword [rip + fmt_opts + volume.FormatOptions.block_bytes], DISK_BLOCK_BYTES
        mov dword [rip + fmt_opts + volume.FormatOptions.metadata_page_bytes], DISK_PAGE_BYTES
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        lea rdx, [rip + fmt_opts]
        call volume.format_volume
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_file_x]
        mov ecx, STR_FILE_X_LEN
        lea r8, [rip + id_file_x]
        call volume.create_file
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_file_y]
        mov ecx, STR_FILE_Y_LEN
        lea r8, [rip + id_file_y]
        call volume.create_file
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s4_fail

        // 4a. Disjoint concurrent transactions tx1 (file_x) & tx2 (file_y) -> BOTH commit STATUS_OK!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx1_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx2_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        mov rdx, [rip + id_file_x]
        call volume.transaction_touch_object
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_x]
        xor edx, edx
        lea rcx, [rip + str_tiny_data]
        mov r8d, STR_TINY_DATA_LEN
        call volume.write_file
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        call volume.commit_transaction
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx2_id]
        mov rdx, [rip + id_file_y]
        call volume.transaction_touch_object
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_y]
        xor edx, edx
        lea rcx, [rip + str_leaf_data]
        mov r8d, STR_LEAF_DATA_LEN
        call volume.write_file
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx2_id]
        call volume.commit_transaction
        test eax, eax
        jnz .s4_fail

        // 4b. Same-object concurrent conflict -> tx1 commits OK, tx2 returns STATUS_CONFLICT!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx1_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s4_fail
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx2_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s4_fail

        // Both touch file_x before tx1 commits!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx2_id]
        mov rdx, [rip + id_file_x]
        call volume.transaction_touch_object
        test eax, eax
        jnz .s4_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        mov rdx, [rip + id_file_x]
        call volume.transaction_touch_object
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_x]
        xor edx, edx
        lea rcx, [rip + str_ext_data]
        mov r8d, STR_EXT_DATA_LEN
        call volume.write_file
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        call volume.commit_transaction
        test eax, eax
        jnz .s4_fail

        // Now tx2 attempts to commit on same object -> MUST return STATUS_CONFLICT!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx2_id]
        call volume.commit_transaction
        cmp eax, format.STATUS_CONFLICT
        jne .s4_fail

        // 4c. Late-touch conflict (tx2 touches file_y AFTER tx1 committed on file_y) -> STATUS_CONFLICT!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx1_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s4_fail
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx2_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        mov rdx, [rip + id_file_y]
        call volume.transaction_touch_object
        test eax, eax
        jnz .s4_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_y]
        xor edx, edx
        lea rcx, [rip + str_ext_data]
        mov r8d, STR_EXT_DATA_LEN
        call volume.write_file
        test eax, eax
        jnz .s4_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        call volume.commit_transaction
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx2_id]
        mov rdx, [rip + id_file_y]
        call volume.transaction_touch_object
        test eax, eax
        jnz .s4_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx2_id]
        call volume.commit_transaction
        cmp eax, format.STATUS_CONFLICT
        jne .s4_fail

        // 4d. abort_transaction test
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx1_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s4_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        call volume.abort_transaction
        test eax, eax
        jnz .s4_fail

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s4_fail
        call destroy_ramdisk

        lea rdi, [rip + msg_s4]
        mov esi, MSG_S4_LEN
        call write_stdout

        // ====================================================================
        // SUITE 5: Hostile Power-Cut Torture (pre-flush1, torn-sb, pre-flush2)
        // ====================================================================
        mov edi, VOL4_BLOCKS
        call init_ramdisk

        lea rdi, [rip + fmt_opts]
        mov esi, volume.FormatOptions.SIZE
        call crypto.zero_bytes
        mov qword [rip + fmt_opts + volume.FormatOptions.total_blocks], VOL4_BLOCKS
        mov dword [rip + fmt_opts + volume.FormatOptions.block_bytes], DISK_BLOCK_BYTES
        mov dword [rip + fmt_opts + volume.FormatOptions.metadata_page_bytes], DISK_PAGE_BYTES
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        lea rdx, [rip + fmt_opts]
        call volume.format_volume
        test eax, eax
        jnz .s5_fail

        // Baseline committed state at generation 2 with base.bin (16 KiB)
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_base_bin]
        mov ecx, STR_BASE_BIN_LEN
        lea r8, [rip + id_file_a]
        call volume.create_file
        test eax, eax
        jnz .s5_fail
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0x55
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_a]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s5_fail
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume       // commits generation 2
        test eax, eax
        jnz .s5_fail

        // ---- Fault 1: CUT_PRE_FLUSH1 (checkpoint 3 fails before FLUSH 1!) ----
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_f1_bin]
        mov ecx, STR_F1_BIN_LEN
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s5_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s5_fail

        mov qword [rip + disk_state + RamDiskState.cut_mode], CUT_PRE_FLUSH1
        mov qword [rip + disk_state + RamDiskState.flush_stage], 0
        mov qword [rip + disk_state + RamDiskState.cut_triggered], 0
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        cmp eax, format.STATUS_IO_ERROR
        jne .s5_fail
        cmp qword [rip + disk_state + RamDiskState.cut_triggered], 1
        jne .s5_fail

        // Crash old in-memory volume (free heap without writing) & reset volatile disk from durable media!
        lea rdi, [rip + vol_state]
        call volume.discard_volume_state
        call simulate_power_loss

        // Remount MUST recover atomically at generation 2 (f1_bin absent, base.bin intact)!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        mov edx, VOL4_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call volume.mount_volume
        test eax, eax
        jnz .s5_fail
        cmp qword [rip + vol_state + volume.VolumeState.superblock + format.Superblock.generation], 2
        jne .s5_fail
        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s5_fail
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_f1_bin]
        mov ecx, STR_F1_BIN_LEN
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        cmp eax, format.STATUS_NOT_FOUND
        jne .s5_fail

        // Advance cleanly to generation 3 so next checkpoint writes Slot 0 (generation 4 & 3 == 0)!
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s5_fail
        cmp qword [rip + vol_state + volume.VolumeState.superblock + format.Superblock.generation], 3
        jne .s5_fail

        // ---- Fault 2: CUT_TORN_SUPERBLOCK on Slot 0 (generation 4!) ----
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_f2_bin]
        mov ecx, STR_F2_BIN_LEN
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s5_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s5_fail

        mov qword [rip + disk_state + RamDiskState.cut_mode], CUT_TORN_SUPERBLOCK
        mov qword [rip + disk_state + RamDiskState.flush_stage], 0
        mov qword [rip + disk_state + RamDiskState.cut_triggered], 0
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        cmp eax, format.STATUS_IO_ERROR
        jne .s5_fail
        cmp qword [rip + disk_state + RamDiskState.cut_triggered], 1
        jne .s5_fail

        lea rdi, [rip + vol_state]
        call volume.discard_volume_state
        call simulate_power_loss

        // Remount MUST skip torn Slot 0 and recover atomically at generation 3!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        mov edx, VOL4_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call volume.mount_volume
        test eax, eax
        jnz .s5_fail
        cmp qword [rip + vol_state + volume.VolumeState.superblock + format.Superblock.generation], 3
        jne .s5_fail
        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s5_fail

        // ---- Fault 3: CUT_PRE_FLUSH2 (FLUSH 1 + Superblock(4) durable, cut right before FLUSH 2!) ----
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_f3_bin]
        mov ecx, STR_F3_BIN_LEN
        lea r8, [rip + id_file_b]
        call volume.create_file
        test eax, eax
        jnz .s5_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_b]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s5_fail

        mov qword [rip + disk_state + RamDiskState.cut_mode], CUT_PRE_FLUSH2
        mov qword [rip + disk_state + RamDiskState.flush_stage], 0
        mov qword [rip + disk_state + RamDiskState.cut_triggered], 0
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        cmp eax, format.STATUS_IO_ERROR
        jne .s5_fail
        cmp qword [rip + disk_state + RamDiskState.cut_triggered], 1
        jne .s5_fail

        lea rdi, [rip + vol_state]
        call volume.discard_volume_state
        call simulate_power_loss

        // Remount MUST recover atomically at generation 4 with f3_bin intact AND 0 corruption!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        mov edx, VOL4_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        call volume.mount_volume
        test eax, eax
        jnz .s5_fail
        cmp qword [rip + vol_state + volume.VolumeState.superblock + format.Superblock.generation], 4
        jne .s5_fail
        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s5_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_b]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 16384
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s5_fail
        cmp qword [rip + bytes_read_tmp], 16384
        jne .s5_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + small_write_buf]
        mov edx, 16384
        call crypto.compare_bytes
        test eax, eax
        jnz .s5_fail

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s5_fail
        call destroy_ramdisk

        lea rdi, [rip + msg_s5]
        mov esi, MSG_S5_LEN
        call write_stdout

        // ====================================================================
        // SUITE 6: Reverse Cross-Oracle (gfs_tool.py pack -> volume.hydro -> verify)
        // ====================================================================
        lea rdi, [rip + path_py_packed]
        call load_file_to_ramdisk
        mov r12, rax                        // total_blocks of gfs_py_packed.img

        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        mov rdx, r12
        mov ecx, DISK_BLOCK_BYTES
        call volume.mount_volume
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s6_fail

        // Read & verify /hello.txt packed by Python gfs_tool.py!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_py_hello]
        mov ecx, STR_PY_HELLO_LEN
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        test eax, eax
        jnz .s6_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 256
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s6_fail
        cmp qword [rip + bytes_read_tmp], STR_PY_HELLO_EXP_LEN
        jne .s6_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + str_py_hello_exp]
        mov edx, STR_PY_HELLO_EXP_LEN
        call crypto.compare_bytes
        test eax, eax
        jnz .s6_fail

        // Read & verify /sub/nested.txt packed by Python gfs_tool.py!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_py_sub]
        mov ecx, STR_PY_SUB_LEN
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        test eax, eax
        jnz .s6_fail
        mov r13, [rip + id_tmp]             // /sub directory ID

        lea rdi, [rip + vol_state]
        mov rsi, r13
        lea rdx, [rip + str_py_nested]
        mov ecx, STR_PY_NESTED_LEN
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        test eax, eax
        jnz .s6_fail
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 256
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s6_fail
        cmp qword [rip + bytes_read_tmp], STR_PY_NESTED_EXP_LEN
        jne .s6_fail
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + str_py_nested_exp]
        mov edx, STR_PY_NESTED_EXP_LEN
        call crypto.compare_bytes
        test eax, eax
        jnz .s6_fail

        // Simulate an interrupted mid-update transaction (create + write + rename -> abort)
        // on the Python-packed image BEFORE committing hydro_added.bin so gfs_tool.py verify
        // audits exact block coverage after an aborted transaction!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx1_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_aborted_bin]
        mov ecx, STR_W2_ABORTED_BIN_LEN
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xCC
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        call volume.abort_transaction
        test eax, eax
        jnz .s6_fail

        // Confirm aborted file is completely gone before committing unrelated hydro_added.bin!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_aborted_bin]
        mov ecx, STR_W2_ABORTED_BIN_LEN
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        cmp eax, format.STATUS_NOT_FOUND
        jne .s6_fail

        // Mutate the Python-packed image: create /hydro_added.bin (12,288 bytes = 3-block extent) + attribute!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_hydro_added]
        mov ecx, STR_HYDRO_ADDED_LEN
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + small_write_buf]
        mov esi, 12288
        mov edx, 0x7E
        call fill_pattern

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 12288
        call volume.write_file
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + attr_req]
        mov esi, volume.AttributeParams.SIZE
        call crypto.zero_bytes
        lea rax, [rip + str_attr_added]
        mov [rip + attr_req + volume.AttributeParams.name], rax
        mov qword [rip + attr_req + volume.AttributeParams.name_bytes], STR_ATTR_ADDED_LEN
        lea rax, [rip + str_attr_added_val]
        mov [rip + attr_req + volume.AttributeParams.value], rax
        mov qword [rip + attr_req + volume.AttributeParams.value_bytes], STR_ATTR_ADDED_VAL_LEN
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        lea rdx, [rip + attr_req]
        call volume.set_attribute
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s6_fail

        lea rdi, [rip + path_py_mutated]
        call dump_durable_to_file
        call destroy_ramdisk

        lea rdi, [rip + msg_s6]
        mov esi, MSG_S6_LEN
        call write_stdout

        // ====================================================================
        // SUITE 7: Wave 2 — RENAME_FLAG_REPLACE, Real abort_transaction Rollback,
        //          list_snapshots & Scoped rollback_subtree + Snapshot Deletion
        // ====================================================================
        mov edi, VOL3_BLOCKS
        call init_ramdisk

        lea rdi, [rip + fmt_opts]
        mov esi, volume.FormatOptions.SIZE
        call crypto.zero_bytes
        mov qword [rip + fmt_opts + volume.FormatOptions.total_blocks], VOL3_BLOCKS
        mov dword [rip + fmt_opts + volume.FormatOptions.block_bytes], DISK_BLOCK_BYTES
        mov dword [rip + fmt_opts + volume.FormatOptions.metadata_page_bytes], DISK_PAGE_BYTES
        lea rdi, [rip + vol_state]
        lea rsi, [rip + backend]
        lea rdx, [rip + fmt_opts]
        call volume.format_volume
        test eax, eax
        jnz .s7_fail_ren

        // ---- 7a. Atomic Object Replace (RENAME_FLAG_REPLACE) ----
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_dir_a]
        mov ecx, STR_W2_DIR_A_LEN
        lea r8, [rip + id_branch_a]
        call volume.create_directory
        test eax, eax
        jnz .s7_fail_ren

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_dir_b]
        mov ecx, STR_W2_DIR_B_LEN
        lea r8, [rip + id_branch_b]
        call volume.create_directory
        test eax, eax
        jnz .s7_fail_ren

        // Create /w2_dir_a/src.bin (16 KiB of 0xAA), /w2_dir_a/dst.bin (16 KiB of 0xBB),
        // /w2_dir_b/cross_dst.bin (16 KiB of 0xCC), /w2_dir_b/nonempty_dir/child.txt, /w2_dir_b/empty_dir
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_a]
        lea rdx, [rip + str_w2_src]
        mov ecx, STR_W2_SRC_LEN
        lea r8, [rip + id_file_a]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xAA
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_a]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_ren

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_a]
        lea rdx, [rip + str_w2_dst]
        mov ecx, STR_W2_DST_LEN
        lea r8, [rip + id_file_b]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xBB
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_b]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_ren

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_b]
        lea rdx, [rip + str_w2_cross_dst]
        mov ecx, STR_W2_CROSS_DST_LEN
        lea r8, [rip + id_file_x]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xCC
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_x]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_ren

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_b]
        lea rdx, [rip + str_w2_nonempty]
        mov ecx, STR_W2_NONEMPTY_LEN
        lea r8, [rip + id_sub_a]
        call volume.create_directory
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_sub_a]
        lea rdx, [rip + str_w2_child]
        mov ecx, STR_W2_CHILD_LEN
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_ren

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_b]
        lea rdx, [rip + str_w2_empty_dir]
        mov ecx, STR_W2_EMPTY_DIR_LEN
        lea r8, [rip + id_sub_b]
        call volume.create_directory
        test eax, eax
        jnz .s7_fail_ren

        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_ren
        mov rax, [rip + vol_state + volume.VolumeState.allocator + allocator.AllocatorState.free_blocks]
        mov [rip + free_before_w2], rax

        // Without RENAME_FLAG_REPLACE -> MUST return STATUS_EXISTS!
        mov rax, [rip + id_branch_a]
        mov [rip + rename_req + volume.RenameParams.source_directory_id], rax
        lea rdx, [rip + str_w2_src]
        mov [rip + rename_req + volume.RenameParams.source_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.source_name_bytes], STR_W2_SRC_LEN
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rdx, [rip + str_w2_dst]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_DST_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        xor edx, edx
        call volume.rename_child_ex
        cmp eax, format.STATUS_EXISTS
        jne .s7_fail_ren

        // Same-object replace (src.bin -> src.bin) -> STATUS_OK no-op!
        lea rdx, [rip + str_w2_src]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_SRC_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        mov edx, volume.RENAME_FLAG_REPLACE
        call volume.rename_child_ex
        test eax, eax
        jnz .s7_fail_ren

        // File over dir -> STATUS_INVALID!
        mov rax, [rip + id_branch_b]
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rdx, [rip + str_w2_empty_dir]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_EMPTY_DIR_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        mov edx, volume.RENAME_FLAG_REPLACE
        call volume.rename_child_ex
        cmp eax, format.STATUS_INVALID
        jne .s7_fail_ren

        // Dir over file -> STATUS_INVALID!
        mov rax, [rip + id_branch_b]
        mov [rip + rename_req + volume.RenameParams.source_directory_id], rax
        lea rdx, [rip + str_w2_empty_dir]
        mov [rip + rename_req + volume.RenameParams.source_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.source_name_bytes], STR_W2_EMPTY_DIR_LEN
        mov rax, [rip + id_branch_a]
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rdx, [rip + str_w2_dst]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_DST_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        mov edx, volume.RENAME_FLAG_REPLACE
        call volume.rename_child_ex
        cmp eax, format.STATUS_INVALID
        jne .s7_fail_ren

        // Dir over non-empty dir -> STATUS_BUSY!
        mov rax, [rip + id_branch_b]
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rdx, [rip + str_w2_nonempty]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_NONEMPTY_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        mov edx, volume.RENAME_FLAG_REPLACE
        call volume.rename_child_ex
        cmp eax, format.STATUS_BUSY
        jne .s7_fail_ren

        // Same-dir atomic file replace: /w2_dir_a/src.bin -> /w2_dir_a/dst.bin!
        mov rax, [rip + id_branch_a]
        mov [rip + rename_req + volume.RenameParams.source_directory_id], rax
        lea rdx, [rip + str_w2_src]
        mov [rip + rename_req + volume.RenameParams.source_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.source_name_bytes], STR_W2_SRC_LEN
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rdx, [rip + str_w2_dst]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_DST_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        mov edx, volume.RENAME_FLAG_REPLACE
        call volume.rename_child_ex
        test eax, eax
        jnz .s7_fail_ren

        // Cross-dir atomic file replace: /w2_dir_a/dst.bin -> /w2_dir_b/cross_dst.bin!
        mov rax, [rip + id_branch_a]
        mov [rip + rename_req + volume.RenameParams.source_directory_id], rax
        lea rdx, [rip + str_w2_dst]
        mov [rip + rename_req + volume.RenameParams.source_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.source_name_bytes], STR_W2_DST_LEN
        mov rax, [rip + id_branch_b]
        mov [rip + rename_req + volume.RenameParams.target_directory_id], rax
        lea rdx, [rip + str_w2_cross_dst]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_CROSS_DST_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        mov edx, volume.RENAME_FLAG_REPLACE
        call volume.rename_child_ex
        test eax, eax
        jnz .s7_fail_ren

        // Drain P1 deferred frees across 3 checkpoints and verify old extents reclaimed!
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_ren

        // Two 16 KiB (4-block) extents retired -> free_blocks MUST have grown by >= 8 blocks!
        mov rax, [rip + vol_state + volume.VolumeState.allocator + allocator.AllocatorState.free_blocks]
        mov rbx, [rip + free_before_w2]
        add rbx, 8
        cmp rax, rbx
        jb .s7_fail_ren

        // Verify /w2_dir_b/cross_dst.bin contains 16 KiB of 0xAA!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_branch_b]
        lea rdx, [rip + str_w2_cross_dst]
        mov ecx, STR_W2_CROSS_DST_LEN
        lea r8, [rip + id_file_x]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        test eax, eax
        jnz .s7_fail_ren
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xAA
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_x]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 16384
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s7_fail_ren
        cmp qword [rip + bytes_read_tmp], 16384
        jne .s7_fail_ren
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + small_write_buf]
        mov edx, 16384
        call crypto.compare_bytes
        test eax, eax
        jnz .s7_fail_ren

        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s7_fail_ren

        // ---- 7b. Real abort_transaction Rollback (create + write + rename -> abort -> unrelated commit) ----
        lea rdi, [rip + vol_state]
        lea rsi, [rip + tx1_id]
        call volume.begin_transaction
        test eax, eax
        jnz .s7_fail_abt

        // Create /tx_aborted_dir + /tx_aborted_dir/aborted_payload.bin (16 KiB of 0xDD) + rename to aborted_renamed.bin
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_aborted_dir]
        mov ecx, STR_W2_ABORTED_DIR_LEN
        lea r8, [rip + id_tmp]
        call volume.create_directory
        test eax, eax
        jnz .s7_fail_abt
        mov r12, [rip + id_tmp]

        lea rdi, [rip + vol_state]
        mov rsi, r12
        lea rdx, [rip + str_w2_aborted_bin]
        mov ecx, STR_W2_ABORTED_BIN_LEN
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_abt
        mov r13, [rip + id_tmp]

        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xDD
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, r13
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_abt

        mov [rip + rename_req + volume.RenameParams.source_directory_id], r12
        lea rdx, [rip + str_w2_aborted_bin]
        mov [rip + rename_req + volume.RenameParams.source_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.source_name_bytes], STR_W2_ABORTED_BIN_LEN
        mov [rip + rename_req + volume.RenameParams.target_directory_id], r12
        lea rdx, [rip + str_w2_aborted_ren]
        mov [rip + rename_req + volume.RenameParams.target_name], rdx
        mov qword [rip + rename_req + volume.RenameParams.target_name_bytes], STR_W2_ABORTED_REN_LEN
        lea rdi, [rip + vol_state]
        lea rsi, [rip + rename_req]
        xor edx, edx
        call volume.rename_child_ex
        test eax, eax
        jnz .s7_fail_abt

        // Also overwrite /w2_dir_b/cross_dst.bin with 0xEE inside the tx!
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xEE
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_x]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_abt

        // ABORT transaction -> MUST revert ALL mutations and restore allocator free_extents!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + tx1_id]
        call volume.abort_transaction
        test eax, eax
        jnz .s7_fail_abt

        // Commit an unrelated file /after_abort_ok.txt -> aborted changes MUST NOT persist!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_survived]
        mov ecx, STR_W2_SURVIVED_LEN
        lea r8, [rip + id_tmp]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_abt
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_tmp]
        xor edx, edx
        lea rcx, [rip + str_w2_survived_d]
        mov r8d, STR_W2_SURVIVED_D_LEN
        call volume.write_file
        test eax, eax
        jnz .s7_fail_abt
        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_abt

        // Assert /tx_aborted_dir is GONE!
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_aborted_dir]
        mov ecx, STR_W2_ABORTED_DIR_LEN
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        cmp eax, format.STATUS_NOT_FOUND
        jne .s7_fail_abt

        // Assert /w2_dir_b/cross_dst.bin STILL has 0xAA (NOT 0xEE)!
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0xAA
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_file_x]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 16384
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s7_fail_abt
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + small_write_buf]
        mov edx, 16384
        call crypto.compare_bytes
        test eax, eax
        jnz .s7_fail_abt

        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s7_fail_abt

        // ---- 7c. list_snapshots & Scoped rollback_subtree ("System" vs "/Home") ----
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_system]
        mov ecx, STR_W2_SYSTEM_LEN
        lea r8, [rip + id_w2_sys]
        call volume.create_directory
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_home]
        mov ecx, STR_W2_HOME_LEN
        lea r8, [rip + id_w2_home]
        call volume.create_directory
        test eax, eax
        jnz .s7_fail_snap

        // /System/app.exe = 16 KiB extent filled with 0x31 ('1')
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_sys]
        lea rdx, [rip + str_w2_app_exe]
        mov ecx, STR_W2_APP_EXE_LEN
        lea r8, [rip + id_w2_app]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_snap
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0x31
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_app]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_snap

        // /Home/notes.txt = "before"
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_home]
        lea rdx, [rip + str_w2_notes]
        mov ecx, STR_W2_NOTES_LEN
        lea r8, [rip + id_w2_notes]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_snap
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_notes]
        xor edx, edx
        lea rcx, [rip + str_w2_before]
        mov r8d, STR_W2_BEFORE_LEN
        call volume.write_file
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_snap

        // Take snapshot snap1
        lea rdi, [rip + vol_state]
        lea rsi, [rip + snap1_id]
        call volume.create_snapshot
        test eax, eax
        jnz .s7_fail_snap

        // Verify list_snapshots returns 1 snapshot matching snap1_id!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + snap_list_buf]
        mov edx, 4
        lea rcx, [rip + snap_list_count]
        call volume.list_snapshots
        test eax, eax
        jnz .s7_fail_snap
        cmp qword [rip + snap_list_count], 1
        jne .s7_fail_snap
        mov rax, [rip + snap1_id]
        cmp [rip + snap_list_buf + volume.SnapshotInfo.snapshot_id], rax
        jne .s7_fail_snap

        // Update /System/app.exe -> 16 KiB of 0x32 ('2'), add /System/extra_bad.txt,
        // AND concurrently write /Home/notes.txt = "after-concurrent-write"!
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0x32
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_app]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_sys]
        lea rdx, [rip + str_w2_extra_bad]
        mov ecx, STR_W2_EXTRA_BAD_LEN
        lea r8, [rip + id_w2_extra]
        call volume.create_file
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_notes]
        xor edx, edx
        lea rcx, [rip + str_w2_after_user]
        mov r8d, STR_W2_AFTER_USER_LEN
        call volume.write_file
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_snap

        // Edge case 1: nonexistent snapshot -> STATUS_NOT_FOUND
        lea rdi, [rip + vol_state]
        mov rsi, [rip + snap1_id]
        add rsi, 999
        lea rdx, [rip + str_w2_system]
        mov ecx, STR_W2_SYSTEM_LEN
        call volume.rollback_subtree
        cmp eax, format.STATUS_NOT_FOUND
        jne .s7_fail_snap

        // Edge case 2: nonexistent subtree in snapshot -> STATUS_NOT_FOUND
        lea rdi, [rip + vol_state]
        mov rsi, [rip + snap1_id]
        lea rdx, [rip + str_w2_missing]
        mov ecx, STR_W2_MISSING_LEN
        call volume.rollback_subtree
        cmp eax, format.STATUS_NOT_FOUND
        jne .s7_fail_snap

        // Edge case 3: immutable file inside live /System -> STATUS_ACCESS_DENIED!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_extra]
        mov edx, format.OBJECT_FLAG_IMMUTABLE
        call volume.set_object_flags
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        mov rsi, [rip + snap1_id]
        lea rdx, [rip + str_w2_system]
        mov ecx, STR_W2_SYSTEM_LEN
        call volume.rollback_subtree
        cmp eax, format.STATUS_ACCESS_DENIED
        jne .s7_fail_snap

        // Clear immutability on /System/extra_bad.txt
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_extra]
        xor edx, edx
        call volume.set_object_flags
        test eax, eax
        jnz .s7_fail_snap

        // Execute scoped rollback_subtree(snap1, "System") -> STATUS_OK!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + snap1_id]
        lea rdx, [rip + str_w2_system]
        mov ecx, STR_W2_SYSTEM_LEN
        call volume.rollback_subtree
        test eax, eax
        jnz .s7_fail_snap

        // Look up restored /System and /System/app.exe (fresh object IDs!)
        lea rdi, [rip + vol_state]
        mov esi, format.ROOT_DIRECTORY_ID
        lea rdx, [rip + str_w2_system]
        mov ecx, STR_W2_SYSTEM_LEN
        lea r8, [rip + id_w2_sys]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        test eax, eax
        jnz .s7_fail_snap

        // /System/extra_bad.txt MUST be gone!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_sys]
        lea rdx, [rip + str_w2_extra_bad]
        mov ecx, STR_W2_EXTRA_BAD_LEN
        lea r8, [rip + id_tmp]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        cmp eax, format.STATUS_NOT_FOUND
        jne .s7_fail_snap

        // /System/app.exe MUST equal 16 KiB of 0x31 ('1')!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_sys]
        lea rdx, [rip + str_w2_app_exe]
        mov ecx, STR_W2_APP_EXE_LEN
        lea r8, [rip + id_w2_app]
        lea r9, [rip + kind_tmp]
        call volume.lookup_child
        test eax, eax
        jnz .s7_fail_snap
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0x31
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_app]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 16384
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s7_fail_snap
        cmp qword [rip + bytes_read_tmp], 16384
        jne .s7_fail_snap
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + small_write_buf]
        mov edx, 16384
        call crypto.compare_bytes
        test eax, eax
        jnz .s7_fail_snap

        // /Home/notes.txt MUST STILL equal "after-concurrent-write"!
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_notes]
        xor edx, edx
        lea rcx, [rip + small_read_buf]
        mov r8d, 256
        lea r9, [rip + bytes_read_tmp]
        call volume.read_file
        test eax, eax
        jnz .s7_fail_snap
        cmp qword [rip + bytes_read_tmp], STR_W2_AFTER_USER_LEN
        jne .s7_fail_snap
        lea rdi, [rip + small_read_buf]
        lea rsi, [rip + str_w2_after_user]
        mov edx, STR_W2_AFTER_USER_LEN
        call crypto.compare_bytes
        test eax, eax
        jnz .s7_fail_snap

        // verify_volume passes right after rollback!
        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s7_fail_snap

        // Subsequent write after rollback + delete_snapshot + verify_volume + clean unmount!
        lea rdi, [rip + small_write_buf]
        mov esi, 16384
        mov edx, 0x33
        call fill_pattern
        lea rdi, [rip + vol_state]
        mov rsi, [rip + id_w2_app]
        xor edx, edx
        lea rcx, [rip + small_write_buf]
        mov r8d, 16384
        call volume.write_file
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        mov rsi, [rip + snap1_id]
        call volume.delete_snapshot
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        call volume.checkpoint_volume
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        lea rsi, [rip + checked_pages]
        lea rdx, [rip + checked_objects]
        call volume.verify_volume
        test eax, eax
        jnz .s7_fail_snap

        lea rdi, [rip + vol_state]
        call volume.unmount_volume
        test eax, eax
        jnz .s7_fail_snap
        call destroy_ramdisk

        lea rdi, [rip + msg_s7]
        mov esi, MSG_S7_LEN
        call write_stdout

        // Free big work buffers & exit cleanly!
        mov rdi, [rip + big_write_ptr]
        mov esi, BIG_FILE_BYTES
        call munmap_anon
        mov rdi, [rip + big_read_ptr]
        mov esi, BIG_FILE_BYTES
        call munmap_anon

        lea rdi, [rip + msg_all]
        mov esi, MSG_ALL_LEN
        call write_stdout

        mov eax, SYS_EXIT
        xor edi, edi
        syscall

    // ========================================================================
    // Failure Labels (2-character diagnostic codes)
    // ========================================================================
    .boot_fail:
        mov edi, 0x3042                     // "B0"
        jmp fail_step
    .s1_fail_fmt:
        mov edi, 0x3131                     // "11"
        jmp fail_step
    .s1_fail_dir:
        mov edi, 0x3231                     // "12"
        jmp fail_step
    .s1_fail_file:
        mov edi, 0x3331                     // "13"
        jmp fail_step
    .s1_fail_ext:
        mov edi, 0x3431                     // "14"
        jmp fail_step
    .s1_fail_deep:
        mov edi, 0x3531                     // "15"
        jmp fail_step
    .s1_fail_tiny:
        mov edi, 0x3631                     // "16"
        jmp fail_step
    .s1_fail_big:
        mov edi, 0x3731                     // "17"
        jmp fail_step
    .s1_fail_attr:
        mov edi, 0x3831                     // "18"
        jmp fail_step
    .s1_fail_list:
        mov edi, 0x3931                     // "19"
        jmp fail_step
    .s1_fail_cp:
        mov edi, 0x4131                     // "1A"
        jmp fail_step
    .s1_fail_leak:
        mov edi, 0x4231                     // "1B"
        jmp fail_step
    .s1_fail_lz4:
        mov edi, 0x4331                     // "1C"
        jmp fail_step
    .s2_fail_mnt:
        mov edi, 0x3132                     // "21"
        jmp fail_step
    .s2_fail_rb:
        mov edi, 0x3232                     // "22"
        jmp fail_step
    .s2_fail_stat:
        mov edi, 0x3332                     // "23"
        jmp fail_step
    .s2_fail_ren:
        mov edi, 0x3432                     // "24"
        jmp fail_step
    .s2_fail_cyc:
        mov edi, 0x3532                     // "25"
        jmp fail_step
    .s2_fail_quo:
        mov edi, 0x3632                     // "26"
        jmp fail_step
    .s2_fail_del:
        mov edi, 0x3732                     // "27"
        jmp fail_step
    .s3_fail:
        mov edi, 0x3033                     // "30"
        jmp fail_step
    .s4_fail:
        mov edi, 0x3034                     // "40"
        jmp fail_step
    .s5_fail:
        mov edi, 0x3035                     // "50"
        jmp fail_step
    .s6_fail:
        mov edi, 0x3036                     // "60"
        jmp fail_step
    .s7_fail_ren:
        mov edi, 0x3137                     // "71"
        jmp fail_step
    .s7_fail_abt:
        mov edi, 0x3237                     // "72"
        jmp fail_step
    .s7_fail_snap:
        mov edi, 0x3337                     // "73"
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
end

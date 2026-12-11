// user/gfs/cli/gfs_host.asm — Standalone Host CLI Executable (`build/gfs-tool`)
// Supports Linux x86_64 (--target sysv_x64), Linux AArch64 (--target aapcs64), and macOS Apple Silicon (--target darwin_a64).
// Wraps user/gfs/core/{format,crypto,tree,allocator,volume}.asm directly with zero duplicated filesystem logic!
// Build (Linux x64):     sapphire build --target sysv_x64   -I . -o build/gfs-tool user/gfs/cli/gfs_host.asm
// Build (macOS ARM64):   sapphire build --target darwin_a64 -I . -o build/gfs-tool user/gfs/cli/gfs_host.asm

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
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

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal(entry=_start, base=ehdr, text_end=file_end, file_end=file_end, uuid0=0x74736667, uuid1=0x3436616f, uuid2=0x7261645f, uuid3=0x006e6977)
else
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=mem_end - text_end)
end

align 4
_start:
if_abi darwin_a64
    // macOS ARM64 LC_MAIN entry: x0 = argc, x1 = argv (SP 16-byte aligned)
    bl cli.run_cli
    b io.exit_process
elseif_arch aarch64
    // Linux AArch64 initial stack: [sp] = argc, [sp+8] = argv[0]
    ldr x0, [sp]
    add x1, sp, 8
    mov x2, sp
    and x2, x2, ~15
    mov sp, x2
    bl cli.run_cli
    b io.exit_process
elseif_arch x86
    // Linux x86_64 initial stack: [rsp] = argc, [rsp+8] = argv[0]
    mov rdi, qword [rsp]
    lea rsi, [rsp + 8]
    and rsp, -16
    call cli.run_cli
    mov rdi, rax
    call io.exit_process
end

// ============================================================================
// Emitted Freestanding GFS v1 Core & CLI Code / Read-Only Data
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

if_abi darwin_a64
    align 0x4000
file_end:
else
    align 4096
text_end:

// ============================================================================
// Minimal RW Segment (heap allocations use mmap/munmap on demand)
// ============================================================================

mem_end = text_end + 4096
end

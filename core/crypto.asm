// user/gfs/core/crypto.asm — GFS v1 Freestanding Cryptographic, Compression & Byte Primitives
// Dependencies: std/crypto/blake3.asm, std/crypto/chacha20_poly1305.asm, std/compress/lz4.asm, std/mem.asm
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, pure integer (`--no-simd`), 0 bytes emitted on import.
// All routines are contract-verified via `kyogre check --target sysv_x64,aapcs64 --contracts`
// and directly callable from Hydro via `import "user/gfs/core/crypto.asm" as crypto`.
// Regions: text
//
// Frozen GFS v1 Formulas (must match offline gfs_tool.py byte-for-byte):
//   1. hash_blake3_256(data, byte_count, out_digest):
//        Official unkeyed BLAKE3-256 (32-byte digest).
//   2. hash_blake3_keyed_256(key32, data, byte_count, out_digest):
//        Official keyed BLAKE3-256 (domain flag KEYED_HASH = 16, 32-byte key).
//   3. hash_keyed_u64(salt, data, byte_count) -> u64:
//        key32 = [le64(salt), le64(salt), le64(salt), le64(salt)] (32 bytes);
//        digest = official keyed BLAKE3-256(key=key32, data=data[0..byte_count));
//        return le64(digest[0..8]).
//   4. derive_block_cipher_material(master_key32, salt16, birth_generation, out_subkey32, out_nonce12):
//        kdf_input[0..32) = "GFS1AEAD" || salt16[0..16) || le64(birth_generation);
//        material[0..44)  = official keyed BLAKE3 XOF(key=master_key32, data=kdf_input, out_len=44);
//        out_subkey32 = material[0..32), out_nonce12 = material[32..44).
//   5. seal_aead / open_aead:
//        Official RFC 8439 ChaCha20-Poly1305 AEAD over AeadRequest (identical layout to std AeadParams).

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem

if_arch x86
    bits 64
end

// ============================================================================
// Constants & Layout Proofs
// ============================================================================

BLAKE3_DIGEST_BYTES    = blake3.DIGEST_SIZE     // 32
BLAKE3_KEY_BYTES       = 32
BLAKE3_FLAG_KEYED_HASH = 16                     // Official BLAKE3 KEYED_HASH domain flag (1 << 4)

AEAD_KEY_BYTES         = aead.CHACHA20_KEY_SIZE   // 32
AEAD_NONCE_BYTES       = aead.CHACHA20_NONCE_SIZE // 12
AEAD_SALT_BYTES        = 16
AEAD_TAG_BYTES         = aead.POLY1305_TAG_SIZE   // 16
AEAD_MATERIAL_BYTES    = AEAD_KEY_BYTES + AEAD_NONCE_BYTES // 44

LZ4_SCRATCH_BYTES      = lz4.LZ4_SCRATCH_BYTES  // 4096

// Status codes matching user/gfs/core/format.hydro & Ruby L0 src/l0_abi/errors.asm
RESULT_OK              = 0
RESULT_INVALID         = -1
RESULT_AUTH_FAILED     = -13

assert blake3.Blake3Ctx.SIZE == 1872
assert blake3.Blake3Ctx.cv == 0

// Plain-English AEAD parameter record (64 bytes, binary-identical to std AeadParams).
// Used because Hydro and portable Kyogre ABI pass up to 6 register arguments (abi.arg0..abi.arg5).
struct AeadRequest, layout=c
    key:              u64 // hydro: *const u8  (+0,  32-byte ChaCha20-Poly1305 key)
    nonce:            u64 // hydro: *const u8  (+8,  12-byte RFC 8439 nonce)
    associated_data:  u64 // hydro: *const u8  (+16, optional authenticated associated data)
    associated_bytes: u64 //                   (+24, byte length of associated_data)
    input:            u64 // hydro: *const u8  (+32, plaintext for seal, ciphertext for open)
    output:           u64 // hydro: *u8        (+40, ciphertext for seal, plaintext for open)
    byte_count:       u64 //                   (+48, payload byte length)
    tag:              u64 // hydro: *u8        (+56, 16-byte Poly1305 tag: out for seal, in for open)
end
assert AeadRequest.SIZE == aead.AeadParams.SIZE
assert AeadRequest.key == aead.AeadParams.key
assert AeadRequest.nonce == aead.AeadParams.nonce
assert AeadRequest.associated_data == aead.AeadParams.aad
assert AeadRequest.associated_bytes == aead.AeadParams.aad_len
assert AeadRequest.input == aead.AeadParams.src
assert AeadRequest.output == aead.AeadParams.dst
assert AeadRequest.byte_count == aead.AeadParams.len
assert AeadRequest.tag == aead.AeadParams.tag

// ============================================================================
// Machine-Checked Contracts & Hydro Signatures
// ============================================================================

// hydro: function hash_blake3_256(data: *const u8, byte_count: u64, out_digest: *u8)
contract hash_blake3_256
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.t0, abi.t1, flags
    stack_max 2576
    stack_net 0
end

// hydro: function hash_blake3_keyed_256(key32: *const u8, data: *const u8, byte_count: u64, out_digest: *u8)
contract hash_blake3_keyed_256
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.t0, abi.t1, flags
    stack_max 2480
    stack_net 0
end

// hydro: function hash_keyed_u64(salt: u64, data: *const u8, byte_count: u64): u64
contract hash_keyed_u64
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
    stack_max 2560
    stack_net 0
end

// hydro: function lz4_compress_bound(source_bytes: u64): u64
contract lz4_compress_bound
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, flags
    stack_max 16
    stack_net 0
end

// hydro: function compress_lz4(source: *const u8, source_bytes: u64, destination: *u8, destination_capacity: u64, scratch: *u32): (u64, u64)
contract compress_lz4
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 112
    stack_net 0
end

// hydro: function decompress_lz4(source: *const u8, source_bytes: u64, destination: *u8, destination_capacity: u64): (u64, u64)
contract decompress_lz4
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.ret1, abi.t0, flags
    stack_max 80
    stack_net 0
end

// hydro: function derive_block_cipher_material(master_key32: *const u8, salt16: *const u8, birth_generation: u64, out_subkey32: *u8, out_nonce12: *u8): i32
contract derive_block_cipher_material
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
    stack_max 2560
    stack_net 0
end

// hydro: function seal_aead(request: *const AeadRequest): i32
contract seal_aead
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
    stack_max 624
    stack_net 0
end

// hydro: function open_aead(request: *const AeadRequest): i32
contract open_aead
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
    stack_max 640
    stack_net 0
end

// hydro: function copy_bytes(destination: *u8, source: *const u8, byte_count: u64)
contract copy_bytes
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, flags
    stack_max 16
    stack_net 0
end

// hydro: function zero_bytes(destination: *u8, byte_count: u64)
contract zero_bytes
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.ret0, flags
    stack_max 16
    stack_net 0
end

// hydro: function secure_zero_bytes(destination: *u8, byte_count: u64)
contract secure_zero_bytes
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.arg0, abi.arg1, flags
    stack_max 16
    stack_net 0
end

// hydro: function compare_bytes(left: *const u8, right: *const u8, byte_count: u64): i32
contract compare_bytes
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.ret0, flags
    stack_max 16
    stack_net 0
end

// hydro: function bytes_equal_constant_time(left: *const u8, right: *const u8, byte_count: u64): bool
contract bytes_equal_constant_time
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, flags
    stack_max 16
    stack_net 0
end

// ============================================================================
// Implementation (region text, 0 bytes emitted on import)
// ============================================================================

region text, align=16

    // hash_blake3_256(data, byte_count, out_digest)
    align 4
    hash_blake3_256:
        do
            let data_ptr @ abi.arg0, byte_count @ abi.arg1, out_digest @ abi.arg2, out_len @ abi.arg3
            if out_digest == 0 then
                ret
            end
            if byte_count ~= 0 then
                if data_ptr == 0 then
                    ret
                end
            end
            frame save abi.lr, align 16
                out_len = BLAKE3_DIGEST_BYTES
                invoke blake3.hash
            end
            ret
        end

    // hash_blake3_keyed_256(key32, data, byte_count, out_digest)
    // Official keyed BLAKE3-256 (KEYED_HASH = 16) using std/crypto/blake3.asm update + finish.
    align 4
    hash_blake3_keyed_256:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0, t1 @ abi.t1
            let data_s @ abi.s0, count_s @ abi.s1, out_s @ abi.s2

            if a0 == 0 then
                ret
            end
            if a3 == 0 then
                ret
            end
            if a2 ~= 0 then
                if a1 == 0 then
                    ret
                end
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(ctx: u8[blake3.Blake3Ctx.SIZE]), align 16
                data_s := a1
                count_s := a2
                out_s := a3

                // Initialize Blake3Ctx for official keyed mode: cv = key = key32, flags = KEYED_HASH (16)
                addr_stack @a1, frame.ctx
                a2 := a1
                a2 += blake3.Blake3Ctx.key
                t0 = 0
                while t0 <u 8 do
                    t1 = mem32[a0 + t0 * 4]
                    mem32[a1 + t0 * 4] = t1:32
                    mem32[a2 + t0 * 4] = t1:32
                    t0 += 1
                end
                t0 = 0
                mem64[a1 + blake3.Blake3Ctx.chunk_ctr] = t0
                mem8[a1 + blake3.Blake3Ctx.buf_len] = t0
                mem8[a1 + blake3.Blake3Ctx.blocks_c] = t0
                mem8[a1 + blake3.Blake3Ctx.cv_stack_n] = t0
                t0 = BLAKE3_FLAG_KEYED_HASH
                mem8[a1 + blake3.Blake3Ctx.flags] = t0

                // Feed data and extract 32-byte digest
                a0 := a1
                a1 := data_s
                a2 := count_s
                invoke blake3.update

                addr_stack @a0, frame.ctx
                a1 := out_s
                a2 = BLAKE3_DIGEST_BYTES
                invoke blake3.finish

                // Scrub stack context containing key words
                addr_stack @a0, frame.ctx
                a1 = blake3.Blake3Ctx.SIZE
                invoke mem.secure_zero
            end
            ret
        end

    // hash_keyed_u64(salt, data, byte_count) -> u64
    // Frozen GFS v1 directory & attribute key hash:
    //   key32 = [le64(salt), le64(salt), le64(salt), le64(salt)]
    //   digest = official keyed BLAKE3-256(key=key32, data=data[0..byte_count))
    //   return le64(digest[0..8])
    align 4
    hash_keyed_u64:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0
            if a2 ~= 0 then
                if a1 == 0 then
                    r0 = 0
                    ret
                end
            end
            frame save abi.lr, locals(key32: u8[32], digest: u8[32]), align 16
                mem64[stack + frame.key32 + 0] = a0
                mem64[stack + frame.key32 + 8] = a0
                mem64[stack + frame.key32 + 16] = a0
                mem64[stack + frame.key32 + 24] = a0

                addr_stack @a0, frame.key32
                addr_stack @a3, frame.digest
                invoke hash_blake3_keyed_256

                r0 = mem64[stack + frame.digest]
            end
            ret
        end

    // lz4_compress_bound(source_bytes) -> max_compressed_bytes
    align 4
    lz4_compress_bound:
        do
            frame save abi.lr, align 16
                invoke lz4.compress_bound
            end
            ret
        end

    // compress_lz4(source, source_bytes, destination, destination_capacity, scratch) -> (written_bytes, ok)
    align 4
    compress_lz4:
        do
            frame save abi.lr, align 16
                invoke lz4.compress
            end
            ret
        end

    // decompress_lz4(source, source_bytes, destination, destination_capacity) -> (written_bytes, ok)
    align 4
    decompress_lz4:
        do
            frame save abi.lr, align 16
                invoke lz4.decompress
            end
            ret
        end

    // derive_block_cipher_material(master_key32, salt16, birth_generation, out_subkey32, out_nonce12) -> i32
    // Derives per-block (32B subkey, 12B RFC 8439 nonce) via official keyed BLAKE3 XOF (44 bytes):
    //   kdf_input = "GFS1AEAD" (8B) || salt16 (16B) || le64(birth_generation) (8B)
    align 4
    derive_block_cipher_material:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            let subkey_s @ abi.s0, nonce_s @ abi.s1

            if a0 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            if a1 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            if a3 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            if a4 == 0 then
                r0 = RESULT_INVALID
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, locals(ctx: u8[blake3.Blake3Ctx.SIZE], kdf_in: u8[32], material: u8[48]), align 16
                subkey_s := a3
                nonce_s := a4

                // Construct 32-byte domain-separated KDF input: "GFS1AEAD" || salt16 || le64(birth_generation)
                movi @t0, 0x31534647            // "GFS1" little-endian
                mem32[stack + frame.kdf_in + 0] = t0:32
                movi @t0, 0x44414541            // "AEAD" little-endian
                mem32[stack + frame.kdf_in + 4] = t0:32
                t0 = mem64[a1 + 0]
                mem64[stack + frame.kdf_in + 8] = t0
                t0 = mem64[a1 + 8]
                mem64[stack + frame.kdf_in + 16] = t0
                mem64[stack + frame.kdf_in + 24] = a2

                // Initialize Blake3Ctx in keyed mode with master_key32
                addr_stack @a1, frame.ctx
                a2 := a1
                a2 += blake3.Blake3Ctx.key
                t0 = 0
                while t0 <u 8 do
                    t1 = mem32[a0 + t0 * 4]
                    mem32[a1 + t0 * 4] = t1:32
                    mem32[a2 + t0 * 4] = t1:32
                    t0 += 1
                end
                t0 = 0
                mem64[a1 + blake3.Blake3Ctx.chunk_ctr] = t0
                mem8[a1 + blake3.Blake3Ctx.buf_len] = t0
                mem8[a1 + blake3.Blake3Ctx.blocks_c] = t0
                mem8[a1 + blake3.Blake3Ctx.cv_stack_n] = t0
                t0 = BLAKE3_FLAG_KEYED_HASH
                mem8[a1 + blake3.Blake3Ctx.flags] = t0

                // Hash 32-byte KDF input and extract 44 bytes of XOF material
                a0 := a1
                addr_stack @a1, frame.kdf_in
                a2 = 32
                invoke blake3.update

                addr_stack @a0, frame.ctx
                addr_stack @a1, frame.material
                a2 = AEAD_MATERIAL_BYTES
                invoke blake3.finish

                // Split 44 bytes -> out_subkey32 (32B) + out_nonce12 (12B)
                t0 = mem64[stack + frame.material + 0]
                mem64[subkey_s + 0] = t0
                t0 = mem64[stack + frame.material + 8]
                mem64[subkey_s + 8] = t0
                t0 = mem64[stack + frame.material + 16]
                mem64[subkey_s + 16] = t0
                t0 = mem64[stack + frame.material + 24]
                mem64[subkey_s + 24] = t0

                t0 = mem64[stack + frame.material + 32]
                mem64[nonce_s + 0] = t0
                t0 = mem32[stack + frame.material + 40]
                mem32[nonce_s + 8] = t0:32

                // Scrub sensitive stack key material
                addr_stack @a0, frame.material
                a1 = 48
                invoke mem.secure_zero
                addr_stack @a0, frame.kdf_in
                a1 = 32
                invoke mem.secure_zero
                addr_stack @a0, frame.ctx
                a1 = blake3.Blake3Ctx.SIZE
                invoke mem.secure_zero

                r0 = RESULT_OK
            end
            ret
        end

    // seal_aead(request: *const AeadRequest) -> i32 (RESULT_OK or RESULT_INVALID)
    align 4
    seal_aead:
        do
            let req @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            if req == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.key]
            if t0 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.nonce]
            if t0 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.tag]
            if t0 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.associated_bytes]
            if t0 ~= 0 then
                t0 = mem64[req + AeadRequest.associated_data]
                if t0 == 0 then
                    r0 = RESULT_INVALID
                    ret
                end
            end
            t0 = mem64[req + AeadRequest.byte_count]
            if t0 ~= 0 then
                t0 = mem64[req + AeadRequest.input]
                if t0 == 0 then
                    r0 = RESULT_INVALID
                    ret
                end
                t0 = mem64[req + AeadRequest.output]
                if t0 == 0 then
                    r0 = RESULT_INVALID
                    ret
                end
            end
            frame save abi.lr, align 16
                invoke aead.seal
                if r0 ~= 0 then
                    r0 = RESULT_OK
                else
                    r0 = RESULT_INVALID
                end
            end
            ret
        end

    // open_aead(request: *const AeadRequest) -> i32 (RESULT_OK, RESULT_AUTH_FAILED, or RESULT_INVALID)
    align 4
    open_aead:
        do
            let req @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            if req == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.key]
            if t0 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.nonce]
            if t0 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.tag]
            if t0 == 0 then
                r0 = RESULT_INVALID
                ret
            end
            t0 = mem64[req + AeadRequest.associated_bytes]
            if t0 ~= 0 then
                t0 = mem64[req + AeadRequest.associated_data]
                if t0 == 0 then
                    r0 = RESULT_INVALID
                    ret
                end
            end
            t0 = mem64[req + AeadRequest.byte_count]
            if t0 ~= 0 then
                t0 = mem64[req + AeadRequest.input]
                if t0 == 0 then
                    r0 = RESULT_INVALID
                    ret
                end
                t0 = mem64[req + AeadRequest.output]
                if t0 == 0 then
                    r0 = RESULT_INVALID
                    ret
                end
            end
            frame save abi.lr, align 16
                invoke aead.open
                if r0 ~= 0 then
                    r0 = RESULT_OK
                else
                    r0 = RESULT_AUTH_FAILED
                end
            end
            ret
        end

    // copy_bytes(destination, source, byte_count)
    align 4
    copy_bytes:
        do
            let dst @ abi.arg0, src @ abi.arg1, count @ abi.arg2
            if count == 0 then
                ret
            end
            if dst == 0 then
                ret
            end
            if src == 0 then
                ret
            end
            frame save abi.lr, align 16
                invoke mem.copy
            end
            ret
        end

    // zero_bytes(destination, byte_count)
    align 4
    zero_bytes:
        do
            let dst @ abi.arg0, count @ abi.arg1
            if count == 0 then
                ret
            end
            if dst == 0 then
                ret
            end
            frame save abi.lr, align 16
                invoke mem.zero
            end
            ret
        end

    // secure_zero_bytes(destination, byte_count)
    align 4
    secure_zero_bytes:
        do
            let dst @ abi.arg0, count @ abi.arg1
            if count == 0 then
                ret
            end
            if dst == 0 then
                ret
            end
            frame save abi.lr, align 16
                invoke mem.secure_zero
            end
            ret
        end

    // compare_bytes(left, right, byte_count) -> i32 (<0, 0, >0)
    align 4
    compare_bytes:
        do
            let left @ abi.arg0, right @ abi.arg1, count @ abi.arg2, r0 @ abi.ret0
            if count == 0 then
                r0 = 0
                ret
            end
            frame save abi.lr, align 16
                invoke mem.cmp
            end
            ret
        end

    // bytes_equal_constant_time(left, right, byte_count) -> bool (1 if equal, 0 otherwise)
    align 4
    bytes_equal_constant_time:
        do
            let left @ abi.arg0, right @ abi.arg1, count @ abi.arg2, r0 @ abi.ret0
            if count == 0 then
                r0 = 1
                ret
            end
            frame save abi.lr, align 16
                invoke mem.ct_eq
            end
            ret
        end

end

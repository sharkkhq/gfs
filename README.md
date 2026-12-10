# gfs — GeodeFS (GFS v1) & Open Storage Provider Protocol

**GeodeFS (GFS)** is Ruby OS's native, general-purpose, Copy-on-Write Merkle B+Tree filesystem, paired with the **Open Storage Provider Protocol (`OSP v1`)** and sandboxed compatibility shim SDK.

Built in **Hydro** (`.hydro` → portable Kyogre `.asm`) and **Kyogre assembly** (`.asm`) for dual-arch `x86_64` + `aarch64` parity.

## Design Invariants

- **Plain English inside and out:** Zero C-isms, zero cryptic abbreviations, zero module-prefix stutter.
- **Zero arbitrary limits:** Full 64-bit volume sizes, file sizes, extent sizes, and object identifiers; arbitrary-length UTF-8 filenames and extended attributes (inline fast path + external overflow extents); iterative arbitrary-depth directory trees; growable `VmObj`-backed runtime tables bounded only by `Job` memory budgets and real hardware capacity.
- **Userspace owns the work; the kernel owns the grants:** Runs as an isolated, restartable userspace service (`storage.exe`) over Ruby's mediated zero-copy `BlockVolume` + `DmaBuf` + `Port` + `ChannelEnd` + `VmObj` primitives.
- **End-to-end Merkle integrity:** Parent-pointer **BLAKE3-256** checksums (with opt-in XXH3-128 and unified AEAD tag+salt when encrypted) catch bitrot, torn writes, phantom writes, and misdirected writes.
- **First-class multi-file atomic transactions:** Lock-free MVCC readers, optimistic per-object conflict checking, Epoch Group Commit, optional single-FUA Sync Intent Log, and strict 4-step dual-flush crash durability over a 4-slot alternating 4 KiB superblock ring.
- **O(1) snapshots, O(1) reflinks, and exact recursive folder statistics:** ZFS-style birth-time deadlists + lazy `SharedReferenceTree` (zero overhead until cloned) + exact epoch-batched `DirectoryStats` and subtree quotas.
- **Open compatibility shim ecosystem (`OSP v1`):** Native GFS and third-party foreign-filesystem shims (FAT32, exFAT, ext4, APFS, NTFS, `.tar`, `virtio-fs`, `9P`, S3/SFTP) speak the exact same capability-first userspace protocol with zero kernel VFS bloat.

## Repository Layout

- `docs/` — Normative specifications (`gfs-v1-format.md`, `storage-protocol-v1.md`)
- `core/` — Freestanding GeodeFS (GFS v1) engine in Hydro + Kyogre `.asm` (`format`, `crypto`, `tree`, `allocator`, `volume`)
- `protocol/` — Open Storage Provider Protocol (`OSP v1`) wire types and framing
- `service/` — `storage.exe` (GFS volume service) and `volumes.exe` (zero-trust volume/shim supervisor)
- `shim/` — 6-callback shim SDK (Hydro, Kyogre, and Kahlua) + reference shims
- `tests/` — Host deterministic simulation, fault-injection, and conformance tests
- `tools/` — Portable host CLI (`gfs_tool.py`: `format`, `pack`, `unpack`, `list`, `read`, `verify`, `inspect`)

## Mounting in Ruby

Mounted as a git submodule at `user/gfs` inside `sharkkhq/ruby`.

## License

MIT

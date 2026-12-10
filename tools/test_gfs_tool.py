#!/usr/bin/env python3
"""Comprehensive self-test suite for user/gfs/tools/gfs_tool.py."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import gfs_tool as gfs  # noqa: E402

GFS_TOOL_PATH = os.path.join(SCRIPT_DIR, "gfs_tool.py")


def flip_bit_in_file(path: str, byte_offset: int, bit_mask: int = 0x01) -> None:
    with open(path, "r+b") as handle:
        handle.seek(byte_offset)
        original = handle.read(1)
        assert len(original) == 1
        handle.seek(byte_offset)
        handle.write(bytes([original[0] ^ bit_mask]))


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, GFS_TOOL_PATH, *args],
        capture_output=True,
        check=False,
    )


class TestBlake3Vectors(unittest.TestCase):
    def test_official_standard_vectors(self) -> None:
        # Official BLAKE3-256 test vectors
        self.assertEqual(
            gfs.blake3_hash(b"").hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        )
        self.assertEqual(
            gfs.blake3_hash(b"abc").hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )
        # Official 2048-byte multi-chunk Merkle tree vector (input[i] = i % 251)
        vec_2048 = bytes(i % 251 for i in range(2048))
        self.assertEqual(
            gfs.blake3_hash(vec_2048).hex(),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        )
        # Official 3073-byte vector matching .kyogre-pinned/std/crypto/blake3.asm
        vec_3073 = bytes(i % 251 for i in range(3073))
        self.assertEqual(
            gfs.blake3_hash(vec_3073).hex(),
            "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
        )

    def test_official_keyed_hash_and_key_hash(self) -> None:
        key = b"whats the Elvish word for friend"
        self.assertEqual(
            gfs.blake3_keyed_hash(key, b"").hex(),
            "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
        )
        vec_2048 = bytes(i % 251 for i in range(2048))
        self.assertEqual(
            gfs.blake3_keyed_hash(key, vec_2048).hex(),
            "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1",
        )
        h1 = gfs.compute_key_hash(0x1122334455667788, b"hello.txt")
        h2 = gfs.compute_key_hash(0x8877665544332211, b"hello.txt")
        self.assertNotEqual(h1, h2)
        expected_key = struct.pack("<4Q", 0x1122334455667788, 0x1122334455667788, 0x1122334455667788, 0x1122334455667788)
        expected_u64 = struct.unpack_from("<Q", gfs.blake3_keyed_hash(expected_key, b"hello.txt"), 0)[0]
        self.assertEqual(h1, expected_u64)


class TestOnDiskFormatLayout(unittest.TestCase):
    def test_struct_sizes_and_key_ordering(self) -> None:
        self.assertEqual(gfs.BLOCK_POINTER_STRUCT.size, 80)
        self.assertEqual(gfs.EXTENT_RECORD_STRUCT.size, 104)
        self.assertEqual(gfs.SUPERBLOCK_STRUCT.size, 1024)
        self.assertEqual(gfs.TREE_KEY_STRUCT.size, 24)
        self.assertEqual(gfs.TREE_PAGE_HEADER_STRUCT.size, 64)
        self.assertEqual(gfs.INTERNAL_ENTRY_STRUCT.size, 104)
        self.assertEqual(gfs.LEAF_SLOT_STRUCT.size, 40)
        self.assertEqual(gfs.DIRECTORY_STATISTICS_STRUCT.size, 56)
        self.assertEqual(gfs.OBJECT_RECORD_STRUCT.size, 96)
        self.assertEqual(gfs.DIRECTORY_RECORD_STRUCT.size, 152)
        self.assertEqual(gfs.DIRECTORY_ENTRY_RECORD_STRUCT.size, 24)
        self.assertEqual(gfs.ATTRIBUTE_RECORD_STRUCT.size, 24)
        self.assertEqual(gfs.SUBVOLUME_RECORD_STRUCT.size, 232)
        self.assertEqual(gfs.SHARED_REFERENCE_RECORD_STRUCT.size, 16)
        self.assertEqual(gfs.KEY_ENTRY_RECORD_STRUCT.size, 96)
        self.assertEqual(gfs.INTENT_LOG_HEADER_STRUCT.size, 96)

        # Verify Superblock field offsets match user/gfs/core/format.asm byte-for-byte
        sb = gfs.Superblock(
            magic=gfs.SUPERBLOCK_MAGIC,
            format_version=1,
            flags=gfs.VOLUME_FLAG_CLEAN_UNMOUNT,
            generation=1,
            slot_block_address=1,
            block_bytes=4096,
            metadata_page_bytes=16384,
            total_blocks=1024,
            free_blocks=1000,
            next_subvolume_id=2,
            volume_identifier=bytes(range(16)),
            directory_hash_salt=0x0102030405060708,
            intent_log_start_block=0,
            intent_log_block_count=0,
            intent_log_head_block=0,
            intent_log_committed_sequence=0,
            compatible_features=0,
            incompatible_features=0,
            read_only_compatible_features=0,
            default_checksum_kind=gfs.CHECKSUM_BLAKE3_256,
            default_compression_kind=gfs.COMPRESSION_NONE,
            reserved_header0=0,
            reserved_header1=0,
            backup_block_address=1023,
            subvolume_tree=gfs.BlockPointer(block_address=4),
            free_by_address_tree=gfs.BlockPointer(block_address=8),
            free_by_size_tree=gfs.BlockPointer(block_address=12),
            shared_reference_tree=gfs.ZERO_BLOCK_POINTER,
            key_table_tree=gfs.ZERO_BLOCK_POINTER,
        )
        raw = sb.pack_with_digest()
        self.assertEqual(raw[0:8], b"GEODEFS1")
        self.assertEqual(struct.unpack_from("<I", raw, 8)[0], 1)
        self.assertEqual(struct.unpack_from("<Q", raw, 16)[0], 1)
        self.assertEqual(struct.unpack_from("<Q", raw, 24)[0], 1)
        self.assertEqual(struct.unpack_from("<I", raw, 32)[0], 4096)
        self.assertEqual(struct.unpack_from("<I", raw, 36)[0], 16384)
        self.assertEqual(struct.unpack_from("<Q", raw, 40)[0], 1024)
        self.assertEqual(struct.unpack_from("<Q", raw, 48)[0], 1000)
        self.assertEqual(raw[64:80], bytes(range(16)))
        self.assertEqual(struct.unpack_from("<Q", raw, 80)[0], 0x0102030405060708)
        self.assertEqual(struct.unpack_from("<Q", raw, 152)[0], 1023)
        self.assertEqual(struct.unpack_from("<Q", raw, 160)[0], 4)
        self.assertEqual(struct.unpack_from("<Q", raw, 240)[0], 8)
        self.assertEqual(struct.unpack_from("<Q", raw, 320)[0], 12)
        self.assertEqual(raw[992:1024], gfs.blake3_hash(raw[:992]))

        # Verify TreeKey total order: (primary_key, record_kind, secondary_key, collision_sequence)
        k1 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_OBJECT, secondary_key=999, collision_sequence=0)
        k2 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_EXTENT, secondary_key=0, collision_sequence=0)
        k3 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_EXTENT, secondary_key=4096, collision_sequence=0)
        k4 = gfs.TreeKey(primary_key=1, record_kind=gfs.RECORD_EXTENT, secondary_key=4096, collision_sequence=1)
        k5 = gfs.TreeKey(primary_key=2, record_kind=gfs.RECORD_OBJECT, secondary_key=0, collision_sequence=0)
        ordered = [k1, k2, k3, k4, k5]
        self.assertEqual([k.sort_tuple() for k in ordered], sorted(k.sort_tuple() for k in reversed(ordered)))


class TestGfsGeometriesAndOperations(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gfs_tool_test_")
        self.tmp_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_format_verify_inspect_geometries(self) -> None:
        geometries = [
            (4096, 4096, "4M", "SmallPageVol"),
            (4096, 16384, "8M", "DefaultGeoVol"),
            (16384, 16384, "16M", "LargeBlockVol"),
        ]
        for block_bytes, page_bytes, size_arg, label in geometries:
            img = os.path.join(self.tmp_dir, f"fmt_{block_bytes}_{page_bytes}.img")
            res = run_cli(
                "format",
                img,
                "--size",
                size_arg,
                "--block-bytes",
                str(block_bytes),
                "--page-bytes",
                str(page_bytes),
                "--label",
                label,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr.decode())

            ver = run_cli("verify", img)
            self.assertEqual(ver.returncode, 0, msg=ver.stderr.decode())
            self.assertIn("VERIFY OK", ver.stdout.decode())

            insp = run_cli("inspect", img)
            self.assertEqual(insp.returncode, 0, msg=insp.stderr.decode())
            insp_text = insp.stdout.decode()
            self.assertIn(label, insp_text)
            self.assertIn(f"Block Size:          {block_bytes} B", insp_text)
            self.assertIn(f"Metadata Page Size:  {page_bytes} B", insp_text)

            report = gfs.verify_volume(img)
            self.assertTrue(report.ok, msg=report.errors)
            self.assertEqual(
                report.reserved_blocks + report.allocated_blocks + report.free_blocks,
                report.total_blocks,
            )
            with gfs.VolumeReader(img) as reader:
                self.assertEqual(reader.get_volume_label(), label)
                root_obj, root_stats = reader.get_object_record(gfs.ROOT_DIRECTORY_ID)
                self.assertEqual(root_obj.attribute_count, 1)
                self.assertIsNotNone(root_stats)
                self.assertEqual(root_stats.direct_child_count, 0)

    def test_1500_files_nested_multilevel_btree_and_unpack(self) -> None:
        src_dir = os.path.join(self.tmp_dir, "src_1500")
        os.makedirs(src_dir)
        expected_hashes: dict[str, bytes] = {}
        # Create 30 directories x 50 files = 1,500 files across nested dirs
        file_index = 0
        for group in range(10):
            for sub in range(3):
                rel_dir = os.path.join(f"group_{group:02d}", f"sub_{sub:02d}")
                abs_dir = os.path.join(src_dir, rel_dir)
                os.makedirs(abs_dir, exist_ok=True)
                for item in range(50):
                    rel_file = os.path.join(rel_dir, f"file_{file_index:04d}.dat")
                    abs_file = os.path.join(src_dir, rel_file)
                    payload = f"entry-{file_index}-".encode("ascii") * ((file_index % 17) + 1)
                    with open(abs_file, "wb") as out:
                        out.write(payload)
                    expected_hashes[rel_file] = hashlib.sha256(payload).digest()
                    file_index += 1
        self.assertEqual(file_index, 1500)

        # Pack with 4096/4096 geometry to force deep height >= 2 B+Tree splits!
        img_4k = os.path.join(self.tmp_dir, "tree_1500_4k.img")
        res = run_cli(
            "pack", img_4k, src_dir, "--block-bytes", "4096", "--page-bytes", "4096", "--label", "DeepTree1500"
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode())

        report_4k = gfs.verify_volume(img_4k)
        self.assertTrue(report_4k.ok, msg=report_4k.errors)
        self.assertGreaterEqual(report_4k.tree_heights["Subvolume[1].ObjectTree"], 2)
        self.assertEqual(
            report_4k.reserved_blocks + report_4k.allocated_blocks + report_4k.free_blocks,
            report_4k.total_blocks,
        )

        # Also test default 4096/16384 geometry with explicit --size (height >= 1) and full unpack round-trip
        img_16k = os.path.join(self.tmp_dir, "tree_1500_16k.img")
        res2 = run_cli("pack", img_16k, src_dir, "--size", "16M", "--label", "Tree1500Default")
        self.assertEqual(res2.returncode, 0, msg=res2.stderr.decode())

        list_root = run_cli("list", img_16k)
        self.assertEqual(list_root.returncode, 0, msg=list_root.stderr.decode())
        self.assertIn("group_00", list_root.stdout.decode())

        report_16k = gfs.verify_volume(img_16k)
        self.assertTrue(report_16k.ok, msg=report_16k.errors)
        self.assertGreaterEqual(report_16k.tree_heights["Subvolume[1].ObjectTree"], 1)

        dest_dir = os.path.join(self.tmp_dir, "unpacked_1500")
        unp = run_cli("unpack", img_4k, dest_dir)
        self.assertEqual(unp.returncode, 0, msg=unp.stderr.decode())

        unpacked_hashes: dict[str, bytes] = {}
        for walk_root, _dirs, files in os.walk(dest_dir):
            for fname in files:
                abs_path = os.path.join(walk_root, fname)
                rel_path = os.path.relpath(abs_path, dest_dir)
                with open(abs_path, "rb") as handle:
                    unpacked_hashes[rel_path] = hashlib.sha256(handle.read()).digest()
        self.assertEqual(unpacked_hashes, expected_hashes)

    def test_5000_byte_external_filename_and_external_attribute(self) -> None:
        img = os.path.join(self.tmp_dir, "long_name.img")
        suffix = "λ_end.txt".encode("utf-8")  # 10 bytes (2-byte UTF-8 'λ' + 8 ASCII bytes)
        long_name = (b"a" * (5000 - len(suffix))) + suffix
        self.assertEqual(len(long_name), 5000)
        file_payload = b"Content inside a file with a 5000-byte external filename!"
        big_attr_val = b"X" * 6000

        builder = gfs.VolumeBuilder(block_bytes=4096, metadata_page_bytes=16384, label="LongNameTest")
        file_id = builder.create_file(gfs.ROOT_DIRECTORY_ID, long_name, file_payload)
        builder.set_attribute(file_id, b"user.huge_metadata", big_attr_val)
        builder.write_image(img)

        report = gfs.verify_volume(img)
        self.assertTrue(report.ok, msg=report.errors)

        with gfs.VolumeReader(img) as reader:
            entries = reader.list_directory(gfs.ROOT_DIRECTORY_ID)
            self.assertEqual(len(entries), 1)
            entry_name, entry_rec = entries[0]
            self.assertEqual(entry_name, long_name)
            self.assertTrue(entry_rec.flags & gfs.ENTRY_FLAG_EXTERNAL_NAME)
            resolved_id = reader.resolve_path("/" + long_name.decode("utf-8"))
            self.assertEqual(resolved_id, file_id)
            self.assertEqual(reader.read_file_bytes(resolved_id), file_payload)
            attrs = reader.list_attributes(resolved_id)
            self.assertEqual(attrs[b"user.huge_metadata"], big_attr_val)

        # Verify CLI cat works on the 5000-byte filename too
        cat_res = run_cli("cat", img, "/" + long_name.decode("utf-8"))
        self.assertEqual(cat_res.returncode, 0, msg=cat_res.stderr.decode())
        self.assertEqual(cat_res.stdout, file_payload)

    def test_200_level_deep_directory_iterative(self) -> None:
        img = os.path.join(self.tmp_dir, "deep_200.img")
        builder = gfs.VolumeBuilder(
            block_bytes=4096,
            metadata_page_bytes=16384,
            label="Deep200",
            now_nanoseconds=1_700_000_000_000_000_000,
        )
        current_dir = gfs.ROOT_DIRECTORY_ID
        segments = []
        for depth in range(200):
            seg = f"d{depth:03d}"
            segments.append(seg)
            current_dir = builder.create_directory(
                current_dir, seg.encode("utf-8"), created_nanoseconds=1_700_000_000_000_000_000 + depth
            )
        leaf_payload = b"deepest-level-200-payload"
        builder.create_file(
            current_dir,
            b"bottom.txt",
            leaf_payload,
            created_nanoseconds=1_700_000_000_000_000_999,
            modified_nanoseconds=1_700_000_000_000_000_999,
        )
        builder.write_image(img)

        # Prove strictly iterative traversal by capping Python's recursion limit below 200
        original_limit = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(150)
            report = gfs.verify_volume(img)
            self.assertTrue(report.ok, msg=report.errors)

            full_path = "/" + "/".join(segments) + "/bottom.txt"
            with gfs.VolumeReader(img) as reader:
                _, root_stats = reader.get_object_record(gfs.ROOT_DIRECTORY_ID)
                self.assertIsNotNone(root_stats)
                self.assertEqual(root_stats.direct_child_count, 1)
                self.assertEqual(root_stats.descendant_directories, 200)
                self.assertEqual(root_stats.descendant_files, 1)
                self.assertEqual(root_stats.logical_bytes, len(leaf_payload))
                self.assertEqual(root_stats.physical_bytes, len(leaf_payload))
                self.assertEqual(root_stats.latest_modified_nanoseconds, 1_700_000_000_000_000_999)

                leaf_id = reader.resolve_path(full_path)
                self.assertEqual(reader.read_file_bytes(leaf_id), leaf_payload)
        finally:
            sys.setrecursionlimit(original_limit)

    def test_multi_extent_and_inline_files_with_directory_statistics(self) -> None:
        img = os.path.join(self.tmp_dir, "mixed_extents.img")
        builder = gfs.VolumeBuilder(
            block_bytes=4096,
            metadata_page_bytes=16384,
            label="MixedFiles",
            now_nanoseconds=1_700_000_000_000_000_000,
        )
        sub_dir = builder.create_directory(
            gfs.ROOT_DIRECTORY_ID,
            b"payloads",
            created_nanoseconds=1_700_000_000_000_000_001,
            modified_nanoseconds=1_700_000_000_000_000_001,
        )

        # 2.5 MiB multi-extent file (2,621,440 B = 1 MiB + 1 MiB + 0.5 MiB = 3 extents)
        size_2_5m = (2 * 1024 * 1024) + (512 * 1024)
        big_data = bytes((i * 131 + 17) & 0xFF for i in range(size_2_5m))
        tiny_17 = b"seventeen_bytes!!"
        empty_0 = b""
        exact_4096 = bytes((i * 7) & 0xFF for i in range(4096))

        big_id = builder.create_file(
            sub_dir,
            b"video_2_5m.bin",
            big_data,
            created_nanoseconds=1_700_000_000_000_000_100,
            modified_nanoseconds=1_700_000_000_000_000_500,
        )
        id_17 = builder.create_file(
            sub_dir,
            b"tiny_17.txt",
            tiny_17,
            created_nanoseconds=1_700_000_000_000_000_200,
            modified_nanoseconds=1_700_000_000_000_000_200,
        )
        id_0 = builder.create_file(
            sub_dir,
            b"empty_0.txt",
            empty_0,
            created_nanoseconds=1_700_000_000_000_000_300,
            modified_nanoseconds=1_700_000_000_000_000_300,
        )
        id_4096 = builder.create_file(
            gfs.ROOT_DIRECTORY_ID,
            b"inline_4096.bin",
            exact_4096,
            created_nanoseconds=1_700_000_000_000_000_400,
            modified_nanoseconds=1_700_000_000_000_000_400,
        )
        builder.write_image(img)

        report = gfs.verify_volume(img)
        self.assertTrue(report.ok, msg=report.errors)

        with gfs.VolumeReader(img) as reader:
            # Verify inline vs multi-extent flags and exact extent count (3 extents for 2.5 MiB)
            big_obj, _ = reader.get_object_record(big_id)
            self.assertEqual(big_obj.flags & gfs.OBJECT_FLAG_INLINE_DATA, 0)
            self.assertEqual(big_obj.size_bytes, size_2_5m)
            self.assertEqual(big_obj.allocated_bytes, size_2_5m)
            extents = reader.btree_scan_range(
                reader.root_subvolume.root_tree,
                gfs.ROOT_SUBVOLUME_ID,
                (big_id, gfs.RECORD_EXTENT, 0, 0),
                (big_id, gfs.RECORD_EXTENT, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF),
            )
            self.assertEqual(len(extents), 3)

            for fid, expected_bytes in [(id_17, tiny_17), (id_0, empty_0), (id_4096, exact_4096)]:
                obj, _ = reader.get_object_record(fid)
                self.assertTrue(obj.flags & gfs.OBJECT_FLAG_INLINE_DATA)
                self.assertEqual(reader.read_file_bytes(fid), expected_bytes)
            self.assertEqual(reader.read_file_bytes(big_id), big_data)

            # Check exact DirectoryStatistics on sub_dir and root
            _, sub_stats = reader.get_object_record(sub_dir)
            self.assertEqual(sub_stats.direct_child_count, 3)
            self.assertEqual(sub_stats.descendant_files, 3)
            self.assertEqual(sub_stats.descendant_directories, 0)
            self.assertEqual(sub_stats.logical_bytes, size_2_5m + 17 + 0)
            self.assertEqual(sub_stats.physical_bytes, size_2_5m + 17 + 0)
            self.assertEqual(sub_stats.latest_modified_nanoseconds, 1_700_000_000_000_000_500)

            _, root_stats = reader.get_object_record(gfs.ROOT_DIRECTORY_ID)
            self.assertEqual(root_stats.direct_child_count, 2)
            self.assertEqual(root_stats.descendant_files, 4)
            self.assertEqual(root_stats.descendant_directories, 1)
            self.assertEqual(root_stats.logical_bytes, size_2_5m + 17 + 0 + 4096)
            self.assertEqual(root_stats.physical_bytes, size_2_5m + 17 + 0 + 4096)
            self.assertEqual(root_stats.latest_modified_nanoseconds, 1_700_000_000_000_000_500)

        # CLI stat / list / cat checks
        stat_res = run_cli("stat", img, "/payloads")
        self.assertEqual(stat_res.returncode, 0, msg=stat_res.stderr.decode())
        self.assertIn("Descendant Files:     3", stat_res.stdout.decode())

        list_res = run_cli("list", img, "/payloads")
        self.assertEqual(list_res.returncode, 0, msg=list_res.stderr.decode())
        self.assertIn("video_2_5m.bin", list_res.stdout.decode())

        cat_res = run_cli("cat", img, "/payloads/tiny_17.txt")
        self.assertEqual(cat_res.returncode, 0, msg=cat_res.stderr.decode())
        self.assertEqual(cat_res.stdout, tiny_17)

    def test_tamper_detection_and_superblock_fallback(self) -> None:
        base_img = os.path.join(self.tmp_dir, "tamper_base.img")
        payload = bytes((i * 29 + 3) & 0xFF for i in range(65536))  # 64 KiB extent-backed file
        builder = gfs.VolumeBuilder(block_bytes=4096, metadata_page_bytes=16384, label="TamperGuard")
        file_id = builder.create_file(gfs.ROOT_DIRECTORY_ID, b"secret.bin", payload)
        builder.write_image(base_img)

        self.assertTrue(gfs.verify_volume(base_img).ok)

        with gfs.VolumeReader(base_img) as reader:
            sb = reader.superblock
            ext_rows = reader.btree_scan_range(
                reader.root_subvolume.root_tree,
                gfs.ROOT_SUBVOLUME_ID,
                (file_id, gfs.RECORD_EXTENT, 0, 0),
                (file_id, gfs.RECORD_EXTENT, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF),
            )
            self.assertEqual(len(ext_rows), 1)
            extent_block = gfs.ExtentRecord.unpack(ext_rows[0][1]).pointer.block_address
            btree_page_block = reader.root_subvolume.root_tree.block_address
            block_bytes = sb.block_bytes
            backup_block = sb.backup_block_address

        with open(base_img, "rb") as src:
            clean_bytes = src.read()

        # 1. Flip 1 bit in a data extent -> verify fails & read_file_bytes raises VolumeCorruptError
        img_bad_data = os.path.join(self.tmp_dir, "tamper_data.img")
        with open(img_bad_data, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_data, extent_block * block_bytes + 123)

        bad_data_report = gfs.verify_volume(img_bad_data)
        self.assertFalse(bad_data_report.ok)
        self.assertTrue(any("BLAKE3-256 digest mismatch" in err for err in bad_data_report.errors))
        with gfs.VolumeReader(img_bad_data) as reader:
            with self.assertRaises(gfs.VolumeCorruptError):
                reader.read_file_bytes(file_id)
        self.assertEqual(run_cli("verify", img_bad_data).returncode, 1)

        # 2. Flip 1 bit in a B+Tree metadata page -> verify fails & lookup raises VolumeCorruptError
        img_bad_tree = os.path.join(self.tmp_dir, "tamper_tree.img")
        with open(img_bad_tree, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_tree, btree_page_block * block_bytes + 80)

        bad_tree_report = gfs.verify_volume(img_bad_tree)
        self.assertFalse(bad_tree_report.ok)
        self.assertTrue(any("BLAKE3-256 digest mismatch" in err for err in bad_tree_report.errors))
        with gfs.VolumeReader(img_bad_tree) as reader:
            with self.assertRaises(gfs.VolumeCorruptError):
                reader.resolve_path("/secret.bin")

        # 3. Corrupt Slot 1 superblock -> reader falls back to Backup Superblock cleanly, while verify detects it!
        img_bad_slot1 = os.path.join(self.tmp_dir, "tamper_slot1.img")
        with open(img_bad_slot1, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_slot1, 1 * block_bytes + 48)

        with gfs.VolumeReader(img_bad_slot1) as reader:
            self.assertTrue(reader.discovery.used_fallback)
            self.assertIn("backup", reader.discovery.active_source)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/secret.bin")), payload)

        cat_fallback = run_cli("cat", img_bad_slot1, "/secret.bin")
        self.assertEqual(cat_fallback.returncode, 0, msg=cat_fallback.stderr.decode())
        self.assertEqual(cat_fallback.stdout, payload)

        insp_fallback = run_cli("inspect", img_bad_slot1)
        self.assertEqual(insp_fallback.returncode, 0, msg=insp_fallback.stderr.decode())
        self.assertIn("Fallback Recovery:   YES", insp_fallback.stdout.decode())

        bad_slot1_report = gfs.verify_volume(img_bad_slot1)
        self.assertFalse(bad_slot1_report.ok)
        self.assertTrue(any("Corrupted primary superblock slot 1" in err for err in bad_slot1_report.errors))
        self.assertEqual(run_cli("verify", img_bad_slot1).returncode, 1)

        # 4. Corrupt BOTH Slot 1 AND Backup Superblock -> volume cannot open at all
        img_bad_both = os.path.join(self.tmp_dir, "tamper_both_sb.img")
        with open(img_bad_both, "wb") as out:
            out.write(clean_bytes)
        flip_bit_in_file(img_bad_both, 1 * block_bytes + 48)
        flip_bit_in_file(img_bad_both, backup_block * block_bytes + 48)
        with self.assertRaises(gfs.VolumeCorruptError):
            gfs.VolumeReader(img_bad_both)
        self.assertFalse(gfs.verify_volume(img_bad_both).ok)


def _encode_lz4_length_ext(length: int) -> bytes:
    """Encode an LZ4 >= 15 extension byte sequence (length is the amount above 15)."""
    out = bytearray()
    rem = length
    while rem >= 255:
        out.append(255)
        rem -= 255
    out.append(rem)
    return bytes(out)


def _write_single_lz4_file_volume(
    image_path: str,
    compressed_payload: bytes,
    logical_bytes: int,
    *,
    file_name: bytes = b"lz4_sample.bin",
    total_blocks: int = 256,
) -> int:
    """Write a complete GFS v1 image containing one LZ4-compressed extent file, returning the extent block address."""
    block_bytes = 4096
    page_bytes = 16384
    generation = 1
    salt = 0x1234_5678_9ABC_DEF0
    now_ns = 1_700_000_000_000_000_000
    file_id = 2

    with gfs.ImageWriter(image_path, total_blocks, block_bytes, page_bytes) as writer:
        ptr, ext_blocks = writer.write_data_extent(
            compressed_payload,
            generation,
            compression_kind=gfs.COMPRESSION_LZ4,
            logical_bytes=logical_bytes,
        )
        phys_bytes = ext_blocks * block_bytes

        root_obj = gfs.ObjectRecord(
            parent_object_id=gfs.ROOT_DIRECTORY_ID,
            size_bytes=0,
            allocated_bytes=0,
            created_nanoseconds=now_ns,
            modified_nanoseconds=now_ns,
            created_generation=generation,
            modified_generation=generation,
            key_slot=0,
            content_version=1,
            attribute_count=0,
            kind=gfs.OBJECT_KIND_DIRECTORY,
            flags=0,
        )
        root_stats = gfs.DirectoryStatistics(
            direct_child_count=1,
            descendant_files=1,
            descendant_directories=0,
            logical_bytes=logical_bytes,
            physical_bytes=phys_bytes,
            subtree_quota_bytes=0,
            latest_modified_nanoseconds=now_ns,
        )
        file_obj = gfs.ObjectRecord(
            parent_object_id=gfs.ROOT_DIRECTORY_ID,
            size_bytes=logical_bytes,
            allocated_bytes=phys_bytes,
            created_nanoseconds=now_ns,
            modified_nanoseconds=now_ns,
            created_generation=generation,
            modified_generation=generation,
            key_slot=0,
            content_version=1,
            attribute_count=0,
            kind=gfs.OBJECT_KIND_FILE,
            flags=gfs.OBJECT_FLAG_COMPRESS_LZ4,
        )
        entry_hdr = gfs.DirectoryEntryRecord(
            child_object_id=file_id,
            name_bytes=len(file_name),
            child_kind=gfs.OBJECT_KIND_FILE,
            flags=0,
        )
        ext_rec = gfs.ExtentRecord(
            pointer=ptr,
            slice_offset_bytes=0,
            slice_length_bytes=logical_bytes,
            reference_generation=generation,
        )
        name_hash = gfs.compute_key_hash(salt, file_name)
        records = [
            (gfs.TreeKey(gfs.ROOT_DIRECTORY_ID, gfs.RECORD_OBJECT, 0, 0), gfs.DirectoryRecord(root_obj, root_stats).pack()),
            (gfs.TreeKey(gfs.ROOT_DIRECTORY_ID, gfs.RECORD_DIRECTORY_ENTRY, name_hash, 0), entry_hdr.pack() + file_name),
            (gfs.TreeKey(file_id, gfs.RECORD_OBJECT, 0, 0), file_obj.pack()),
            (gfs.TreeKey(file_id, gfs.RECORD_EXTENT, 0, 0), ext_rec.pack()),
        ]
        root_tree_ptr, root_tree_blocks = writer.build_btree(gfs.ROOT_SUBVOLUME_ID, generation, records)

        subvol = gfs.SubvolumeRecord(
            subvolume_id=gfs.ROOT_SUBVOLUME_ID,
            parent_snapshot_id=0,
            snapshot_generation=0,
            previous_snapshot_generation=0,
            next_object_id=file_id + 1,
            default_key_slot=0,
            quota_bytes=0,
            used_bytes=(ext_blocks + root_tree_blocks) * block_bytes,
            flags=0,
            reserved=0,
            root_tree=root_tree_ptr,
            deadlist_tree=gfs.ZERO_BLOCK_POINTER,
        )
        subvol_tree_ptr, _ = writer.build_btree(
            gfs.TREE_ID_SUBVOLUMES,
            generation,
            [(gfs.TreeKey(gfs.ROOT_SUBVOLUME_ID, gfs.RECORD_SUBVOLUME, 0, 0), subvol.pack())],
        )

        free_start = writer.meta_cursor + 2 * writer.page_blocks
        free_blocks = writer.data_cursor - free_start
        fba_ptr, _ = writer.build_btree(
            gfs.TREE_ID_FREE_BY_ADDRESS,
            generation,
            [(gfs.TreeKey(free_start, gfs.RECORD_FREE_BY_ADDRESS, 0, 0), gfs.U64_STRUCT.pack(free_blocks))],
        )
        fbs_ptr, _ = writer.build_btree(
            gfs.TREE_ID_FREE_BY_SIZE,
            generation,
            [(gfs.TreeKey(free_blocks, gfs.RECORD_FREE_BY_SIZE, free_start, 0), b"")],
        )

        backup_block = total_blocks - 1
        primary_sb = gfs.Superblock(
            magic=gfs.SUPERBLOCK_MAGIC,
            format_version=gfs.FORMAT_VERSION_1,
            flags=gfs.VOLUME_FLAG_CLEAN_UNMOUNT,
            generation=generation,
            slot_block_address=1,
            block_bytes=block_bytes,
            metadata_page_bytes=page_bytes,
            total_blocks=total_blocks,
            free_blocks=free_blocks,
            next_subvolume_id=2,
            volume_identifier=bytes(range(16)),
            directory_hash_salt=salt,
            intent_log_start_block=0,
            intent_log_block_count=0,
            intent_log_head_block=0,
            intent_log_committed_sequence=0,
            compatible_features=0,
            incompatible_features=0,
            read_only_compatible_features=0,
            default_checksum_kind=gfs.CHECKSUM_BLAKE3_256,
            default_compression_kind=gfs.COMPRESSION_NONE,
            reserved_header0=0,
            reserved_header1=0,
            backup_block_address=backup_block,
            subvolume_tree=subvol_tree_ptr,
            free_by_address_tree=fba_ptr,
            free_by_size_tree=fbs_ptr,
            shared_reference_tree=gfs.ZERO_BLOCK_POINTER,
            key_table_tree=gfs.ZERO_BLOCK_POINTER,
        )
        primary_raw = primary_sb.pack_with_digest()
        writer.write_at_block(1, primary_raw + b"\x00" * (block_bytes - len(primary_raw)))
        backup_sb = gfs.Superblock(**{**primary_sb.__dict__, "slot_block_address": backup_block})
        backup_raw = backup_sb.pack_with_digest()
        writer.write_at_block(backup_block, backup_raw + b"\x00" * (block_bytes - len(backup_raw)))
        return ptr.block_address


class TestLz4DecompressionAndVolume(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gfs_lz4_test_")
        self.tmp_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_lz4_block_literals_matches_rle_and_extensions(self) -> None:
        # 1. Empty input and zero-literal final token
        self.assertEqual(gfs.lz4_decompress_block(b""), b"")
        self.assertEqual(gfs.lz4_decompress_block(b"\x00"), b"")

        # 2. Short literal-only block
        self.assertEqual(gfs.lz4_decompress_block(b"\x50hello"), b"hello")

        # 3. Literal length == 15 (single 0 extension byte)
        lit_15 = b"A" * 15
        self.assertEqual(gfs.lz4_decompress_block(b"\xf0\x00" + lit_15), lit_15)

        # 4. Long literals using multi-byte 255 extension loop (15 + 255 + 255 + 17 = 542 bytes)
        lit_542 = bytes((i * 37) & 0xFF for i in range(542))
        stream_542 = b"\xf0" + _encode_lz4_length_ext(542 - 15) + lit_542
        self.assertEqual(gfs.lz4_decompress_block(stream_542), lit_542)

        # 5. Short non-overlapping match: "abcd" + match(offset=4, len=4) -> "abcdabcd"
        self.assertEqual(gfs.lz4_decompress_block(b"\x40abcd\x04\x00"), b"abcdabcd")

        # 6. Overlapping RLE match with offset=1 and long 255-byte extension loop
        # lit="Z" (1 B) + match(offset=1, match_len=4 + 15 + 255 + 255 + 12 = 541 B) -> 542 * 'Z'
        rle_stream = b"\x1fZ\x01\x00" + _encode_lz4_length_ext(541 - 4 - 15)
        self.assertEqual(gfs.lz4_decompress_block(rle_stream), b"Z" * 542)

        # 7. Overlapping multi-byte period match: offset=3, match_len=10 ("abc" -> "abcabcabcabca")
        self.assertEqual(gfs.lz4_decompress_block(b"\x36abc\x03\x00"), b"abcabcabcabca")

        # 8. Multi-sequence stream with literals + non-overlapping match + RLE + final trailing literals
        # Seq 1: lit="ABCD" (4), match(offset=4, len=4 -> "ABCD")
        # Seq 2: lit="!" (1), match(offset=1, len=20 -> "!"*20)
        # Seq 3: final literals="END!!" (5)
        multi_stream = (
            b"\x40ABCD\x04\x00"
            + b"\x1f!\x01\x00\x01"
            + b"\x50END!!"
        )
        self.assertEqual(gfs.lz4_decompress_block(multi_stream), b"ABCDABCD" + b"!" * 21 + b"END!!")

    def test_lz4_block_corrupt_streams_rejected(self) -> None:
        corrupt_cases = [
            b"\xf0",                  # Truncated literal length extension
            b"\xf0\xff",              # Truncated literal length 255-continuation
            b"\x50abc",               # Truncated literal payload (claims 5, has 3)
            b"\x40abcd\x01",          # Truncated 1-byte match offset
            b"\x40abcd\x00\x00",      # Invalid offset == 0
            b"\x20ab\x05\x00",        # Offset 5 > current output length 2
            b"\x1fA\x01\x00",         # Truncated match length extension
            b"\x1fA\x01\x00\xff",     # Truncated match length 255-continuation
        ]
        for bad in corrupt_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(gfs.VolumeCorruptError):
                    gfs.lz4_decompress_block(bad)

        # Output-cap bomb protection (both literal and match paths)
        with self.assertRaises(gfs.VolumeCorruptError):
            gfs.lz4_decompress_block(b"\x50hello", max_output_bytes=4)
        with self.assertRaises(gfs.VolumeCorruptError):
            gfs.lz4_decompress_block(b"\x1fA\x01\x00\xff\x00", max_output_bytes=100)
        with self.assertRaises(ValueError):
            gfs.lz4_decompress_block(b"", max_output_bytes=-1)

    def test_lz4_extent_volume_verify_cat_and_tamper_guards(self) -> None:
        # Build a 32 KiB+ file compressed via RLE into a single ~150-byte LZ4 block (1 physical block vs 8 raw!)
        header_lit = b"RubyGeode!1Z"  # 12 bytes, ends with 'Z'
        repeat_count = 32700          # match_len = 32700 (offset=1)
        footer_lit = b"END42"         # 5 trailing literals
        plain = header_lit + (b"Z" * repeat_count) + footer_lit
        compressed = (
            bytes([(len(header_lit) << 4) | 0x0F])
            + header_lit
            + b"\x01\x00"
            + _encode_lz4_length_ext(repeat_count - 4 - 15)
            + bytes([len(footer_lit) << 4])
            + footer_lit
        )
        self.assertLess(len(compressed), 256)
        self.assertEqual(gfs.lz4_decompress_block(compressed, max_output_bytes=len(plain)), plain)

        img = os.path.join(self.tmp_dir, "lz4_valid.img")
        ext_block = _write_single_lz4_file_volume(img, compressed, len(plain))

        # 1. Full verify_volume passes cleanly despite stored_bytes < logical_bytes!
        report = gfs.verify_volume(img)
        self.assertTrue(report.ok, msg=report.errors)
        self.assertEqual(report.generation, 1)
        self.assertEqual(report.object_count, 2)
        self.assertEqual(report.extent_count, 1)
        self.assertEqual(
            report.reserved_blocks + report.allocated_blocks + report.free_blocks,
            report.total_blocks,
        )
        as_dict = report.to_dict()
        self.assertEqual(as_dict["generation"], 1)
        self.assertEqual(as_dict["object_count"], 2)
        self.assertEqual(as_dict["extent_count"], 1)
        self.assertEqual(as_dict["free_blocks"], report.free_blocks)

        # 2. VolumeReader + CLI cat + CLI verify + CLI stat all succeed and verify physical block savings!
        with gfs.VolumeReader(img) as reader:
            fid = reader.resolve_path("/lz4_sample.bin")
            obj, _ = reader.get_object_record(fid)
            self.assertEqual(obj.size_bytes, len(plain))
            self.assertEqual(obj.allocated_bytes, 4096)
            self.assertLess(obj.allocated_bytes, obj.size_bytes)
            self.assertEqual(reader.read_file_bytes(fid), plain)

        cat_res = run_cli("cat", img, "/lz4_sample.bin")
        self.assertEqual(cat_res.returncode, 0, msg=cat_res.stderr.decode())
        self.assertEqual(cat_res.stdout, plain)

        ver_res = run_cli("verify", img)
        self.assertEqual(ver_res.returncode, 0, msg=ver_res.stderr.decode())
        self.assertIn("VERIFY OK", ver_res.stdout.decode())

        stat_res = run_cli("stat", img, "/lz4_sample.bin")
        self.assertEqual(stat_res.returncode, 0, msg=stat_res.stderr.decode())
        self.assertIn("lz4", stat_res.stdout.decode())

        # 3. Flip 1 bit in compressed payload -> BLAKE3 mismatch caught BEFORE decompression!
        img_bad_hash = os.path.join(self.tmp_dir, "lz4_bad_hash.img")
        with open(img, "rb") as src, open(img_bad_hash, "wb") as dst:
            dst.write(src.read())
        flip_bit_in_file(img_bad_hash, ext_block * 4096 + 3)

        bad_hash_report = gfs.verify_volume(img_bad_hash)
        self.assertFalse(bad_hash_report.ok)
        self.assertTrue(any("BLAKE3-256 digest mismatch" in err for err in bad_hash_report.errors))
        with gfs.VolumeReader(img_bad_hash) as reader:
            with self.assertRaisesRegex(gfs.VolumeCorruptError, "BLAKE3-256 digest mismatch"):
                reader.read_file_bytes(reader.resolve_path("/lz4_sample.bin"))

        # 4. Valid BLAKE3 over a corrupt LZ4 stream (offset=0) -> rejected cleanly
        img_bad_stream = os.path.join(self.tmp_dir, "lz4_bad_stream.img")
        _write_single_lz4_file_volume(img_bad_stream, b"\x1fA\x00\x00", 8192)
        bad_stream_report = gfs.verify_volume(img_bad_stream)
        self.assertFalse(bad_stream_report.ok)
        self.assertTrue(any("offset 0" in err for err in bad_stream_report.errors))
        with gfs.VolumeReader(img_bad_stream) as reader:
            with self.assertRaisesRegex(gfs.VolumeCorruptError, "offset 0"):
                reader.read_file_bytes(reader.resolve_path("/lz4_sample.bin"))

        # 5. Valid BLAKE3 over valid LZ4 stream whose decompressed length != pointer.logical_bytes -> rejected
        img_bad_len = os.path.join(self.tmp_dir, "lz4_bad_len.img")
        _write_single_lz4_file_volume(img_bad_len, b"\x50hello", 8192)
        bad_len_report = gfs.verify_volume(img_bad_len)
        self.assertFalse(bad_len_report.ok)
        self.assertTrue(any("LZ4 decompressed length mismatch" in err for err in bad_len_report.errors))
        with gfs.VolumeReader(img_bad_len) as reader:
            with self.assertRaisesRegex(gfs.VolumeCorruptError, "LZ4 decompressed length mismatch"):
                reader.read_file_bytes(reader.resolve_path("/lz4_sample.bin"))


class TestSeedingAndImmutability(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gfs_seed_test_")
        self.tmp_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cli_pack_mkdir_seed_seed_ro_and_immutable(self) -> None:
        startup_path = os.path.join(self.tmp_dir, "startup.lua")
        wallpaper_path = os.path.join(self.tmp_dir, "bg.vex")
        config_path = os.path.join(self.tmp_dir, "config.toml")
        hello_exe_path = os.path.join(self.tmp_dir, "hello.exe")
        tiny_app_path = os.path.join(self.tmp_dir, "tiny.app")

        startup_bytes = b'print("[startup.lua] boot")\n'
        wallpaper_bytes = b"vex 1\n" + (b"rect 0 0 100 100\n" * 400)  # > 4096 B extent-backed
        config_bytes = b'theme = "dark"\n'
        hello_exe_bytes = b"GEX1" + bytes((i * 19 + 5) & 0xFF for i in range(12288))  # > 4096 B extent-backed
        tiny_app_bytes = b"GAPP1_TINY_INLINE_PAYLOAD"

        for p, data in [
            (startup_path, startup_bytes),
            (wallpaper_path, wallpaper_bytes),
            (config_path, config_bytes),
            (hello_exe_path, hello_exe_bytes),
            (tiny_app_path, tiny_app_bytes),
        ]:
            with open(p, "wb") as out:
                out.write(data)

        # Mode A: pack WITHOUT source_dir (matching Makefile MKGFS_DISK_RECIPE flags!)
        img = os.path.join(self.tmp_dir, "disk_seeded.img")
        res = run_cli(
            "pack",
            img,
            "--size",
            "4M",
            "--label",
            "RubyDisk",
            "--ro-dir",
            "apps",
            "--immutable",
            "config.toml",
            "--mkdir",
            "home",
            "home/Documents",
            "wallpapers",
            ".trash",
            "--seed",
            f"startup.lua={startup_path}",
            f"wallpapers/bg.vex={wallpaper_path}",
            f"config.toml={config_path}",
            "--seed-ro",
            f"apps/hello.exe={hello_exe_path}",
            f"apps/tiny.app={tiny_app_path}",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode())

        report = gfs.verify_volume(img)
        self.assertTrue(report.ok, msg=report.errors)
        self.assertEqual(report.generation, 1)
        self.assertEqual(report.total_blocks, 1024)
        self.assertEqual(
            report.reserved_blocks + report.allocated_blocks + report.free_blocks,
            report.total_blocks,
        )

        with gfs.VolumeReader(img) as reader:
            self.assertEqual(reader.get_volume_label(), "RubyDisk")

            # Verify immutable directories and files persist OBJECT_FLAG_IMMUTABLE on disk
            for imm_path in ("/apps", "/apps/hello.exe", "/apps/tiny.app", "/config.toml"):
                obj, _ = reader.get_object_record(reader.resolve_path(imm_path))
                self.assertTrue(
                    obj.flags & gfs.OBJECT_FLAG_IMMUTABLE,
                    msg=f"Expected OBJECT_FLAG_IMMUTABLE on {imm_path}, got flags={obj.flags:#x}",
                )

            # Verify mutable directories and files do NOT have OBJECT_FLAG_IMMUTABLE
            for mut_path in ("/home", "/home/Documents", "/wallpapers", "/.trash", "/startup.lua", "/wallpapers/bg.vex"):
                obj, _ = reader.get_object_record(reader.resolve_path(mut_path))
                self.assertEqual(
                    obj.flags & gfs.OBJECT_FLAG_IMMUTABLE,
                    0,
                    msg=f"Unexpected OBJECT_FLAG_IMMUTABLE on {mut_path}",
                )

            # Verify inline vs extent flags coexist cleanly with OBJECT_FLAG_IMMUTABLE
            hello_obj, _ = reader.get_object_record(reader.resolve_path("/apps/hello.exe"))
            self.assertEqual(hello_obj.flags & gfs.OBJECT_FLAG_INLINE_DATA, 0)
            tiny_obj, _ = reader.get_object_record(reader.resolve_path("/apps/tiny.app"))
            self.assertTrue(tiny_obj.flags & gfs.OBJECT_FLAG_INLINE_DATA)

            # Verify exact contents
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/startup.lua")), startup_bytes)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/wallpapers/bg.vex")), wallpaper_bytes)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/config.toml")), config_bytes)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/apps/hello.exe")), hello_exe_bytes)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/apps/tiny.app")), tiny_app_bytes)

        # CLI stat / cat / verify checks
        stat_apps = run_cli("stat", img, "/apps")
        self.assertEqual(stat_apps.returncode, 0, msg=stat_apps.stderr.decode())
        self.assertIn("immutable", stat_apps.stdout.decode())

        cat_hello = run_cli("cat", img, "/apps/hello.exe")
        self.assertEqual(cat_hello.returncode, 0, msg=cat_hello.stderr.decode())
        self.assertEqual(cat_hello.stdout, hello_exe_bytes)

        # Mode B: pack WITH source_dir + repeatable flags combined
        src_dir = os.path.join(self.tmp_dir, "base_tree")
        os.makedirs(os.path.join(src_dir, "docs"))
        with open(os.path.join(src_dir, "docs", "readme.txt"), "wb") as out:
            out.write(b"from source_dir")

        img_combo = os.path.join(self.tmp_dir, "disk_combo.img")
        combo_res = run_cli(
            "pack",
            img_combo,
            src_dir,
            "--mkdir",
            "home",
            "--mkdir",
            "home/Downloads",
            "--seed",
            f"startup.lua={startup_path}",
            "--seed-ro",
            f"apps/tiny.app={tiny_app_path}",
            "--immutable",
            "docs",
            "--ro-dir",
            "apps",
        )
        self.assertEqual(combo_res.returncode, 0, msg=combo_res.stderr.decode())
        self.assertTrue(gfs.verify_volume(img_combo).ok)
        with gfs.VolumeReader(img_combo) as reader:
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/docs/readme.txt")), b"from source_dir")
            docs_obj, _ = reader.get_object_record(reader.resolve_path("/docs"))
            self.assertTrue(docs_obj.flags & gfs.OBJECT_FLAG_IMMUTABLE)
            apps_obj, _ = reader.get_object_record(reader.resolve_path("/apps"))
            self.assertTrue(apps_obj.flags & gfs.OBJECT_FLAG_IMMUTABLE)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/apps/tiny.app")), tiny_app_bytes)

    def test_python_api_build_gfs_image_and_verification_summary(self) -> None:
        host_file = Path(self.tmp_dir) / "host_seed.dat"
        host_bytes = b"from-host-path-payload"
        host_file.write_bytes(host_bytes)

        disk = Path(self.tmp_dir) / "subdir" / "wave5_api.img"
        hello_bytes = b"GEX1" * 2048  # 8192 B (extent-backed)
        startup_bytes = b'print("wave5")\n'

        sb = gfs.build_gfs_image(
            disk,
            total_blocks=1024,
            label="Wave5API",
            mkdir_paths=["home", "home/Documents"],
            seeds=[
                ("startup.lua", startup_bytes),
                ("from_host.dat", host_file),
            ],
            readonly_seeds=[
                ("apps/hello.exe", hello_bytes),
            ],
            immutable_paths=["startup.lua"],
            immutable_dirs=["apps"],
        )
        self.assertEqual(sb.total_blocks, 1024)
        self.assertEqual(sb.generation, 1)

        summary = gfs.verify_volume(disk)
        self.assertIsInstance(summary, gfs.VerificationSummary)
        self.assertTrue(summary.ok, msg=summary.errors)
        self.assertEqual(summary.total_blocks, 1024)
        self.assertEqual(summary.generation, 1)
        self.assertEqual(summary.object_count, 7)  # root, home, Documents, apps, startup.lua, from_host.dat, hello.exe
        self.assertEqual(summary.extent_count, 1)  # apps/hello.exe (8 KiB)
        self.assertEqual(
            summary.reserved_blocks + summary.allocated_blocks + summary.free_blocks,
            summary.total_blocks,
        )
        d = summary.to_dict()
        for key in (
            "total_blocks",
            "free_blocks",
            "allocated_blocks",
            "reserved_blocks",
            "generation",
            "object_count",
            "extent_count",
        ):
            self.assertIn(key, d)
            self.assertEqual(d[key], getattr(summary, key))

        with gfs.VolumeReader(disk) as reader:
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/from_host.dat")), host_bytes)
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/apps/hello.exe")), hello_bytes)
            for imm in ("/apps", "/apps/hello.exe", "/startup.lua"):
                obj, _ = reader.get_object_record(reader.resolve_path(imm))
                self.assertTrue(obj.flags & gfs.OBJECT_FLAG_IMMUTABLE)
            for mut in ("/home", "/home/Documents", "/from_host.dat"):
                obj, _ = reader.get_object_record(reader.resolve_path(mut))
                self.assertEqual(obj.flags & gfs.OBJECT_FLAG_IMMUTABLE, 0)

    def test_cli_seed_dir_and_seed_dir_ro_app_bundle(self) -> None:
        showcase_src = Path(self.tmp_dir) / "Showcase.app"
        (showcase_src / "assets").mkdir(parents=True)
        (showcase_src / ".git" / "refs").mkdir(parents=True)

        bundle_files = {
            "app.toml": b'[app]\nname = "Showcase"\nidentifier = "org.ruby.showcase"\nruntime = "kahlua"\n',
            "icon.vex": b"vex 1\nrect 0 0 64 64\n",
            "view.uiml": b"<Window title=\"Showcase\"><VBox><Label text=\"Hello\" /></VBox></Window>\n",
            "style.css": b"Window { background: #1e1e2e; }\n",
            "main.lua": b'print("Showcase launched")\n',
            "README.md": b"# Showcase\nMust NOT be silently skipped by seed_directory.\n",
            "assets/banner.vex": b"vex 1\n" + (b"rect 0 0 128 32\n" * 400),  # > 4096 B extent-backed
        }
        for rel_path, content in bundle_files.items():
            (showcase_src / rel_path).write_bytes(content)
        (showcase_src / ".git" / "HEAD").write_bytes(b"ref: refs/heads/main\n")
        (showcase_src / ".git" / "config").write_bytes(b"[core]\n\trepositoryformatversion = 0\n")
        (showcase_src / ".git" / "refs" / "keep").write_bytes(b"skip-me\n")

        notes_src = Path(self.tmp_dir) / "Notes.app"
        notes_src.mkdir()
        (notes_src / "app.toml").write_bytes(b'[app]\nname = "Notes"\n')
        (notes_src / ".git").write_bytes(b"gitdir: ../../.git/modules/notes\n")

        samples_src = Path(self.tmp_dir) / "Samples"
        (samples_src / "templates").mkdir(parents=True)
        (samples_src / "LICENSE").write_bytes(b"MIT\n")
        (samples_src / "templates" / "note.txt").write_bytes(b"Editable user sample\n")
        (samples_src / ".git").write_bytes(b"gitdir: ../.git/modules/samples\n")
        (samples_src / "templates" / ".git").mkdir()
        (samples_src / "templates" / ".git" / "HEAD").write_bytes(b"ref: refs/heads/main\n")

        img = os.path.join(self.tmp_dir, "bundles_seeded.img")
        res = run_cli(
            "pack",
            img,
            "--size",
            "4M",
            "--label",
            "BundleDisk",
            "--seed-dir-ro",
            f"Applications/Showcase.app={showcase_src}",
            "--seed-dir-ro",
            f"Applications/Notes.app={notes_src}",
            "--seed-dir",
            f"Users/Guest/Samples={samples_src}",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr.decode())

        report = gfs.verify_volume(img)
        self.assertTrue(report.ok, msg=report.errors)
        self.assertEqual(report.errors, [])
        self.assertEqual(
            report.reserved_blocks + report.allocated_blocks + report.free_blocks,
            report.total_blocks,
        )

        with gfs.VolumeReader(img) as reader:
            self.assertEqual(reader.get_volume_label(), "BundleDisk")

            # Verify every file and subdirectory in Applications/Showcase.app exists, matches bytes, and is immutable
            for imm_dir in (
                "/Applications/Showcase.app",
                "/Applications/Showcase.app/assets",
                "/Applications/Notes.app",
            ):
                obj, _ = reader.get_object_record(reader.resolve_path(imm_dir))
                self.assertEqual(obj.kind, gfs.OBJECT_KIND_DIRECTORY)
                self.assertTrue(
                    obj.flags & gfs.OBJECT_FLAG_IMMUTABLE,
                    msg=f"Expected OBJECT_FLAG_IMMUTABLE on {imm_dir}, got flags={obj.flags:#x}",
                )

            for rel_path, expected_bytes in bundle_files.items():
                vol_path = f"/Applications/Showcase.app/{rel_path}"
                fid = reader.resolve_path(vol_path)
                obj, _ = reader.get_object_record(fid)
                self.assertEqual(obj.kind, gfs.OBJECT_KIND_FILE)
                self.assertTrue(
                    obj.flags & gfs.OBJECT_FLAG_IMMUTABLE,
                    msg=f"Expected OBJECT_FLAG_IMMUTABLE on {vol_path}, got flags={obj.flags:#x}",
                )
                self.assertEqual(reader.read_file_bytes(fid), expected_bytes)

            # Extent-backed asset inside --seed-dir-ro preserves both non-inline and immutable flags
            banner_obj, _ = reader.get_object_record(reader.resolve_path("/Applications/Showcase.app/assets/banner.vex"))
            self.assertEqual(banner_obj.flags & gfs.OBJECT_FLAG_INLINE_DATA, 0)
            self.assertTrue(banner_obj.flags & gfs.OBJECT_FLAG_IMMUTABLE)

            # Notes.app (second repeatable --seed-dir-ro)
            notes_toml_id = reader.resolve_path("/Applications/Notes.app/app.toml")
            notes_toml_obj, _ = reader.get_object_record(notes_toml_id)
            self.assertTrue(notes_toml_obj.flags & gfs.OBJECT_FLAG_IMMUTABLE)
            self.assertEqual(reader.read_file_bytes(notes_toml_id), b'[app]\nname = "Notes"\n')

            # Auto-created parent /Applications is not marked immutable by --seed-dir-ro on a child
            apps_parent_obj, _ = reader.get_object_record(reader.resolve_path("/Applications"))
            self.assertEqual(apps_parent_obj.flags & gfs.OBJECT_FLAG_IMMUTABLE, 0)

            # Mutable --seed-dir tree has exact contents and NO OBJECT_FLAG_IMMUTABLE
            for mut_path in (
                "/Users",
                "/Users/Guest",
                "/Users/Guest/Samples",
                "/Users/Guest/Samples/templates",
                "/Users/Guest/Samples/LICENSE",
                "/Users/Guest/Samples/templates/note.txt",
            ):
                obj, _ = reader.get_object_record(reader.resolve_path(mut_path))
                self.assertEqual(
                    obj.flags & gfs.OBJECT_FLAG_IMMUTABLE,
                    0,
                    msg=f"Unexpected OBJECT_FLAG_IMMUTABLE on {mut_path}",
                )
            self.assertEqual(reader.read_file_bytes(reader.resolve_path("/Users/Guest/Samples/LICENSE")), b"MIT\n")
            self.assertEqual(
                reader.read_file_bytes(reader.resolve_path("/Users/Guest/Samples/templates/note.txt")),
                b"Editable user sample\n",
            )

            # Verify .git directories and .git submodule files were skipped at every depth
            for skipped in (
                "/Applications/Showcase.app/.git",
                "/Applications/Notes.app/.git",
                "/Users/Guest/Samples/.git",
                "/Users/Guest/Samples/templates/.git",
            ):
                with self.assertRaises(FileNotFoundError, msg=f"Expected {skipped} to be skipped"):
                    reader.resolve_path(skipped)

        stat_bundle = run_cli("stat", img, "/Applications/Showcase.app")
        self.assertEqual(stat_bundle.returncode, 0, msg=stat_bundle.stderr.decode())
        self.assertIn("immutable", stat_bundle.stdout.decode())

        cat_lua = run_cli("cat", img, "/Applications/Showcase.app/main.lua")
        self.assertEqual(cat_lua.returncode, 0, msg=cat_lua.stderr.decode())
        self.assertEqual(cat_lua.stdout, bundle_files["main.lua"])

    def test_python_api_seed_dirs_and_seed_directory_helper(self) -> None:
        ro_bundle = Path(self.tmp_dir) / "Demo.app"
        (ro_bundle / "sub").mkdir(parents=True)
        (ro_bundle / "app.toml").write_bytes(b'[app]\nname = "Demo"\n')
        (ro_bundle / "sub" / "main.lua").write_bytes(b"return 1\n")
        (ro_bundle / ".git").mkdir()
        (ro_bundle / ".git" / "HEAD").write_bytes(b"ref: refs/heads/main\n")

        rw_dir = Path(self.tmp_dir) / "Docs"
        rw_dir.mkdir()
        (rw_dir / "welcome.txt").write_bytes(b"welcome\n")

        img = Path(self.tmp_dir) / "api_seed_dirs.img"
        sb = gfs.build_gfs_image(
            img,
            total_blocks=1024,
            label="SeedDirsAPI",
            seed_dirs=[("Users/Docs", rw_dir)],
            seed_dirs_ro=[("Applications/Demo.app", ro_bundle)],
        )
        self.assertEqual(sb.total_blocks, 1024)

        summary = gfs.verify_volume(img)
        self.assertTrue(summary.ok, msg=summary.errors)
        self.assertEqual(
            summary.reserved_blocks + summary.allocated_blocks + summary.free_blocks,
            summary.total_blocks,
        )

        with gfs.VolumeReader(img) as reader:
            for imm in (
                "/Applications/Demo.app",
                "/Applications/Demo.app/app.toml",
                "/Applications/Demo.app/sub",
                "/Applications/Demo.app/sub/main.lua",
            ):
                obj, _ = reader.get_object_record(reader.resolve_path(imm))
                self.assertTrue(obj.flags & gfs.OBJECT_FLAG_IMMUTABLE)
            for mut in ("/Users/Docs", "/Users/Docs/welcome.txt"):
                obj, _ = reader.get_object_record(reader.resolve_path(mut))
                self.assertEqual(obj.flags & gfs.OBJECT_FLAG_IMMUTABLE, 0)
            with self.assertRaises(FileNotFoundError):
                reader.resolve_path("/Applications/Demo.app/.git")

        # Direct VolumeBuilder.seed_directory helper with Path argument
        img2 = Path(self.tmp_dir) / "builder_seed_dir.img"
        builder = gfs.VolumeBuilder(label="DirectHelper")
        dir_id = builder.seed_directory("Applications/Demo.app", ro_bundle, immutable=True)
        self.assertGreater(dir_id, gfs.ROOT_DIRECTORY_ID)
        builder.write_image(img2)
        report2 = gfs.verify_volume(img2)
        self.assertTrue(report2.ok, msg=report2.errors)
        with gfs.VolumeReader(img2) as reader:
            self.assertEqual(reader.resolve_path("/Applications/Demo.app"), dir_id)
            obj, _ = reader.get_object_record(dir_id)
            self.assertTrue(obj.flags & gfs.OBJECT_FLAG_IMMUTABLE)

    def test_seeding_and_immutability_error_cases(self) -> None:
        img = os.path.join(self.tmp_dir, "err.img")
        plain_file = Path(self.tmp_dir) / "not_a_dir.txt"
        plain_file.write_bytes(b"hello")
        # pack with neither source_dir nor seeding flags -> error
        self.assertEqual(run_cli("pack", img).returncode, 1)
        # malformed --seed / --seed-dir / --seed-dir-ro without '=' -> error
        self.assertEqual(run_cli("pack", img, "--seed", "no_equals_here").returncode, 1)
        self.assertEqual(run_cli("pack", img, "--seed-dir", "no_equals_here").returncode, 1)
        self.assertEqual(run_cli("pack", img, "--seed-dir-ro", "no_equals_here").returncode, 1)
        # --seed-dir targeting missing dir or regular file -> error
        self.assertEqual(run_cli("pack", img, "--seed-dir", f"dst={self.tmp_dir}/missing_src").returncode, 1)
        self.assertEqual(run_cli("pack", img, "--seed-dir-ro", f"dst={plain_file}").returncode, 1)
        with self.assertRaises(FileNotFoundError):
            gfs.build_gfs_image(img, seed_dirs=[("dst", Path(self.tmp_dir) / "missing_src")])
        with self.assertRaises(NotADirectoryError):
            gfs.build_gfs_image(img, seed_dirs_ro=[("dst", plain_file)])
        # --immutable targeting non-existent path -> error
        self.assertEqual(run_cli("pack", img, "--mkdir", "home", "--immutable", "missing_dir").returncode, 1)
        # immutable_dirs targeting a regular file -> NotADirectoryError
        with self.assertRaises(NotADirectoryError):
            gfs.build_gfs_image(
                img,
                seeds=[("plain.txt", b"hello")],
                immutable_dirs=["plain.txt"],
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)

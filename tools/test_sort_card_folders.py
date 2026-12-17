import os
import tempfile
import unittest
from unittest import mock

import sort_card_folders as sc


def make_tree(root, spec):
    for path, size in spec.items():
        full = os.path.join(root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)

        with open(full, "wb") as handle:
            handle.write(bytes([size % 251]) * size)


def listing(root):
    result = {}

    for current, _, files in os.walk(root):
        for name in files:
            full = os.path.join(current, name)
            with open(full, "rb") as handle:
                result[os.path.relpath(full, root)] = handle.read()

    return result


class SortTests(unittest.TestCase):
    SPEC = {"B/Track 10.flac": 11, "B/Track 2.flac": 22, "B/track 1.flac": 33, "B/Sub/x.flac": 44, "A/z.flac": 5, "A/a.flac": 6}

    def setUp(self):
        patcher = mock.patch.object(sc, "order_selftest", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        make_tree(self.root, self.SPEC)

    def tearDown(self):
        self.tmp.cleanup()

    def test_natural_key(self):
        names = ["Track 10", "track 2", "Track 1", "b", "A"]
        self.assertEqual(sorted(names, key=sc.natural_key), ["A", "b", "Track 1", "track 2", "Track 10"])

    def test_appledouble_stays_next_to_its_file(self):
        names = ["b.mp3", "._a.mp3", "a.mp3", "._b.mp3"]
        self.assertEqual(sorted(names, key=sc.natural_key), ["a.mp3", "._a.mp3", "b.mp3", "._b.mp3"])

    def test_companion_of_directory_follows_its_directory(self):
        make_tree(self.root, {"D/Sub/x": 1, "D/._Sub": 2, "D/a.mp3": 3, "D/._a.mp3": 4})
        directory = os.path.join(self.root, "D")
        order = sc.order_entries(directory, os.listdir(directory), "first")
        self.assertEqual(order, ["Sub", "._Sub", "a.mp3", "._a.mp3"])

    def test_dry_run_changes_nothing(self):
        before = listing(self.root)
        with mock.patch("os.rename") as rename, mock.patch("os.rmdir") as rmdir, mock.patch("os.mkdir") as mkdir:
            sc.main([self.root])
        rename.assert_not_called(); rmdir.assert_not_called(); mkdir.assert_not_called()
        self.assertEqual(listing(self.root), before)

    def test_apply_preserves_data_and_creates_in_order(self):
        before = listing(self.root)
        moves = []
        real = os.rename

        def spy(src, dst):
            moves.append(os.path.basename(dst) if dst.endswith(".flac") else None)
            real(src, dst)

        with mock.patch("os.rename", side_effect=spy):
            self.assertEqual(sc.main([self.root, "--apply"]), 0)

        self.assertEqual(listing(self.root), before)
        b_order = [m for m in moves if m in ("track 1.flac", "Track 2.flac", "Track 10.flac")]
        self.assertEqual(b_order, ["track 1.flac", "Track 2.flac", "Track 10.flac"])
        self.assertEqual(sc.leftovers(self.root), [])

    def test_interrupt_then_recover_loses_nothing(self):
        before = listing(self.root)
        real = os.rename
        calls = {"n": 0}

        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] == 4:
                raise OSError("simulated interruption")
            real(src, dst)

        with mock.patch("os.rename", side_effect=flaky):
            with self.assertRaises(OSError):
                sc.main([self.root, "--apply"])

        self.assertTrue(sc.leftovers(self.root))
        self.assertEqual(sc.main([self.root]), 2)           # refuses while an interrupted run exists
        self.assertEqual(sc.main([self.root, "--recover"]), 0)
        self.assertEqual(sc.leftovers(self.root), [])
        self.assertEqual(listing(self.root), before)

    def test_target_directory_recovery_finds_its_sibling_temp(self):
        target = os.path.join(self.root, "target")
        os.mkdir(target)
        make_tree(target, {"z.mp3": 1, "a.mp3": 2, "m.mp3": 3})
        before = listing(target)
        real = os.rename
        real_listdir = os.listdir
        calls = {"count": 0}

        def unsorted_target_listing(path):
            if os.fspath(path) == target:
                return ["z.mp3", "m.mp3", "a.mp3"]

            return real_listdir(path)

        def fail_second_move(source, destination):
            calls["count"] += 1

            if calls["count"] == 2:
                raise OSError("simulated interruption")

            real(source, destination)

        with mock.patch("os.listdir", side_effect=unsorted_target_listing):
            with mock.patch("os.rename", side_effect=fail_second_move):
                with self.assertRaises(OSError):
                    sc.main([target, "--apply", "--no-recurse"])

        self.assertEqual(sc.leftovers(target), [target + sc.SUFFIX])
        self.assertEqual(sc.main([target]), 2)
        self.assertEqual(sc.main([target, "--recover"]), 0)
        self.assertEqual(sc.leftovers(target), [])
        self.assertEqual(listing(target), before)

    def test_recovery_restores_target_removed_before_final_swap(self):
        target = os.path.join(self.root, "target")
        os.mkdir(target)
        make_tree(target, {"z.mp3": 1, "a.mp3": 2, "m.mp3": 3})
        before = listing(target)
        real_rename = os.rename
        real_listdir = os.listdir

        def unsorted_target_listing(path):
            if os.fspath(path) == target:
                names = real_listdir(path)

                if set(names) == {"z.mp3", "m.mp3", "a.mp3"}:
                    return ["z.mp3", "m.mp3", "a.mp3"]

                return names

            return real_listdir(path)

        def fail_final_swap(source, destination):
            if source == target + sc.SUFFIX and destination == target:
                raise OSError("simulated interruption after target removal")

            real_rename(source, destination)

        with mock.patch("os.listdir", side_effect=unsorted_target_listing):
            with mock.patch("os.rename", side_effect=fail_final_swap):
                with self.assertRaises(OSError):
                    sc.main([target, "--apply", "--no-recurse"])

        self.assertFalse(os.path.exists(target))
        self.assertEqual(sc.leftovers(target), [target + sc.SUFFIX])
        self.assertEqual(sc.main([target, "--recover"]), 0)
        self.assertEqual(listing(target), before)
        self.assertEqual(sc.leftovers(target), [])

    def test_partner_move_of_appledouble_is_tolerated(self):
        make_tree(self.root, {"C/a.mp3": 7, "C/._a.mp3": 3, "C/b.mp3": 9, "C/._b.mp3": 2})
        before = listing(self.root)
        real = os.rename

        def pairing(src, dst):
            real(src, dst)
            companion_src = os.path.join(os.path.dirname(src), "._" + os.path.basename(src))
            companion_dst = os.path.join(os.path.dirname(dst), "._" + os.path.basename(dst))

            if os.path.basename(src).endswith(".mp3") and not os.path.basename(src).startswith("._") and os.path.exists(companion_src):
                real(companion_src, companion_dst)

        with mock.patch("os.rename", side_effect=pairing):
            self.assertEqual(sc.main([self.root, "--apply"]), 0)

        self.assertEqual(listing(self.root), before)
        self.assertEqual(sc.leftovers(self.root), [])

    def test_missing_regular_source_is_an_error(self):
        with self.assertRaises(FileNotFoundError):
            sc.move_entry(os.path.join(self.root, "nope.mp3"), os.path.join(self.root, "x.mp3"), sc.Journal(None))

    def test_selftest_failure_blocks_apply(self):
        before = listing(self.root)
        with mock.patch.object(sc, "order_selftest", return_value=False):
            self.assertEqual(sc.main([self.root, "--apply"]), 2)
        self.assertEqual(listing(self.root), before)
        self.assertEqual(sc.leftovers(self.root), [])

    def test_rmdir_refuses_non_empty(self):
        victim = os.path.join(self.root, "A")
        with self.assertRaises(OSError):
            os.rmdir(victim)


if __name__ == "__main__":
    unittest.main()

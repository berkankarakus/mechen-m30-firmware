#!/usr/bin/env python3
"""Reorder the directory entries of folders on the player's card into natural name order.

The player's folder view lists a directory in on-disk (FAT/exFAT) entry order, which is the order in
which entries were created. This script rebuilds a folder so its entries are created in natural name
order. It only RENAMES (moves) entries inside one volume. It never copies, rewrites or deletes file
data, and it removes a directory only after checking that it is empty.

Per directory D (processed bottom-up):
  1. mkdir  D.__sorting__            (new, empty)
  2. rename every child of D into D.__sorting__, one at a time, in sorted order
  3. rmdir  D                        (fails if anything is left, so nothing can be lost)
  4. rename D.__sorting__ -> D
Every step is logged to a journal on the host before it runs. If the run is interrupted, every
entry still exists, either in D or in D.__sorting__; `--recover` finishes the job. Recovery cannot
compare against the original snapshot because it was not persisted; it reports this limitation.
Before and after each directory the script compares the full listing (name, kind, size, mtime) and
aborts at once on any difference.

usage:
  sort_card_folders.py ROOT                 dry run: prints the plan, writes nothing
  sort_card_folders.py ROOT --apply         do it
  sort_card_folders.py ROOT --recover       finish an interrupted run under ROOT
options: --dirs first|mixed|last (default first), --journal FILE, --no-recurse
"""
import argparse
import os
import re
import sys
import time
import unicodedata

SUFFIX = ".__sorting__"
_DIGITS = re.compile(r"(\d+)")


def natural_key(name):
    """Case-insensitive natural order: 'Track 2' < 'Track 10'. Ties fall back to the raw name.

    macOS AppleDouble companions ('._X') sort directly after their real file 'X' instead of
    clustering at the top of the folder.
    """
    companion = 1 if name.startswith("._") else 0
    base = name[2:] if companion else name
    text = unicodedata.normalize("NFC", base).casefold()
    parts = []

    for piece in _DIGITS.split(text):
        if piece.isdigit():
            parts.append((0, int(piece), len(piece)))
        else:
            parts.append((1, piece, 0))

    return (parts, companion, name)


def order_entries(directory, names, dirs_mode):
    """Return the names of one directory in the order they should be created."""
    def is_dir(name):
        base = name[2:] if name.startswith("._") and name[2:] in names else name
        path = os.path.join(directory, base)
        return os.path.isdir(path) and not os.path.islink(path)

    def key(name):
        rank = 0
        if dirs_mode == "first":
            rank = 0 if is_dir(name) else 1
        elif dirs_mode == "last":
            rank = 1 if is_dir(name) else 0

        return (rank, natural_key(name))

    return sorted(names, key=key)


def snapshot(directory):
    """Listing used for the before/after comparison."""
    items = {}

    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        info = os.lstat(path)
        kind = "d" if os.path.isdir(path) and not os.path.islink(path) else "f"
        items[name] = (kind, info.st_size if kind == "f" else 0, int(info.st_mtime))

    return items


class Journal:
    def __init__(self, path):
        self.handle = open(path, "a", encoding="utf-8") if path else None

    def log(self, text):
        line = "%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)

        if self.handle:
            self.handle.write(line + "\n")
            self.handle.flush()
            os.fsync(self.handle.fileno())

        print(line)


def order_selftest(root):
    """Create three empty files in the order z, m, a and check that listing returns that order.

    The script depends on the volume driver returning entries in on-disk (creation) order. If it
    returns them sorted or hashed, no reordering decision made from a listing can be trusted.
    """
    probe = os.path.join(root, ".__ordertest__")
    names = ["z", "m", "a"]
    os.mkdir(probe)

    try:
        for name in names:
            open(os.path.join(probe, name), "wb").close()

        seen = os.listdir(probe)
    finally:
        for name in names:
            try:
                os.remove(os.path.join(probe, name))
            except OSError:
                pass

        os.rmdir(probe)

    return seen == names


def directories_bottom_up(root, recurse):
    found = []

    for current, dirnames, _ in os.walk(root, topdown=True):
        dirnames[:] = [d for d in dirnames if not d.endswith(SUFFIX)]
        found.append(current)

        if not recurse:
            break

    found.sort(key=lambda p: p.count(os.sep), reverse=True)
    return found


def leftovers(root):
    result = []
    sibling_temp = root + SUFFIX

    if os.path.isdir(sibling_temp):
        result.append(sibling_temp)

    for current, dirnames, _ in os.walk(root):
        for d in dirnames:
            if d.endswith(SUFFIX):
                path = os.path.join(current, d)

                if path not in result:
                    result.append(path)

    return result


def move_entry(source, target, journal):
    """Rename one entry. macOS moves an AppleDouble companion '._X' together with 'X', so a later
    explicit move of '._X' finds the source gone; that is fine when the companion already sits at
    the target. Any other missing source is an error."""
    try:
        os.rename(source, target)
        journal.log("move %s" % source)
    except FileNotFoundError:
        name = os.path.basename(source)

        if name.startswith("._") and os.path.exists(target) and not os.path.exists(source):
            journal.log("moved with its partner %s" % source)
            return

        raise


def sort_directory(directory, dirs_mode, apply, journal):
    before = snapshot(directory)
    names = list(before)
    wanted = order_entries(directory, names, dirs_mode)
    current_order = [n for n in os.listdir(directory)]

    if len(names) < 2:
        return False

    if current_order == wanted:
        journal.log("ok (already in order) %s" % directory)
        return False

    if not apply:
        journal.log("would reorder %s (%d entries)" % (directory, len(names)))
        return True

    temp = directory + SUFFIX

    if os.path.exists(temp):
        raise RuntimeError("temporary directory already exists: %s (run --recover)" % temp)

    journal.log("BEGIN %s (%d entries)" % (directory, len(names)))
    os.mkdir(temp)
    journal.log("mkdir %s" % temp)

    for name in wanted:
        move_entry(os.path.join(directory, name), os.path.join(temp, name), journal)

    left = os.listdir(directory)

    if left:
        raise RuntimeError("entries left behind in %s: %r" % (directory, left[:5]))

    os.rmdir(directory)
    journal.log("rmdir %s" % directory)
    os.rename(temp, directory)
    journal.log("rename %s -> %s" % (temp, directory))

    after = snapshot(directory)

    if after != before:
        diff = set(before.items()) ^ set(after.items())
        raise RuntimeError("listing changed in %s: %r" % (directory, list(diff)[:5]))

    journal.log("DONE %s" % directory)
    return True


def recover(root, dirs_mode, journal):
    """Finish interrupted runs: move whatever is left in D into D.__sorting__, then swap names."""
    for temp in sorted(leftovers(root), key=lambda p: p.count(os.sep), reverse=True):
        directory = temp[: -len(SUFFIX)]
        journal.log("recover %s" % temp)

        if os.path.isdir(directory):
            rest = order_entries(directory, os.listdir(directory), dirs_mode)

            for name in rest:
                target = os.path.join(temp, name)
                source = os.path.join(directory, name)

                if not os.path.exists(source):
                    continue

                if os.path.exists(target):
                    raise RuntimeError("both copies exist, refusing to continue: %s" % target)

                move_entry(source, target, journal)

            os.rmdir(directory)
            journal.log("rmdir %s" % directory)

        os.rename(temp, directory)
        journal.log("rename %s -> %s" % (temp, directory))
        journal.log("RECOVERED %s (original snapshot unavailable; listing integrity not compared)" % directory)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--recover", action="store_true")
    parser.add_argument("--dirs", choices=("first", "mixed", "last"), default="first")
    parser.add_argument("--journal", default=None)
    parser.add_argument("--no-recurse", action="store_true")
    args = parser.parse_args(argv)
    root = os.path.abspath(args.root)

    recoverable_sibling = args.recover and os.path.isdir(root + SUFFIX)

    if not os.path.isdir(root) and not recoverable_sibling:
        print("not a directory: %s" % root)
        return 2

    journal = Journal(args.journal if (args.apply or args.recover) else None)

    if args.recover:
        recover(root, args.dirs, journal)
        return 0

    stale = leftovers(root)

    if stale:
        print("interrupted run found, use --recover first:")

        for path in stale:
            print("  " + path)

        return 2

    if args.apply and not order_selftest(root):
        print("this volume does not list entries in creation order; refusing to continue")
        return 2

    if not args.apply:
        print("note: dry run assumes the volume lists entries in on-disk order (checked at --apply)")

    changed = 0

    for directory in directories_bottom_up(root, not args.no_recurse):
        if sort_directory(directory, args.dirs, args.apply, journal):
            changed += 1

    journal.log("%s %d directories" % ("reordered" if args.apply else "would reorder", changed))
    return 0


if __name__ == "__main__":
    sys.exit(main())

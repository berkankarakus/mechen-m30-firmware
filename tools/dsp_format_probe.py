#!/usr/bin/env python3
"""Reproduce the byte-level DSP instruction-format measurements.

Usage: python3 -I tools/dsp_format_probe.py [firmware_directory]

Only reads the extracted `.dsp` members. It does not decode instructions and
does not assume an instruction set; every number printed is a byte statistic.
See docs/findings-dsp-members.md, section "Instruction unit and address
encoding".
"""

import collections
import glob
import itertools
import math
import os
import struct
import sys

DEFAULT_DIRECTORY = "analysis/community/fw"
CODE_ADDRESSES = (0x29000, 0x34200)
ENTRY_TABLE_ADDRESS = 0x20000
BLOCK_WINDOW = 16
BLOCK_MINIMUM = 48


def read_segments(data):
    """Return (file_offset, size, dsp_address) triplets from the header."""
    words = struct.unpack("<64I", data[:0x100])
    segments = []
    index = 2

    while index + 2 < len(words):
        offset, size, address = words[index : index + 3]
        index += 3

        if offset == 0 and size == 0 and address == 0:
            continue

        if size == 0 or offset + size > len(data) or address == 0 or address > 0x100000:
            break

        segments.append((offset, size, address))

    return segments


def load_members(directory):
    members = {}

    for path in sorted(glob.glob(os.path.join(directory, "*.dsp"))):
        with open(path, "rb") as handle:
            members[os.path.basename(path)] = handle.read()

    return members


def segment_bytes(data, address):
    for offset, size, segment_address in read_segments(data):
        if segment_address == address:
            return data[offset : offset + size]

    return None


def code_segments(members):
    result = {}

    for name, data in members.items():
        for address in CODE_ADDRESSES:
            blob = segment_bytes(data, address)

            if blob is not None and len(blob) > 0x100:
                result[name] = blob

    return result


def entropy(counter, total):
    return -sum(count / total * math.log2(count / total) for count in counter.values())


def report_position_entropy(code):
    print("== Byte entropy by position modulo width (bits)")

    for label, selector in (("0x29000 decoders", 0x29000), ("0x34200 post-processing", 0x34200)):
        blob = b"".join(
            segment_bytes(members[name], selector) or b""
            for name in code
        )
        print(f"  {label}: {len(blob)} bytes")

        for width in (2, 3, 4, 5, 6, 8):
            best = None

            for phase in range(width):
                columns = [collections.Counter() for _ in range(width)]
                rows = 0

                for index in range(phase, len(blob) - width + 1, width):
                    for column in range(width):
                        columns[column][blob[index + column]] += 1

                    rows += 1

                values = [entropy(column, rows) for column in columns]
                spread = max(values) - min(values)

                if best is None or spread > best[0]:
                    best = (spread, values)

            print(f"    width {width}: spread {best[0]:.2f}  " + " ".join(f"{v:.2f}" for v in best[1]))


def report_slot_parity(members):
    print("== Frequent halfwords by 16-bit slot parity (even/odd halfword index)")

    for name, address, values in (
        ("admp3.dsp", 0x29000, (0xFCB0, 0xFB7F, 0xFE10)),
        ("adppdrc.dsp", 0x34200, (0xDE9B, 0xFB70)),
        ("audiopp.dsp", 0x34200, (0xFCB0, 0xDE9B)),
    ):
        blob = segment_bytes(members[name], address)
        halfwords = struct.unpack("<%dH" % (len(blob) // 2), blob[: len(blob) // 2 * 2])

        for value in values:
            even = sum(1 for i, h in enumerate(halfwords) if h == value and i % 2 == 0)
            odd = sum(1 for i, h in enumerate(halfwords) if h == value and i % 2 == 1)
            print(f"  {name} {value:04x}: even {even}, odd {odd}")


def common_blocks(code):
    results = []

    for first, second in itertools.combinations(code, 2):
        a, b = code[first], code[second]
        index = collections.defaultdict(list)

        for j in range(len(b) - BLOCK_WINDOW + 1):
            index[b[j : j + BLOCK_WINDOW]].append(j)

        for i in range(len(a) - BLOCK_WINDOW + 1):
            for j in index.get(a[i : i + BLOCK_WINDOW], ()):
                if i > 0 and j > 0 and a[i - 1] == b[j - 1]:
                    continue

                length = BLOCK_WINDOW

                while i + length < len(a) and j + length < len(b) and a[i + length] == b[j + length]:
                    length += 1

                if length >= BLOCK_MINIMUM and len(set(a[i : i + length])) >= 6:
                    results.append((first, second, i, j, length))

    return results


def signed16(value):
    return value - 0x10000 if value >= 0x8000 else value


def report_blocks(code):
    blocks = common_blocks(code)
    print(f"== Maximal common blocks >= {BLOCK_MINIMUM} bytes: {len(blocks)}")
    print("  shift mod 4 :", dict(collections.Counter((j - i) % 4 for _, _, i, j, _ in blocks)))
    print("  shift mod 8 :", dict(collections.Counter((j - i) % 8 for _, _, i, j, _ in blocks)))
    print("  shift mod 16:", dict(collections.Counter((j - i) % 16 for _, _, i, j, _ in blocks)))
    print("  start mod 4 :", dict(sorted(collections.Counter(i % 4 for _, _, i, _, _ in blocks).items())))
    print("  end   mod 4 :", dict(sorted(collections.Counter((i + n) % 4 for _, _, i, _, n in blocks).items())))

    shifts = collections.defaultdict(set)

    for first, second, i, j, _ in blocks:
        shifts[(first, second)].add(j - i)

    for half, label in (("low", "only low 16 bits differ"), ("high", "only high 16 bits differ")):
        pairs = []

        for first, second, i, j, n in blocks:
            a, b = code[first], code[second]

            for position_a, position_b in ((i + n, j + n), (i - 1, j - 1)):
                word_a = position_a - position_a % 4
                word_b = position_b - position_b % 4

                if word_a < 0 or word_b < 0 or word_a + 4 > len(a) or word_b + 4 > len(b):
                    continue

                value_a = struct.unpack("<I", a[word_a : word_a + 4])[0]
                value_b = struct.unpack("<I", b[word_b : word_b + 4])[0]

                if half == "low" and value_a >> 16 == value_b >> 16 and value_a != value_b:
                    pairs.append((first, second, signed16((value_b - value_a) & 0xFFFF)))

                if half == "high" and value_a & 0xFFFF == value_b & 0xFFFF and value_a != value_b:
                    pairs.append((first, second, signed16(((value_b >> 16) - (value_a >> 16)) & 0xFFFF)))

        hits = sum(1 for f, s, d in pairs if d * 2 in shifts[(f, s)] or -d * 2 in shifts[(f, s)])
        print(f"  {label}: {len(pairs)} boundary pairs, delta*2 equals image shift in {hits}")


def report_entry_table(members):
    print("== Entry table at DSP 0x20000 (admp3.dsp), halfword values as (value, next)")
    blob = segment_bytes(members["admp3.dsp"], ENTRY_TABLE_ADDRESS)
    halfwords = struct.unpack("<%dH" % (len(blob) // 2), blob)
    pairs = [
        (i, halfwords[i], halfwords[i + 1])
        for i in range(0, len(halfwords) - 1, 2)
        if halfwords[i + 1] == 0x0E00
    ]
    code = segment_bytes(members["admp3.dsp"], 0x29000)
    mapped_targets = []

    for index, value, _ in pairs:
        target = ENTRY_TABLE_ADDRESS + value * 2
        relative = target - 0x29000
        inside = 0 <= relative < len(code)
        print(f"  halfword {index:3d}: {value:04x} 0e00 -> DSP byte {target:#x} (inside code: {inside})")

        if inside:
            mapped_targets.append(relative)

    for width in (3, 4, 8):
        alignment_counts = collections.Counter(target % width for target in mapped_targets)
        print(f"  candidate target offset mod {width}: {dict(sorted(alignment_counts.items()))}")

    print(f"  tail halfword 142 = {halfwords[142]:04x}; (0x29000 - 0x20000) / 2 = {(0x29000 - 0x20000) // 2:04x}")


def report_entry_target_alignment(members):
    print("== Candidate entry-target byte alignment across DSP images")
    print("  mapping hypothesis: target = 0x20000 + entry_value * 2")

    for name, data in sorted(members.items()):
        table = segment_bytes(data, ENTRY_TABLE_ADDRESS)
        code = segment_bytes(data, 0x29000)

        if table is None or code is None:
            continue

        halfwords = struct.unpack("<%dH" % (len(table) // 2), table)
        mapped_offsets = []
        outside_code = 0

        for index in range(0, len(halfwords) - 1, 2):
            if halfwords[index + 1] != 0x0E00:
                continue

            target = ENTRY_TABLE_ADDRESS + halfwords[index] * 2
            relative = target - 0x29000

            if 0 <= relative < len(code):
                mapped_offsets.append(relative)
            else:
                outside_code += 1

        if not mapped_offsets:
            continue

        alignments = []

        for width in (3, 4):
            counts = collections.Counter(offset % width for offset in mapped_offsets)
            alignments.append(f"mod{width}={dict(sorted(counts.items()))}")

        print(
            f"  {name}: candidate-mapped={len(mapped_offsets)} outside-code={outside_code}; "
            + "; ".join(alignments)
        )


def report_entry_prefixes(members):
    """Compare candidate entry prefixes with every halfword-aligned code position."""
    print("== Candidate entry prefixes versus all halfword-aligned code positions")
    print("  mapping hypothesis: target = 0x20000 + entry_value * 2")

    target_prefixes = collections.Counter()
    code_prefixes = collections.Counter()
    target_count = 0
    code_position_count = 0

    for name, data in sorted(members.items()):
        table = segment_bytes(data, ENTRY_TABLE_ADDRESS)
        code = segment_bytes(data, 0x29000)

        if table is None or code is None:
            continue

        table_halfwords = struct.unpack("<%dH" % (len(table) // 2), table)
        code_halfwords = struct.unpack("<%dH" % (len(code) // 2), code[: len(code) // 2 * 2])

        for offset in range(len(code_halfwords) - 3):
            code_prefixes[code_halfwords[offset : offset + 4]] += 1
            code_position_count += 1

        for index in range(0, len(table_halfwords) - 1, 2):
            if table_halfwords[index + 1] != 0x0E00:
                continue

            target = ENTRY_TABLE_ADDRESS + table_halfwords[index] * 2
            relative = target - 0x29000

            if relative < 0 or relative + 8 > len(code):
                continue

            halfword_offset = relative // 2
            prefix = code_halfwords[halfword_offset : halfword_offset + 4]
            target_prefixes[prefix] += 1
            target_count += 1

    print(f"  mapped entries with 8 bytes available: {target_count}")
    print(f"  all code positions sampled: {code_position_count}")

    for prefix, target_hits in target_prefixes.most_common(12):
        code_hits = code_prefixes[prefix]
        target_rate = target_hits / target_count
        code_rate = code_hits / code_position_count
        enrichment = target_rate / code_rate if code_rate else float("inf")
        signature = " ".join(f"{halfword:04x}" for halfword in prefix)
        print(
            f"  {signature}: entries={target_hits}, code-occurrences={code_hits}, "
            f"entry-rate={target_rate:.3%}, code-rate={code_rate:.4%}, "
            f"enrichment={enrichment:.1f}x"
        )


def report_entry_address_scale_candidates(members):
    print("== Entry-table target mapping candidates by code-range coverage")
    print("  coverage is a structural clue only; it does not prove the target address ABI")

    for base in (0x20000, 0x29000, 0x2A000):
        for scale in (1, 2, 3, 4):
            total = 0
            inside = 0
            images_with_hits = 0

            for data in members.values():
                table = segment_bytes(data, ENTRY_TABLE_ADDRESS)
                code = segment_bytes(data, 0x29000)

                if table is None or code is None:
                    continue

                halfwords = struct.unpack("<%dH" % (len(table) // 2), table)
                image_inside = 0

                for index in range(0, len(halfwords) - 1, 2):
                    if halfwords[index + 1] != 0x0E00:
                        continue

                    total += 1
                    relative = base + halfwords[index] * scale - 0x29000

                    if 0 <= relative < len(code):
                        inside += 1
                        image_inside += 1

                if image_inside:
                    images_with_hits += 1

            print(
                f"  base=0x{base:05x} scale={scale}: "
                f"{inside}/{total} entries in code across {images_with_hits} images"
            )


def report_ima_anchors(members):
    print("== IMA table address operands in aewav.dsp code")
    data = members["aewav.dsp"]
    table = segment_bytes(data, 0x2A000)
    code = segment_bytes(data, 0x29000)

    if table is None or code is None:
        raise ValueError("aewav.dsp is missing its expected code or data section")

    step_start = table.find(struct.pack("<10i", 7, 8, 9, 10, 11, 12, 13, 14, 16, 17))

    if step_start < 0:
        raise ValueError("IMA step-table prefix was not found in aewav.dsp data")

    halfwords = struct.unpack("<%dH" % (len(code) // 2), code[: len(code) // 2 * 2])

    for label, data_offset in (
        ("step table", step_start),
        ("index table 1", 0x568 - 0x400),
        ("index-table second repeat", 0x588 - 0x400),
    ):
        address = 0x2A000 + data_offset
        operand = ((address - ENTRY_TABLE_ADDRESS) // 2) & 0xFFFF
        positions = [i * 2 for i, h in enumerate(halfwords) if h == operand]
        print(f"  {label}: DSP {address:#x} -> operand {operand:04x} at code offsets {[hex(p) for p in positions]}")


def report_data_pointer_pairs(members):
    """Count halfword pairs whose second word maps into a DSP data section."""
    print("== Candidate opcode/address halfword pairs (mapping hypothesis)")

    for name, data in sorted(members.items()):
        sections = read_segments(data)
        code_sections = [
            (offset, size, address)
            for offset, size, address in sections
            if address in CODE_ADDRESSES and size > 0x100
        ]
        data_ranges = [
            (address, address + size)
            for _, size, address in sections
            if size and address not in CODE_ADDRESSES and address != ENTRY_TABLE_ADDRESS
        ]

        if not code_sections or not data_ranges:
            continue

        pairs = []
        for file_offset, size, _ in code_sections:
            code = data[file_offset : file_offset + size]
            halfwords = struct.unpack(
                "<%dH" % (len(code) // 2),
                code[: len(code) // 2 * 2],
            )

            for index in range(1, len(halfwords)):
                operand = halfwords[index]
                target = ENTRY_TABLE_ADDRESS + operand * 2
                if any(start <= target < end for start, end in data_ranges):
                    pairs.append((index * 2 - 2, halfwords[index - 1], operand, target))

        if not pairs:
            continue

        opcode_counts = collections.Counter(opcode for _, opcode, _, _ in pairs)
        summary = ", ".join(
            f"{opcode:04x}x{count}"
            for opcode, count in opcode_counts.most_common(6)
        )
        print(f"  {name}: {len(pairs)} pairs; preceding halfwords: {summary}")

        if name == "aewav.dsp":
            for offset, opcode, operand, target in pairs:
                print(
                    f"    code+0x{offset:x}: {opcode:04x} {operand:04x} "
                    f"-> candidate data address 0x{target:x}"
                )


def candidate_data_target(segments, halfword):
    target = ENTRY_TABLE_ADDRESS + halfword * 2
    matches = []

    for _, size, address in segments:
        if address in CODE_ADDRESSES or address == ENTRY_TABLE_ADDRESS:
            continue

        if address <= target < address + size:
            matches.append((address, target - address, target))

    if len(matches) == 1:
        return matches[0]

    return None


def data_tail_at_address(members, name, segment_address, target_address):
    for file_offset, segment_size, address in read_segments(members[name]):
        if address != segment_address:
            continue

        relative = target_address - address

        if relative < 0 or relative >= segment_size:
            return None

        return members[name][file_offset + relative:file_offset + segment_size]

    return None


def report_correlated_data_halfwords(members):
    """Report aligned halfwords mapping into matching data-section offsets."""
    print("== Correlated halfwords near shared code blocks (instruction boundaries unknown)")
    code_images = {}
    segment_tables = {}

    for name, data in members.items():
        segments = read_segments(data)
        segment_tables[name] = segments

        for file_offset, size, address in segments:
            if address not in CODE_ADDRESSES or size <= BLOCK_MINIMUM:
                continue

            code_images[(name, address)] = data[file_offset : file_offset + size]

    candidates = set()

    for first, second in itertools.combinations(code_images, 2):
        first_name, first_base = first
        second_name, second_base = second

        if first_base != second_base:
            continue

        first_code = code_images[first]
        second_code = code_images[second]
        first_halfwords = struct.unpack(
            "<%dH" % (len(first_code) // 2), first_code[: len(first_code) // 2 * 2]
        )
        second_halfwords = struct.unpack(
            "<%dH" % (len(second_code) // 2), second_code[: len(second_code) // 2 * 2]
        )

        for _, _, first_start, second_start, block_size in common_blocks(
            {first_name: first_code, second_name: second_code}
        ):
            shift = second_start - first_start

            first_pc = (first_start + 1) & ~1
            block_end = first_start + block_size

            while first_pc + 8 <= block_end:
                second_pc = first_pc + shift
                first_index = first_pc // 2
                second_index = second_pc // 2

                if first_pc >= first_start + 4 and (
                    first_halfwords[first_index - 2:first_index]
                    == second_halfwords[second_index - 2:second_index]
                    and first_halfwords[first_index + 2:first_index + 4]
                    == second_halfwords[second_index + 2:second_index + 4]
                ):
                    opcode = first_halfwords[first_index]
                    first_operand = first_halfwords[first_index + 1]
                    second_operand = second_halfwords[second_index + 1]

                    if opcode == second_halfwords[second_index] and first_operand != second_operand:
                        first_target = candidate_data_target(
                            segment_tables[first_name], first_operand
                        )
                        second_target = candidate_data_target(
                            segment_tables[second_name], second_operand
                        )

                        if first_target is not None and second_target is not None:
                            first_segment, first_relative, first_address = first_target
                            second_segment, second_relative, second_address = second_target

                            if first_relative == second_relative:
                                first_data = data_tail_at_address(
                                    members,
                                    first_name,
                                    first_segment,
                                    first_address,
                                )
                                second_data = data_tail_at_address(
                                    members,
                                    second_name,
                                    second_segment,
                                    second_address,
                                )

                                if first_data is not None and second_data is not None:
                                    comparable_size = min(len(first_data), len(second_data))
                                    matching_size = 0

                                    while (
                                        matching_size < comparable_size
                                        and first_data[matching_size] == second_data[matching_size]
                                    ):
                                        matching_size += 1

                                    if matching_size >= 16:
                                        candidates.add((
                                            first_name,
                                            second_name,
                                            first_base,
                                            first_pc,
                                            second_pc,
                                            opcode,
                                            first_operand,
                                            second_operand,
                                            first_segment,
                                            second_segment,
                                            first_relative,
                                            first_address,
                                            second_address,
                                            matching_size,
                                        ))

                first_pc += 2

    print(
        "  candidates with matching surrounding halfwords and data-section offset: "
        f"{len(candidates)}"
    )

    for candidate in sorted(candidates):
        (
            first_name,
            second_name,
            code_base,
            first_pc,
            second_pc,
            opcode,
            first_operand,
            second_operand,
            first_segment,
            second_segment,
            relative,
            first_address,
            second_address,
            matching_size,
        ) = candidate
        print(
            f"  {first_name}:{code_base + first_pc:#x} / "
            f"{second_name}:{code_base + second_pc:#x}: "
            f"{opcode:04x} {first_operand:04x}/{second_operand:04x} -> "
            f"{first_address:#x}/{second_address:#x}; "
            f"data segments {first_segment:#x}/{second_segment:#x} "
            f"+{relative:#x}; matching data prefix {matching_size:#x} bytes; "
            "instruction boundaries remain unknown"
        )


def report_ima_constants(members):
    print("== Constants near the IMA table operands in aewav.dsp code")
    code = segment_bytes(members["aewav.dsp"], 0x29000)
    halfwords = struct.unpack("<%dH" % (len(code) // 2), code[: len(code) // 2 * 2])

    for label, value in (
        ("0x8000 (candidate signed-16 lower bound)", 0x8000),
        ("0x7fff (candidate signed-16 upper bound)", 0x7FFF),
        ("0x0058 (candidate maximum index 88)", 0x58),
        ("0x0059 (candidate table count 89)", 0x59),
        ("0x000f (candidate nibble mask)", 0x0F),
    ):
        positions = [hex(i * 2) for i, h in enumerate(halfwords) if h == value]
        print(f"  {label}: {positions}")


def report_operand_diversity(code):
    print("== Halfword following frequent f8xx..fexx values (operand-likeness)")
    sequences = [struct.unpack("<%dH" % (len(b) // 2), b[: len(b) // 2 * 2]) for b in code.values()]
    frequency = collections.Counter(h for sequence in sequences for h in sequence)
    frequent = {value for value, _ in frequency.most_common(128)}
    overall = sum(frequency[v] for v in frequent) / sum(frequency.values())
    print(f"  top-128 halfwords cover {100 * overall:.0f}% of all halfwords")

    for opcode in (0xFB70, 0xFB71, 0xFB7F, 0xFC48, 0xFCD8, 0xFCB0, 0xFE10, 0xFE19, 0xDE9B):
        following = collections.Counter()

        for sequence in sequences:
            for index in range(len(sequence) - 1):
                if sequence[index] == opcode:
                    following[sequence[index + 1]] += 1

        total = sum(following.values())
        inside = sum(count for value, count in following.items() if value in frequent)
        print(f"  {opcode:04x}: n={total}, distinct next={len(following)}, next in top-128: {100 * inside / total:.0f}%")


def report_address_operands(code):
    """Walk each common block's diagonal outward and collect address-like operands."""
    print("== Halfword before address-like operands (delta * 2 equals image shift)")
    blocks = common_blocks(code)

    halfwords = {
        name: struct.unpack("<%dH" % (len(blob) // 2), blob[: len(blob) // 2 * 2])
        for name, blob in code.items()
    }
    before = collections.Counter()
    examples = collections.defaultdict(list)
    seen = set()
    relocated_operand_count = 0

    for first, second, i, j, length in blocks:
        shift = j - i

        if shift % 2 or i % 2:
            continue

        a, b = halfwords[first], halfwords[second]

        for direction in (1, -1):
            position = (i + length + 1) // 2 if direction == 1 else i // 2 - 1
            differences = []

            for step in range(400):
                index_a = position + direction * step
                index_b = index_a + shift // 2

                if index_a < 1 or index_b < 1 or index_a >= len(a) - 1 or index_b >= len(b) - 1:
                    break

                differs = a[index_a] != b[index_b]
                differences.append(differs)

                if len(differences) >= 8 and sum(differences[-8:]) >= 6:
                    break

                key = (first, second, index_a, shift)

                if differs and key not in seen:
                    seen.add(key)
                    delta = signed16((b[index_b] - a[index_a]) & 0xFFFF)

                    if delta * 2 == shift:
                        relocated_operand_count += 1
                        opcode = a[index_a - 1]
                        if opcode == b[index_b - 1]:
                            before[opcode] += 1
                            examples[opcode].append((
                                first,
                                second,
                                index_a * 2,
                                index_b * 2,
                                opcode,
                                a[index_a],
                                b[index_b],
                                shift,
                            ))

    print(
        f"  {relocated_operand_count} relocated halfwords; "
        f"{sum(before.values())} have the same preceding halfword "
        f"({len(before)} candidates)"
    )
    print("  top:", ", ".join(f"{value:04x} x{count}" for value, count in before.most_common(8)))

    for opcode, count in before.most_common(8):
        print(f"  candidate {opcode:04x}: {count} matching relocations; examples:")
        for first, second, offset_a, offset_b, _, operand_a, operand_b, shift in examples[opcode][:3]:
            print(
                f"    {first}+0x{offset_a - 2:x} [{opcode:04x} {operand_a:04x}] / "
                f"{second}+0x{offset_b - 2:x} [{opcode:04x} {operand_b:04x}], "
                f"code-shift={shift:+#x}, "
                f"operand-delta={signed16((operand_b - operand_a) & 0xffff):+#x}"
            )


def report_operand_family(members):
    """List halfwords that tend to follow an in-range unit address (address first, opcode half second)."""
    print("== Halfwords preceded by an in-range unit address")
    total = collections.Counter()
    in_code = collections.Counter()
    in_any = collections.Counter()

    for name, data in members.items():
        segments = read_segments(data)
        ranges = [((a - 0x20000) // 2, (a - 0x20000) // 2 + s // 2) for _, s, a in segments]

        for offset, size, address in segments:
            if address not in (0x29000, 0x34200):
                continue

            halfwords = struct.unpack("<%dH" % (size // 2), data[offset : offset + size // 2 * 2])
            code_range = ((address - 0x20000) // 2, (address - 0x20000) // 2 + size // 2)

            for index in range(1, len(halfwords)):
                value, previous = halfwords[index], halfwords[index - 1]
                total[value] += 1

                if any(low <= previous < high for low, high in ranges):
                    in_any[value] += 1

                if code_range[0] <= previous < code_range[1]:
                    in_code[value] += 1

    rows = [(value, total[value], in_any[value] / total[value], in_code[value] / total[value]) for value in total if total[value] >= 12]
    rows.sort(key=lambda row: -row[3])
    print("  by share preceded by a code-range address:")
    for value, count, any_share, code_share in rows[:12]:
        print(f"    {value:04x} n={count} any={any_share:.2f} code={code_share:.2f}")

    rows.sort(key=lambda row: -(row[2] - row[3]))
    print("  by share preceded by a data-range address (not code):")
    for value, count, any_share, code_share in rows[:8]:
        print(f"    {value:04x} n={count} any={any_share:.2f} code={code_share:.2f}")


def report_unlisted_tails(members):
    """Report file bytes after the last header segment, rounded up to 0x200."""
    print("== File bytes after the last header segment")

    for name, data in members.items():
        segments = read_segments(data)
        end = max(offset + size for offset, size, _ in segments)
        start = (end + 0x1FF) // 0x200 * 0x200
        tail = data[start:]
        nonzero = sum(1 for value in tail if value)
        print(f"  {name:12s} size {len(data):#8x} segments end {end:#8x} tail {len(tail):#8x} nonzero {nonzero:#8x}")


def overlay_pages(data):
    """Return (file_offset, size, tag) entries of the second header table (header 0x100..0x3ff)."""
    words = struct.unpack("<256I", data[:0x400])
    pages = []

    for index in range(64, 254):
        offset, size, tag = words[index], words[index + 1], words[index + 2]

        if offset and size and (tag >> 24) == 0x40 and (tag & 0xFFFF) == 0:
            pages.append((offset, size, tag >> 16))

    return pages


def report_overlay_pages(members):
    """Per page: size and the most common halfwords, to separate code pages from data pages."""
    print("== Second header table pages (offset, size, tag)")

    for name, data in members.items():
        for offset, size, tag in overlay_pages(data):
            halfwords = struct.unpack("<%dH" % (size // 2), data[offset : offset + size // 2 * 2])
            counter = collections.Counter(halfwords)
            top = " ".join(f"{value:04x}" for value, _ in counter.most_common(3))
            zero_share = 100 * counter[0] / len(halfwords)
            print(f"  {name:12s} tag {tag:04x} offset {offset:#7x} size {size:#6x} zero {zero_share:5.1f}% top {top}")


def report_shared_block(members):
    """Count `[addr][0003]` pairs that address the shared MIPS/DSP block.

    The block 0x9fc09f80..0x9fc09fc0 appears to the DSP as halved unit
    addresses 0x4fc0..0x4fdf (see docs/findings-dsp-members.md).
    """
    print("\nShared-block cells (unit 0x4fc0..0x4fdf) in `[addr][0003]` pairs")
    total_pairs = 0
    block_pairs = 0
    cells = collections.Counter()
    for name, data in sorted(members.items()):
        for offset, size, address in read_segments(data):
            if address != 0x29000:
                continue
            halfwords = struct.unpack("<%dH" % (size // 2), data[offset:offset + size // 2 * 2])
            for index in range(len(halfwords) - 1):
                if halfwords[index + 1] != 3:
                    continue

                total_pairs += 1
                if 0x4FC0 <= halfwords[index] < 0x4FE0:
                    block_pairs += 1
                    cells[halfwords[index]] += 1
    print("  pairs %d, in block %d" % (total_pairs, block_pairs))
    print("  top cells: " + " ".join("%04x:%d" % item for item in cells.most_common(8)))


if __name__ == "__main__":
    directory = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_DIRECTORY
    members = load_members(directory)
    code = code_segments(members)
    report_position_entropy(code)
    report_slot_parity(members)
    report_blocks(code)
    report_entry_table(members)
    report_entry_target_alignment(members)
    report_entry_prefixes(members)
    report_entry_address_scale_candidates(members)
    report_ima_anchors(members)
    report_data_pointer_pairs(members)
    report_correlated_data_halfwords(members)
    report_ima_constants(members)
    report_operand_diversity(code)
    report_address_operands(code)
    report_operand_family(members)
    report_unlisted_tails(members)
    report_overlay_pages(members)
    report_shared_block(members)

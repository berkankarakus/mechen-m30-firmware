#!/usr/bin/env python3
"""Compare the four resident-pointer targets in hash-pinned usound.ap variants."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "emu"))
from usound_ap_corpus_probe import verify as verify_corpus  # noqa: E402


TARGETS = {
    "2022-09-14": 0x48594868,
    "2024-02-28": 0x48594910,
    "2024-04-24": 0x48594898,
    "2025-06-26": 0x48594898,
}
EXPECTED_NORMALIZED_SHA256 = (
    "2fc78744ad19890b3a00bd44cc421eea31c648d81ff56ac381f37cf62d886c6a"
)


def normalized_body(text: str, entry: int) -> str:
    if "/* WARNING:" not in text:
        raise ValueError("Ghidra did not emit the expected decompiled function")
    body = text.split("/* WARNING:", 1)[1]
    return re.sub(
        r"4859[0-9a-f]{4}",
        lambda match: f"REL_{int(match.group(), 16) - entry:+04x}",
        body,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("extracted_root", type=Path)
    parser.add_argument(
        "--ghidra",
        type=Path,
        default=Path("/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless"),
    )
    args = parser.parse_args()
    verify_corpus(args.extracted_root)
    if not args.ghidra.is_file():
        raise SystemExit(f"missing Ghidra headless executable: {args.ghidra}")

    digests: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="m30-usound-pointer-") as temp_name:
        temp = Path(temp_name)
        home = temp / "home"
        home.mkdir()
        for date, entry in TARGETS.items():
            project = temp / f"project-{date}"
            project.mkdir()
            output = temp / f"{date}.c"
            wrapper_output = temp / f"{date}-resident.c"
            ap = args.extracted_root / date / "fw" / "usound.ap"
            command = [
                str(args.ghidra), str(project), f"m30usound{date.replace('-', '')}",
                "-import", str(ap), "-loader", "BinaryLoader",
                "-processor", "MIPS:LE:32:default", "-noanalysis",
                "-scriptPath", str(ROOT / "tools" / "ghidra"),
                "-postScript", "LoadAP.java", str(ap),
                "-postScript", "DumpAt.java", f"0x{entry:08x}", str(output),
                "containing",
                "-postScript", "DumpAt.java", "0xbfc16548", str(wrapper_output),
                "containing",
                "-postScript", "DumpRefsTo.java", "0xbfc1658c",
            ]
            env = {
                **os.environ,
                "JAVA_HOME_OVERRIDE": "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home",
                "GHIDRA_JAVA_OPTIONS": f"-Duser.home={home}",
            }
            result = subprocess.run(
                command, text=True, capture_output=True, timeout=120, env=env
            )
            marker = f"DumpAt: {entry:08x} -> FUN_{entry:08x}"
            if result.returncode or marker not in result.stdout or not output.is_file():
                raise SystemExit(
                    f"Ghidra failed for {date}: {result.returncode}\n"
                    f"{result.stdout[-3000:]}\n{result.stderr[-1000:]}"
                )
            reference = (
                "REF target=bfc1658c from=bfc16572 type=READ "
                "function=FUN_bfc16548"
            )
            if (
                reference not in result.stdout
                or not wrapper_output.is_file()
            ):
                refs = "\n".join(
                    line for line in result.stdout.splitlines()
                    if "REF " in line or "DumpAt:" in line
                )
                raise SystemExit(f"resident pointer xref missing for {date}:\n{refs}")
            wrapper = wrapper_output.read_text()
            if not re.search(
                r"iVar2 = \(\*\w+\)\([^;]*param_1,0,0x19\);\s*"
                r"if \(iVar2 == 0\) \{\s*\(\*\w*bfc1658c\)\(param_1\);",
                wrapper,
            ):
                raise SystemExit(f"conditional resident callback changed for {date}")
            body = normalized_body(output.read_text(), entry)
            digests[date] = hashlib.sha256(body.encode()).hexdigest()

    if set(digests.values()) != {EXPECTED_NORMALIZED_SHA256}:
        raise SystemExit(f"resident handler decompilation differs: {digests}")
    print(
        "USOUND RESIDENT POINTER PASS variants=4 wrapper=0xbfc16548 "
        "service-return-0-calls-resident-cell=0xbfc1658c "
        "handler=event-switch-0x82,0x84,0x90,0x91,0xb0,0xb1,0xc0,0xc1 "
        f"normalized-sha256={EXPECTED_NORMALIZED_SHA256}"
    )


if __name__ == "__main__":
    main()

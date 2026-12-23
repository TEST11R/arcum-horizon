"""Validate Cargo's current release outputs before emitting any unsigned receipt."""
import hashlib
import json
import os
from pathlib import Path
import sys


def main():
    messages, output, target, work, source, *names = sys.argv[1:]
    release = Path(output).resolve(strict=True)
    machine, arch = {"x86_64": (62, "x86_64"), "aarch64": (183, "aarch64")}[target.split("-")[0]]
    artifacts = {}
    finished = False
    with open(messages, encoding="utf-8") as events:
        for line in events:
            event = json.loads(line)
            if event.get("reason") == "build-finished":
                finished = event.get("success") is True
            if event.get("reason") != "compiler-artifact":
                continue
            tool = event.get("target", {})
            name = tool.get("name")
            if name not in names or tool.get("kind") != ["bin"]:
                continue
            if name in artifacts or not event.get("executable"):
                raise ValueError(f"missing or ambiguous executable for {name}")
            artifacts[name] = Path(event["executable"])
    if not finished or set(artifacts) != set(names) or len(names) != len(set(names)):
        raise ValueError("incomplete Cargo release artifacts")
    markers = [x.encode() + b"/" for x in (work, source)]
    receipts = []
    for name in names:
        artifact = artifacts[name]
        expected = release / name
        if (not artifact.is_absolute() or artifact.resolve(strict=True) != expected
                or artifact.is_symlink() or expected.is_symlink()
                or not expected.is_file() or not os.access(expected, os.X_OK)):
            raise ValueError(f"unexpected executable path for {name}")
        body = expected.read_bytes()
        if (len(body) < 64 or body[:6] != b"\x7fELF\x02\x01"
                or int.from_bytes(body[18:20], "little") != machine):
            raise ValueError(f"unexpected native ELF architecture for {name}")
        if any(marker in body for marker in markers):
            raise ValueError(f"Unmapped source path in {name}")
        receipts.append(f"LOCAL-RELEASE-BINARY {name} {hashlib.sha256(body).hexdigest()}")
    print(f"HZ-RELEASE-NATIVE-TARGET {target} ELF64 {arch}")
    print(*receipts, sep="\n")
    print("HZ-RELEASE-SOURCE-PATHS-REMAPPED")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f"release artifact refused: {error}")

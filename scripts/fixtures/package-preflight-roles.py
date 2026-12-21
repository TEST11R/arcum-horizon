#!/usr/bin/env python3
"""Exercise package-only role separation with inert disposable bytes."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

runner = sys.argv[1]
roles = [("SSDB_BIN", "SSDB_PACKAGE_SHA256"), ("AUTH_PACKAGE_BIN", "AUTH_PACKAGE_SHA256"),
         ("SENTINEL_PACKAGE_BIN", "SENTINEL_PACKAGE_SHA256")]
with tempfile.TemporaryDirectory(prefix="horizon-role-proof-") as work:
    source = []
    for rank in range(len(roles)):
        path = Path(work) / f"fixture-role-{rank}"
        payload = f"inert-fixture-{rank}".encode()
        path.write_bytes(payload)
        path.chmod(0o700)
        source.append((str(path), hashlib.sha256(payload).hexdigest()))

    def invoke(mapping, override=None, omitted=None, mode="--package-preflight-only"):
        env = {"PATH": os.environ["PATH"]}
        for (path_key, digest_key), (path, digest) in zip(roles, mapping):
            env[path_key], env[digest_key] = path, digest
        if override is not None:
            env["AUTH_PACKAGE_SHA256"] = override
        if omitted is not None:
            env.pop(omitted)
        return subprocess.run(["sh", runner, mode], env=env,
                              capture_output=True, text=True, timeout=15)

    passed = invoke(source)
    assert passed.returncode == 0, passed
    assert "SIGNATURE AND SERVICE NOT CHECKED" in passed.stdout
    for mapping, message in [
        ([source[0], source[0], source[2]], "SSDB and Auth"),
        ([source[0], source[1], source[0]], "SSDB and Sentinel"),
        ([source[0], source[1], source[1]], "Auth and Sentinel"),
    ]:
        duplicate = invoke(mapping)
        assert duplicate.returncode == 2 and duplicate.stdout == "", duplicate
        assert duplicate.stderr == f"{message} must be distinct package bytes; no fixture started\n"
    wrong = invoke(source, "01" * 32)
    assert wrong.returncode == 2 and wrong.stdout == "" and "SHA-256 mismatch" in wrong.stderr, wrong
    for role, keys in zip(("SSDB", "Auth", "Sentinel"), roles):
        for key in keys:
            orphan = invoke(source, omitted=key, mode="--offline-only")
            assert orphan.returncode == 2 and orphan.stdout == "", orphan
            assert orphan.stderr == f"{role} executable and SHA-256 pin must be provided together; no fixture started\n"
print("PACKAGE-PREFLIGHT-DISTINCT-ROLES-PASS")

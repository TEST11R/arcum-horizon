"""Offline review fixture. Parse only the pinned archive and never extract or import it."""
import ast
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PIN = "773ee0d37940567d4d6dd8a70ebc04f5bf77f3de49d6c88c47930d83e88a3a1f"
# Each executable reference is assigned explicitly. These are review targets,
# not a claim that the referenced behavior is available in the Rust build.
GROUPS = {
    "H04 independent evidence and freshness": "active_probe active_echo authorized_probe horizon_active_probe horizon_probe_evidence horizon_telemetry horizon_probe_hosts",
    "H05 advisory policy and plan validation": "horizon logical_trace registry_preview logic horizon_authority horizon_fabric horizon_pipeline",
    "H06 disabled research and pilot review": "adapter_pilots verify_catalogue",
    "H06 canonical carrier and adapter policy": "adaptation_live adapters sdk_carrier_policy_reference",
    "H09 historical wire reference only": "anp_native app_anp app_client mesh_control mesh_e2e mesh_node regional_data embedded_data",
    "H08 regional enrollment and heartbeat": "regional_control regional_router_connect regional_router_pair embedded_router_connect embedded_router_pair",
    "H03 identity and replay controls": "horizon_nonce local_tls",
    "H02 registry and revisions": "router_registry",
    "H07 worker approval, lease and receipts": "route_worker_agent route_worker_jobs worker_agent runtime",
    "H02 H03 H07 control API and store": "server",
    "H09 scoped session and revocation": "route_sessions",
    "H06 scoped service metadata": "horizon_service_directory service_catalogue service_registry",
    "H05 H09 intent and destination revalidation": "horizon_service_admission horizon_service_intent",
    "H10 app-owned local dispatch": "service_adapters service_runtime",
    "H11 legacy build and package boundary": "__init__ build_site build_router_manager check_boundaries",
    "H11 operator UI regression": "browser_check test_research_browser test_ui test_ui_local",
}
MODULES = {name: target for target, group in GROUPS.items() for name in group.split()}
RULES = {
    "private-key": rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
    "credential-format": rb"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|AKIA[A-Z0-9]{16})",
    "literal-review": rb'''(?i)\b(?:password|secret|token|api_key|private_key)\s*[:=]\s*["'][^"'\r\n]{8,}["']''',
    "license-notice": rb"(?i)SPDX-License-Identifier|permission is hereby granted|all rights reserved|licensed under|copyright",
}


def target(path):
    if "tests" in path.parts:
        return "H01 historical regression reference"
    if path.suffix == ".py":
        return MODULES[path.stem]
    if path.suffix in {".sh", ".bat"}:
        return "H11 retired launcher"
    if path.suffix in {".js", ".css", ".html", ".png"}:
        return "H11 operator UI reference"
    if path.name == "adapters.json":
        return "H06 disabled research"
    return "H01 provenance and documentation"


def inventory(raw):
    if len(raw) != 1247197 or hashlib.sha256(raw).hexdigest() != PIN:
        raise ValueError("owner archive mismatch")
    lines = ["path\tbytes\tsha256\treview target\tstatic findings (line numbers only)\ttop-level Python definitions"]
    seen = set()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if len(entries) != 198 or sum(e.file_size for e in entries) != 2743274:
            raise ValueError("unexpected archive bounds")
        for e in sorted(entries, key=lambda entry: entry.filename):
            p = PurePosixPath(e.filename)
            if (not e.filename.startswith("arcum-horizon-v37/") or str(p) != e.filename
                    or ".." in p.parts or "\\" in e.filename or not e.filename.isprintable()
                    or e.filename.casefold() in seen or stat.S_ISLNK(e.external_attr >> 16)
                    or e.flag_bits & 1 or e.compress_type not in (0, 8)):
                raise ValueError("unexpected archive member")
            seen.add(e.filename.casefold())
            data = archive.read(e)  # Reads to EOF, including ZIP CRC validation.
            if len(data) != e.file_size:
                raise ValueError("short archive member")
            findings = [f"{name}@{data.count(bytes([10]), 0, m.start()) + 1}"
                        for name, pattern in RULES.items() for m in re.finditer(pattern, data)]
            if p.stem.lower() in {"license", "copying", "notice"}:
                findings.append("license-file")
            symbols = []
            if p.suffix == ".py":
                symbols = [node.name for node in ast.parse(data).body
                           if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            lines.append("\t".join([str(p.relative_to("arcum-horizon-v37")), str(len(data)),
                        hashlib.sha256(data).hexdigest(), target(p), ",".join(findings) or "-", ",".join(symbols) or "-"]))
    return "\n".join(lines) + "\n"


CATALOGUE_MEMBER = "arcum-horizon-v37/arcum-workers-v9/research/adapters.json"
SCREENING_FIELDS = ("name", "repo", "url", "license", "safety", "methods", "status")


def research_rows(source, flag, expected):
    if source.get("schema") != "arcum-research-adapters/1" or source.get(flag) is not expected:
        raise ValueError("research envelope must be non-executable")
    entries = source.get("entries")
    if not isinstance(entries, list) or len(entries) != 66:
        raise ValueError("research catalogue must have 66 entries")
    rows = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("research entry must be an object")
        key = entry.get("id")
        if (not isinstance(key, str) or not re.fullmatch(r"R[0-9]{2}", key)
                or key in rows or entry.get("enabled") is not False
                or entry.get("verified") is not False):
            raise ValueError("duplicate, malformed, enabled or verified research entry")
        if any(not isinstance(entry.get(field), str) for field in SCREENING_FIELDS):
            raise ValueError("missing research screening field")
        if entry.get("status") != "reference-only":
            raise ValueError("research entry must remain reference-only")
        rows[key] = entry
    if rows.keys() != {f"R{i:02d}" for i in range(1, 67)}:
        raise ValueError("research IDs drifted")
    return rows


def compare_research(archived, canonical):
    left = research_rows(archived, "screeningOnly", True)
    right = research_rows(canonical, "defaultExecutable", False)
    if any(left[key][field] != right[key][field] for key in left for field in SCREENING_FIELDS):
        raise ValueError("research screening fields drifted")
    return sum(left[key].get("group") != right[key].get("group") for key in left)


def verify_research(raw, canonical):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        archived = json.loads(archive.read(CATALOGUE_MEMBER))
    groups = compare_research(archived, canonical)
    for change in ({"enabled": True}, {"verified": True}, {"id": "R02"},
                   {"repo": "different"}, {"status": "operational"}):
        edited = {**canonical, "entries": [{**canonical["entries"][0], **change}, *canonical["entries"][1:]]}
        try:
            compare_research(archived, edited)
        except ValueError:
            pass
        else:
            raise ValueError("invalid research change accepted")
    return groups


if __name__ == "__main__":
    raw = (ROOT / "arcum-horizon-v37-source.zip").read_bytes()
    report = inventory(raw)
    if sys.argv[1:] == ["--print"]:
        sys.stdout.write(report)
    elif sys.argv[1:]:
        raise SystemExit("usage: v37_inventory.py [--print]")
    elif report.encode() != (ROOT / "docs/v37-inventory.tsv").read_bytes():
        raise SystemExit("inventory drift")
    else:
        for altered in (raw[:-1], bytes([raw[0] ^ 1]) + raw[1:]):
            try:
                inventory(altered)
            except ValueError as error:
                if str(error) != "owner archive mismatch":
                    raise
            else:
                raise SystemExit("altered archive accepted")
        canonical = json.loads((ROOT / "catalogues/research/upstream-catalogue.json").read_bytes())
        groups = verify_research(raw, canonical)
        print("V37-INVENTORY-PASS (static only, two archive mismatch checks)")
        print(f"V37-RESEARCH-PARITY-PASS (66 disabled reference-only entries; {groups} label differences; five refusals)")

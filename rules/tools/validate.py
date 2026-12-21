#!/usr/bin/env python3
"""Lint Sigma-subset rules (docs/CONTRACTS.md section 4) and compile YARA rules if yara-python is present."""
import glob, re, sys, os
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEVELS = {"informational", "low", "medium", "high", "critical"}
CATS = {"process_creation", "file_event", "network_connection", "dns_query", "registry_set", "script", "browser"}
MODS = {"contains", "startswith", "endswith", "re", "all", "cased", "exists", "gt", "lt"}
ACTIONS = {"kill_process", "quarantine_file", "block_network"}
errors = 0

def err(f, m):
    global errors
    errors += 1
    print(f"ERROR {os.path.relpath(f, ROOT)}: {m}")

ids = {}
for f in sorted(glob.glob(os.path.join(ROOT, "sigma", "**", "*.yml"), recursive=True)):
    d = yaml.safe_load(open(f))
    for k in ("title", "id", "level", "logsource", "detection"):
        if k not in d:
            err(f, f"missing {k}")
    if d.get("level") not in LEVELS: err(f, "bad level")
    if d["id"] in ids: err(f, f"duplicate id with {ids[d['id']]}")
    ids[d["id"]] = f
    if d["logsource"].get("category") not in CATS: err(f, "bad logsource.category")
    if not any(t.startswith("attack.t") for t in d.get("tags", [])): err(f, "no attack.tXXXX tag")
    det = dict(d["detection"]); cond = det.pop("condition", None)
    if not cond: err(f, "no condition"); continue
    names = set(det)
    for n, sel in det.items():
        if not isinstance(sel, dict): err(f, f"selection {n} must be a map"); continue
        for key in sel:
            for m in key.split("|")[1:]:
                if m not in MODS: err(f, f"unknown modifier {m} in {n}")
    toks = re.findall(r"[A-Za-z_][A-Za-z0-9_*]*", cond)
    for t in toks:
        if t in ("and", "or", "not", "of", "them", "all", "1"): continue
        if "*" in t:
            if not any(re.fullmatch(t.replace("*", ".*"), n) for n in names): err(f, f"pattern {t} matches nothing")
        elif t not in names: err(f, f"condition references unknown selection {t}")
    r = d.get("response")
    if r and r.get("action") not in ACTIONS: err(f, "bad response.action")

try:
    import yara
    for f in sorted(glob.glob(os.path.join(ROOT, "yara", "*.yar"))):
        try: yara.compile(f)
        except Exception as e: err(f, str(e))
except ImportError:
    print("note: yara-python not installed, skipping YARA compile")

print(f"{len(ids)} sigma rules checked, {errors} error(s)")
sys.exit(1 if errors else 0)

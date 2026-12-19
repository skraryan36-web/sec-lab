import hashlib, json, pathlib, sys

bundle = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "reports/artex/20261219T205219Z")
manifest_path = bundle / "SHA256SUMS.manifest.json"
if not manifest_path.exists():
    print("[FAIL] SHA256SUMS.manifest.json not found")
    sys.exit(1)

manifest = json.loads(manifest_path.read_text())
files = manifest.get("files", {})
ok = True

for name, expected in files.items():
    p = bundle / name
    if not p.exists():
        print(f"[MISSING] {name}")
        ok = False
        continue
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest()
    if actual != expected:
        print(f"[MISMATCH] {name}")
        ok = False
    else:
        print(f"[OK] {name}")

if not ok:
    sys.exit(2)
print("[ARTEX-VERIFY] Bundle integrity verified successfully.")

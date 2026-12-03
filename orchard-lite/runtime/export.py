"""Return finite Action outputs after verifying the private publication."""
from hashlib import sha256
import json
from pathlib import Path
import sys

folder=Path(sys.argv[1]);report=folder/"result.json";artifact=folder/"artifact/bundle.json"
try:
    row=json.loads(report.read_bytes())
    route=row["route"];h=row.get("bundle_sha256")
    if route not in {"BLOCK","WARN","STRUCTURE_CHECKS_PASSED"}:raise ValueError("ROUTE")
    if bool(h)!=artifact.is_file() or (h and (route!="STRUCTURE_CHECKS_PASSED" or sha256(artifact.read_bytes()).hexdigest()!=h)):
        raise ValueError("PUBLICATION")
except Exception:
    if artifact.is_file() and not artifact.is_symlink():artifact.unlink()
    route="BLOCK";h=None
    report.write_text(json.dumps({"route":route,"message":None,"codes":["PUBLICATION_INTEGRITY"],"bundle_sha256":None,"document_count":0})+"\n")
fields={"route":route,"result_path":str(report),"bundle_path":str(artifact) if h else "","bundle_sha256":h or ""}
if any("\n" in v or "\r" in v for v in fields.values()):raise SystemExit("OUTPUT_PATH")
with open(sys.argv[2],"a",encoding="utf-8") as f:
    for k,v in fields.items():f.write(f"{k}={v}\n")

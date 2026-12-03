"""Isolated product entry. Only a verified publication may leave its private exchange."""
import json
import os
from pathlib import Path
import socket
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import lite


def safeguards(mode, root, expected):
    keys=sorted(os.environ)
    if set(keys)-{"PATH","LC_CTYPE","__CF_USER_TEXT_ENCODING"}: raise ValueError("ENVIRONMENT")
    proof={"environment_keys":keys,"credential_environment_keys":0,"jailed":False}
    if expected is not None:
        names=sorted(name for _,name in socket.if_nameindex())
        entry="snapshot.zip" if mode=="scan" else "bundle.json"
        if (os.geteuid()==0 or set(names)-{"lo"} or Path("/proc/self/environ").exists()
                or set(os.listdir(root))!={entry}):
            raise ValueError("ISOLATION")
        if lite.digest((root/entry).read_bytes())!=expected: raise ValueError("STAGED_DIGEST")
        proof.update(jailed=True,nonloopback_interfaces=0,input_entries=[entry],workspace_mounted=False,
                     staged_sha256=expected,uid=os.geteuid(),proc_environment_visible=False)
    def guard(event,args):
        if event.startswith(("socket.","subprocess.","os.system","os.exec","os.spawn","os.posix_spawn","ctypes.")):
            raise PermissionError("LITE_OFFLINE")
    sys.addaudithook(guard)
    return proof


def run(mode,root,argument,output,expected=None):
    bundle=output/"artifact"
    try:
        proof=safeguards(mode,root,expected)
        if mode=="scan":
            bundle.mkdir(mode=0o700)
            result=lite.inspect(root,argument,bundle)
            if expected and result.get("capture_sha256") not in (expected,None):
                raise ValueError("CAPTURE_IDENTITY")
        elif mode=="receive":
            result, verified = lite.receive(root, argument)
            if verified is not None:
                result["verified_sha256"] = lite.digest(verified)
                result["verified_documents"] = [
                    {"document_id": doc["document_id"], "sha256": lite.digest(doc["text"].encode("utf-8"))}
                    for doc in json.loads(verified)["documents"]
                ]
        else: raise ValueError("MODE")
        result["isolation"]=proof
        return result
    except Exception:
        # The caller's new exchange is private to this run. No source path is used for cleanup.
        candidate=bundle/"bundle.json"
        if candidate.is_file() and not candidate.is_symlink(): candidate.unlink()
        return lite.hold("INSPECTION_EXCEPTION")


if __name__=="__main__":
    os.umask(0o077)
    mode,root,argument,output,*extra=sys.argv[1:]
    result=run(mode,Path(root),argument,Path(output),extra[0] if extra else None)
    with (Path(output)/"result.json").open("x") as f:json.dump(result,f,ensure_ascii=True,separators=(",",":"))
    print(result["message"] if result["route"]==lite.CLEAR else result["route"])

"""Capture exactly the selected input outside the jail. Only the snapshot is mounted."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from inherited import directory, reader
from lite import digest, verify_artifact


def main(mode, source, argument, stage):
    if mode=="scan":
        data=directory.snapshot(source,argument,reader.LIMITS)
        if not data: raise ValueError("EMPTY_CAPTURE")
        name="snapshot.zip"
    elif mode=="receive":
        data=verify_artifact(source,argument)
        name="bundle.json"
    else: raise ValueError("MODE")
    with (stage/name).open("xb") as f: f.write(data)
    return digest(data)


if __name__=="__main__":
    try:
        print(main(sys.argv[1],Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4])))
    except Exception:
        raise SystemExit(1) from None

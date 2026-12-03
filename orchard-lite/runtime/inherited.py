"""Load the two bundled Orchard reader modules after checking their exact bytes."""
from hashlib import sha256
import importlib.util
from pathlib import Path

BASE = Path(__file__).resolve().parent / "vendor"
PINS = {
    "directory": "5f22103c9830297eddcd3adac7f8a82d9ba7b4e1140e3a83402192df06feff04",
    "r1_snapshot": "6e64cf030fb47f893b5806c16c3a7acbc571e5884e9d0becf2e94383d023a08b",
}


def load(name):
    path = BASE / (name + ".py")
    data = path.read_bytes()
    if sha256(data).hexdigest() != PINS[name]:
        raise RuntimeError("PINNED_SOURCE_MISMATCH")
    spec = importlib.util.spec_from_file_location("orchard_reader_" + name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


directory = load("directory")
reader = load("r1_snapshot")

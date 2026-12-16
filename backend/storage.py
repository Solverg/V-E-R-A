"""Replace a single JSON file only after its full payload has reached disk."""
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False)
    try:
        with temp:
            json.dump(value, temp, ensure_ascii=False, indent=2, allow_nan=False)
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)

"""Loading records from common on-disk layouts.

Two layouts cover most datasets in the wild:

* one JSONL/CSV file per split, in a directory (``train.jsonl``, ``test.jsonl``)
* a single file with a column naming the split

Both are supported. Nested fields are reachable with dotted paths
(``metadata.incident``), which matters because provenance is usually buried in a
metadata blob rather than promoted to a top-level column.
"""

from __future__ import annotations

import csv
import json
import os
from typing import Any, Iterator, List, Sequence

DEFAULT_SPLIT_NAMES = ("train", "val", "validation", "dev", "test")


def dotted(path: str):
    """Build an accessor for a possibly-nested key: ``metadata.incident``."""
    parts = path.split(".")

    def get(record: Any) -> Any:
        cur = record
        for p in parts:
            if cur is None:
                return None
            cur = cur.get(p) if isinstance(cur, dict) else getattr(cur, p, None)
        return cur

    return get


def _read_jsonl(path: str) -> Iterator[dict]:
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def _read_csv(path: str) -> Iterator[dict]:
    with open(path, newline="") as fh:
        yield from csv.DictReader(fh)


def _reader(path: str):
    return _read_csv if path.lower().endswith(".csv") else _read_jsonl


def load_split_dir(
    directory: str,
    split_names: Sequence[str] = DEFAULT_SPLIT_NAMES,
    split_key: str = "split",
    extensions: Sequence[str] = (".jsonl", ".csv"),
) -> List[dict]:
    """Load ``<directory>/<split><ext>`` for each split name that exists.

    Each record gains ``split_key`` naming the file it came from. Existing values
    under that key are overwritten — the filename is the authority here, since
    the point is usually to audit the split as distributed.
    """
    out: List[dict] = []
    for name in split_names:
        for ext in extensions:
            path = os.path.join(directory, f"{name}{ext}")
            if not os.path.exists(path):
                continue
            for rec in _reader(path)(path):
                rec[split_key] = name
                out.append(rec)
            break
    if not out:
        raise FileNotFoundError(
            f"no split files found in {directory!r} "
            f"(looked for {list(split_names)} with {list(extensions)})"
        )
    return out


def load_file(path: str) -> List[dict]:
    """Load a single JSONL or CSV file whose records already name their split."""
    return list(_reader(path)(path))


def load(path: str, **kwargs) -> List[dict]:
    """Load from a directory of split files or a single file."""
    return load_split_dir(path, **kwargs) if os.path.isdir(path) else load_file(path)

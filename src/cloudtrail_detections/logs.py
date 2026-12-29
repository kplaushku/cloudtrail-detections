import gzip
import json
import zlib
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from .events import Event, RecordError

type Report = Callable[[str], None]


def events_in(data: bytes, name: str, report: Report) -> Iterator[Event]:
    try:
        document = json.loads(gzip.decompress(data) if data.startswith(b"\x1f\x8b") else data)
    except (OSError, EOFError, zlib.error, ValueError, RecursionError) as error:
        report(f"{name}: skipped, not valid JSON or gzip: {error}")
        return
    if isinstance(document, dict):
        if "digestS3Object" in document:  # digest file
            return
        document = document.get("Records")
    if not isinstance(document, list):
        report(f"{name}: skipped, it has no list of records, so it is not a CloudTrail log file")
        return
    for number, record in enumerate(document, 1):
        try:
            yield Event.parse(record)
        except RecordError as error:
            report(f"{name}: record {number} skipped, it {error}")


def read(paths: Iterable[Path], report: Report) -> Iterator[Event]:
    for path in paths:
        files = [path]
        if path.is_dir():
            files = sorted(file for file in path.rglob("*") if file.name.endswith((".json", ".json.gz")))
            if not files:
                report(f"{path}: no .json or .json.gz file in this folder")
        for file in files:
            try:
                data = file.read_bytes()
            except OSError as error:
                report(f"{file}: skipped, {error.strerror}")
                continue
            yield from events_in(data, str(file), report)

"""Usage: uv run python scripts/measure.py"""

import gzip
import json
import random
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from cloudtrail_detections.config import Config, load
from cloudtrail_detections.engine import Alert, evaluate
from cloudtrail_detections.events import Event
from cloudtrail_detections.logs import read
from cloudtrail_detections.rules import RULES

ROOT = Path(__file__).parent.parent
ATTACKS = [json.loads(path.read_text()) for path in sorted((ROOT / "tests/data/stratus").glob("*.json"))]
CONFIG: Config = load(ROOT / "detections.example.toml", {rule.id for rule in RULES})
ACCOUNT = "111122223333"
MIDNIGHT = 1_735_430_400  # 29 December 2024


def stop(problem: str) -> None:
    raise SystemExit(problem)


def alerts(events: list[Event]) -> list[Alert]:
    return evaluate(events, RULES, CONFIG, stop)


def moved(record: dict, seconds: float, actor: str, copy: str) -> dict:
    return record | {
        "eventID": f"{copy}-{record['eventID']}",
        "eventTime": datetime.fromtimestamp(MIDNIGHT + int(seconds), UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "recipientAccountId": ACCOUNT,
        "userIdentity": record["userIdentity"] | {"arn": f"arn:aws:iam::{ACCOUNT}:user/{actor}"},
    }


def order(deliveries: int = 1000) -> None:
    rng = random.Random(1)
    records = []
    for copy in range(3):
        for attack in ATTACKS:
            start, actor = rng.randrange(6 * 3600), rng.choice(["alice", "mallory"])
            began = min(Event.parse(record).time for record in attack)
            records += [moved(r, start + Event.parse(r).time - began, actor, str(copy)) for r in attack]
    events = [Event.parse(record) for record in records]
    results, missing, early = set(), 0, 0
    for _ in range(deliveries):
        arrived = events + rng.choices(events, k=len(events) // 10)
        rng.shuffle(arrived)
        at_the_end = alerts(arrived)
        results.add("\n".join(json.dumps(alert.as_dict()) for alert in at_the_end))
        on_time = alerts(arrived[: rng.randrange(len(arrived))])
        early += len(on_time)
        missing += len({alert.id for alert in on_time} - {alert.id for alert in at_the_end})
    print(f"{len(events)} events, {deliveries} random deliveries, each with {len(events) // 10} duplicates")
    print(f"  distinct outputs: {len(results)}, of {len(at_the_end)} alerts")
    print(f"  alerts raised before the late events arrived: {early}, of which later removed or renamed: {missing}")


def throughput(size: int = 200_000, per_file: int = 2_000) -> None:
    rng = random.Random(1)
    background = [r for attack in ATTACKS for r in attack if not contributes(r)]
    records = [r for attack in ATTACKS for r in attack]
    for number in range(size - len(records)):
        records.append(moved(rng.choice(background), rng.uniform(0, 86_400), f"user{rng.randrange(200)}", str(number)))
    rng.shuffle(records)
    with tempfile.TemporaryDirectory() as folder:
        unpacked = 0
        for start in range(0, size, per_file):
            data = json.dumps({"Records": records[start : start + per_file]}).encode()
            unpacked += len(data)
            Path(folder, f"{start:09}.json.gz").write_bytes(gzip.compress(data, compresslevel=6))
        whole, reading = [], []
        for _ in range(3):
            began = time.process_time()
            found = evaluate(read([Path(folder)], stop), RULES, CONFIG, stop)
            whole.append(time.process_time() - began)
            began = time.process_time()
            for _event in read([Path(folder)], stop):
                pass
            reading.append(time.process_time() - began)
    middle = sorted(whole)[1]
    print(f"{size} events in {size // per_file} files, {unpacked / 1e6:.0f} MB unpacked, {len(found)} alerts, one core")
    print(f"  {size / middle:.0f} events per second, median of 3 runs: {', '.join(f'{t:.2f} s' for t in whole)}")
    print(f"  unpacking and parsing takes {sorted(reading)[1] / middle:.0%} of the time")


def contributes(record: dict) -> bool:
    event = Event.parse(record)
    return any(rule.detect.facts(event, CONFIG) for rule in RULES)


if __name__ == "__main__":
    order()
    throughput()

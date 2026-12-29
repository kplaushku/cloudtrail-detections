import argparse
import json
import os
import sys
from pathlib import Path

from . import coverage
from .config import Config, ConfigError, load
from .engine import evaluate
from .logs import read
from .rules import RULES


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m cloudtrail_detections", description="Rules for AWS CloudTrail logs."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="evaluate the rules on log files and print one JSON alert per line")
    run.add_argument(
        "paths", nargs="+", type=Path, metavar="path", help="a .json or .json.gz file, or a folder of them"
    )
    commands.add_parser("rules", help="list the rules")
    cover = commands.add_parser("coverage", help="show as Markdown which recorded attacks the rules detect")
    cover.add_argument("folder", type=Path, help="a folder with one recorded attack in each .json file")
    for command in (run, cover):
        command.add_argument("--config", type=Path, metavar="file", help="allow lists; see detections.example.toml")
    options = parser.parse_args(arguments)

    if options.command == "rules":
        for rule in RULES:
            print(f"{rule.id:39} {rule.severity:9} {rule.technique:10} {rule.title}")
        return 0

    try:
        config = load(options.config, {rule.id for rule in RULES}) if options.config else Config()
    except ConfigError as error:
        parser.error(str(error))
    for rule in RULES:
        if rule.is_off(config):
            print(f"rule {rule.id} is off: {rule.needs} is not set in a file given with --config", file=sys.stderr)

    skipped = []

    def report(problem: str) -> None:
        skipped.append(problem)
        print(problem, file=sys.stderr)

    if options.command == "coverage":
        print(coverage.page(options.folder, config, report))
    else:
        for alert in evaluate(read(options.paths, report), RULES, config, report):
            print(json.dumps(alert.as_dict()))
    return 1 if skipped else 0


if __name__ == "__main__":
    try:
        status = main()
        sys.stdout.flush()
    except BrokenPipeError:  # for example piped into head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        status = 1
    sys.exit(status)

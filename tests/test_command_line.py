import json
import subprocess
import sys
from pathlib import Path

import pytest

from cloudtrail_detections.__main__ import main
from cloudtrail_detections.config import Config, load
from cloudtrail_detections.coverage import MISSED
from cloudtrail_detections.events import Event
from cloudtrail_detections.rules import RULES

from .recordings import RECORDINGS, STRATUS, conclude
from .test_config import EXAMPLE, RULE_IDS

ROOT = Path(__file__).parent.parent
STOP = str(STRATUS / "aws.defense-evasion.cloudtrail-stop.json")
LEAVE = str(STRATUS / "aws.defense-evasion.organizations-leave.json")
SECRETS = str(STRATUS / "aws.credential-access.secretsmanager-retrieve-secrets.json")


def test_run_prints_one_alert_per_line(capsys):
    assert main(["run", STOP, LEAVE]) == 0
    alerts = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [(alert["rule"], alert["severity"]) for alert in alerts] == [
        ("trail-disabled", "high"),
        ("organization-left", "critical"),
    ]
    assert alerts[0]["events"][0]["event_id"] == "10163ed2-2253-469d-a5ee-cbc6651f8934"
    assert alerts[0]["time"] == "2024-07-31T13:06:24Z"
    assert alerts[1]["events"][0]["error"] == "AccessDenied"


def test_run_prints_the_same_bytes_for_files_in_any_order_and_twice(capsys):
    outputs = set()
    for paths in ([STOP, LEAVE, SECRETS], [SECRETS, LEAVE, STOP], [LEAVE, LEAVE, SECRETS, STOP, SECRETS]):
        main(["run", *paths])
        outputs.add(capsys.readouterr().out)
    assert len(outputs) == 1


def test_run_prints_the_alerts_and_returns_1_when_a_file_was_skipped(capsys, tmp_path):
    broken = tmp_path / "broken.json.gz"
    broken.write_bytes(b"\x1f\x8b")
    assert main(["run", str(broken), STOP]) == 1
    output = capsys.readouterr()
    assert len(output.out.splitlines()) == 1
    assert f"{broken}: skipped" in output.err


def test_run_says_which_rule_is_off(capsys):
    main(["run", STOP])
    assert "rule instance-credentials-outside is off: instance_networks is not set" in capsys.readouterr().err
    main(["run", STOP, "--config", str(EXAMPLE)])
    assert capsys.readouterr().err == ""


def test_a_mistake_in_the_configuration_exits_with_2(capsys, tmp_path):
    (tmp_path / "bad.toml").write_text("trusted = []")
    with pytest.raises(SystemExit) as caught:
        main(["run", STOP, "--config", str(tmp_path / "bad.toml")])
    assert caught.value.code == 2
    assert "bad.toml: unknown setting trusted" in capsys.readouterr().err


def test_rules_lists_every_rule(capsys):
    assert main(["rules"]) == 0
    assert [line.split()[0] for line in capsys.readouterr().out.splitlines()] == [rule.id for rule in RULES]


def test_stops_quietly_when_the_reader_does():
    command = [sys.executable, "-m", "cloudtrail_detections", "run", *[str(STRATUS)] * 5, "--config", str(EXAMPLE)]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.stdout.close()
    assert process.stderr.read() == b""
    process.stderr.close()
    process.wait()


def test_the_coverage_page_is_up_to_date(capsys):
    assert main(["coverage", str(STRATUS), "--config", str(EXAMPLE)]) == 0
    committed = (ROOT / "docs" / "coverage.md").read_text()
    assert capsys.readouterr().out == committed, "run the command at the top of docs/coverage.md again"


def test_the_readme_shows_what_the_commands_print(capsys):
    readme = (ROOT / "README.md").read_text()
    main(["run", LEAVE, "--config", str(EXAMPLE)])
    assert json.dumps(json.loads(capsys.readouterr().out), indent=4) in readme
    main(["rules"])
    assert capsys.readouterr().out in readme
    main(["run", str(STRATUS), "--config", str(EXAMPLE)])
    assert f"{len(capsys.readouterr().out.splitlines())} in all" in readme
    assert f"**{len(RECORDINGS) - len(MISSED)} of {len(RECORDINGS)} recorded attacks raise an alert.**" in readme


def test_coverage_of_a_folder_without_recordings_fails(capsys, tmp_path):
    assert main(["coverage", str(tmp_path)]) == 1
    assert "no .json file" in capsys.readouterr().err


def detected(config: Config) -> set[str]:
    return {name for name, records in RECORDINGS.items() if conclude(map(Event.parse, records), RULES, config)}


def test_every_miss_is_explained_and_only_misses_are():
    assert RECORDINGS.keys() - detected(load(EXAMPLE, RULE_IDS)) == MISSED.keys()


def test_one_detection_depends_on_the_configuration():
    lost = detected(load(EXAMPLE, RULE_IDS)) - detected(Config())
    assert lost == {"aws.credential-access.ec2-steal-instance-credentials"}

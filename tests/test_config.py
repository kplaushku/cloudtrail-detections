from ipaddress import ip_network
from pathlib import Path

import pytest

from cloudtrail_detections.config import Config, ConfigError, load
from cloudtrail_detections.policies import account_of, is_internet
from cloudtrail_detections.rules import RULES

RULE_IDS = {rule.id for rule in RULES}
EXAMPLE = Path(__file__).parent.parent / "detections.example.toml"


def test_the_example_file_is_valid():
    assert load(EXAMPLE, RULE_IDS) == Config(
        trusted_accounts=frozenset({"111122223333"}),
        instance_networks=(ip_network("203.0.113.0/24"),),
        exempt={
            "admin-rights-granted": frozenset({"arn:aws:iam::111122223333:role/break-glass"}),
            "secrets-read-in-bulk": frozenset({"arn:aws:iam::111122223333:role/deploy"}),
        },
    )


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("trusted_accounts = [", "Invalid value"),
        ('trusted_acounts = ["111122223333"]', "unknown setting trusted_acounts"),
        ("trusted_accounts = [111122223333]", "strings in quotes"),
        ('trusted_accounts = "111122223333"', "strings in quotes"),
        ('trusted_accounts = ["1111-2222-3333"]', "12 digits"),
        ('instance_networks = ["203.0.113.7/24"]', "has host bits set"),
        ('instance_networks = ["0.0.0.0/0"]', "would switch the rule off"),
        ("exempt = []", "must be a table"),
        ('[exempt]\nroot = ["arn:aws:iam::111122223333:root"]', "there is no rule 'root'"),
        ('[exempt]\nroot-used = ["deploy"]', "not the ARN of an IAM user or role"),
        ('[exempt]\nroot-used = ["arn:aws:sts::111122223333:assumed-role/deploy/run-7"]', "name its role"),
    ],
)
def test_a_mistake_is_explained(tmp_path, content, message):
    path = tmp_path / "detections.toml"
    path.write_text(content)
    with pytest.raises(ConfigError) as caught:
        load(path, RULE_IDS)
    assert str(caught.value).startswith(f"{path}: ")
    assert message in str(caught.value)


def test_a_missing_file_is_explained(tmp_path):
    with pytest.raises(ConfigError, match="No such file"):
        load(tmp_path / "gone.toml", RULE_IDS)


@pytest.mark.parametrize(
    ("cidr", "expected"),
    [
        ("0.0.0.0/0", True),
        ("208.236.235.254/0", True),
        ("0.0.0.0/1", True),
        ("128.0.0.0/1", True),
        ("12.0.0.0/7", True),
        ("10.0.0.0/8", False),
        ("18.0.0.0/8", False),
        ("::/0", True),
        ("2000::/3", True),
        ("2400::/31", True),
        ("fc00::/7", False),
        ("2001:db8::/32", False),
        ("sg-1", False),
    ],
)
def test_where_a_network_becomes_the_internet(cidr, expected):
    assert is_internet(cidr) is expected


@pytest.mark.parametrize(
    ("principal", "account"),
    [
        ("111122223333", "111122223333"),
        ("arn:aws:iam::111122223333:root", "111122223333"),
        ("arn:aws-cn:sts::111122223333:assumed-role/app/x", "111122223333"),
        ("arn:aws:organizations::111122223333:organization/o-1", "111122223333"),
        ("*", None),
        ("AROAEXAMPLEDELETEDROLE", None),
        ("arn:aws:iam::*:role/app", None),
        ("o-1111222233334444", None),
    ],
)
def test_the_account_in_a_principal(principal, account):
    assert account_of(principal) == account

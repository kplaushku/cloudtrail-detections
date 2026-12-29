import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from ipaddress import ip_address
from typing import Any

from .config import Config
from .engine import Finder
from .events import Event, dig, listed, text
from .policies import account_of, controls_iam, is_internet, outsiders

_REFUSED_RESOURCE = re.compile(r"on resource: (\S+)")
_ADMIN_POLICY = re.compile(r"arn:aws[\w-]*:iam::aws:policy/(AdministratorAccess|IAMFullAccess)")
_POLICY_WRITTEN = {
    "iam:CreatePolicy",
    "iam:CreatePolicyVersion",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
}


def attempted(*actions: str) -> Finder:
    """Refused calls count too."""
    wanted = frozenset(actions)
    return lambda event, _: [_request(event)] if event.action in wanted else ()


def succeeded(*actions: str) -> Finder:
    wanted = frozenset(actions)
    return lambda event, _: [_request(event)] if event.action in wanted and not event.error else ()


def root_activity(event: Event, _: Config) -> Iterable[str]:
    by_service = event.identity.get("invokedBy") or event.record.get("eventType") == "AwsServiceEvent"
    return [_request(event)] if event.identity.get("type") == "Root" and not by_service else ()


def login_without_mfa(event: Event, _: Config) -> Iterable[str]:
    """Role sign-ins always log MFAUsed as No, so only users are checked."""
    if event.action != "signin:ConsoleLogin" or event.identity.get("type") not in ("IAMUser", "Root"):
        return ()
    success = dig(event.record, "responseElements", "ConsoleLogin") == "Success"
    with_mfa = dig(event.record, "additionalEventData", "MFAUsed") == "Yes"
    return ["signed in with a password alone"] if success and not with_mfa else ()


def trail_disabled(event: Event, _: Config) -> Iterable[str]:
    match event.action:
        case "cloudtrail:StopLogging" | "cloudtrail:DeleteTrail":
            disabled = True
        case "cloudtrail:PutEventSelectors":
            selectors = listed(event.params.get("eventSelectors")) + listed(event.params.get("advancedEventSelectors"))
            disabled = not any(_logs_changes(selector) for selector in selectors)
        case "cloudtrail:UpdateTrail":
            narrowing = ("isMultiRegionTrail", "includeGlobalServiceEvents")
            disabled = any(event.params.get(setting) is False for setting in narrowing)
        case _:
            return ()
    return [_request(event)] if disabled else ()


def _logs_changes(selector: Any) -> bool:
    fields = listed(dig(selector, "fieldSelectors"))
    if not fields:
        return dig(selector, "includeManagementEvents") is True and dig(selector, "readWriteType") != "ReadOnly"
    allowed = {text(dig(field, "field")): listed(dig(field, "equals")) for field in fields}
    return allowed.get("eventCategory") == ["Management"] and allowed.get("readOnly") != ["true"]


_protection_removed = attempted(
    "guardduty:DeleteDetector",
    "guardduty:DeleteMembers",
    "guardduty:DisassociateFromAdministratorAccount",
    "guardduty:DisassociateMembers",
    "guardduty:StopMonitoringMembers",
    "ec2:DeleteFlowLogs",
    "route53resolver:DeleteResolverQueryLogConfig",
    "route53resolver:DisassociateResolverQueryLogConfig",
    "config:DeleteConfigurationRecorder",
    "config:StopConfigurationRecorder",
    "securityhub:DisableSecurityHub",
    "s3:DeleteAccountPublicAccessBlock",
    "ec2:DisableEbsEncryptionByDefault",
    "ec2:DisableImageBlockPublicAccess",
    "ec2:DisableSnapshotBlockPublicAccess",
    "ec2:EnableSerialConsoleAccess",
)


def protection_disabled(event: Event, config: Config) -> Iterable[str]:
    if event.action == "guardduty:UpdateDetector":
        return [_request(event)] if event.params.get("enable") is False else ()
    if event.action == "s3:PutAccountPublicAccessBlock":
        flags = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        block = event.params.get("PublicAccessBlockConfiguration")
        return () if all(dig(block, flag) is True for flag in flags) else [_request(event)]
    return _protection_removed(event, config)


def credential_for_another_user(event: Event, _: Config) -> Iterable[str]:
    user = text(event.params.get("userName"))
    created = event.action in ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile")
    return [user] if created and not event.error and user and user != event.identity.get("userName") else ()


def admin_rights_granted(event: Event, _: Config) -> Iterable[str]:
    policy = text(event.params.get("policyArn")) or text(event.params.get("policyName"))
    if event.action in ("iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy"):
        granted = _ADMIN_POLICY.fullmatch(policy)
    else:
        granted = event.action in _POLICY_WRITTEN and controls_iam(event.params.get("policyDocument"))
    return [policy] if granted and not event.error else ()


def lets_outsiders_in(policies: dict[str, tuple[str, str]]) -> Finder:
    def find(event: Event, config: Config) -> Iterable[str]:
        if event.action not in policies or event.error:
            return ()
        return outsiders(dig(event.record, *policies[event.action]), _own(event, config))

    return find


trust_opened = lets_outsiders_in(
    {
        "iam:CreateRole": ("requestParameters", "assumeRolePolicyDocument"),
        "iam:UpdateAssumeRolePolicy": ("requestParameters", "policyDocument"),
    }
)
resource_opened = lets_outsiders_in(
    {
        "kms:PutKeyPolicy": ("requestParameters", "policy"),
        "lambda:AddPermission": ("responseElements", "statement"),  # only logged in the response
        "s3:PutBucketPolicy": ("requestParameters", "bucketPolicy"),
        "secretsmanager:PutResourcePolicy": ("requestParameters", "resourcePolicy"),
    }
)

_RECIPIENTS = {
    "ec2:ModifyImageAttribute": ("launchPermission", "add"),
    "ec2:ModifySnapshotAttribute": ("createVolumePermission", "add"),
    "ram:AssociateResourceShare": ("principals",),
    "ram:CreateResourceShare": ("principals",),
    "rds:ModifyDBClusterSnapshotAttribute": ("valuesToAdd",),
    "rds:ModifyDBSnapshotAttribute": ("valuesToAdd",),
}


def shared_outside(event: Event, config: Config) -> Iterable[str]:
    if event.action not in _RECIPIENTS or event.error:
        return ()
    added = listed(dig(event.params, *_RECIPIENTS[event.action]))
    names = [text(name) for item in added for name in (item.values() if isinstance(item, dict) else [item])]
    own = _own(event, config)
    return [name for name in names if name and account_of(name) not in own]


def port_opened(event: Event, _: Config) -> Iterator[str]:
    """80 and 443 are allowed, as in Security Hub EC2.18."""
    if event.action not in ("ec2:AuthorizeSecurityGroupIngress", "ec2:ModifySecurityGroupRules") or event.error:
        return
    for logged in _objects(event.params):
        opening = {key[:1].lower() + key[1:]: value for key, value in logged.items()}
        protocol = str(opening.get("ipProtocol"))
        if protocol not in ("tcp", "6", "udp", "17", "-1"):
            continue
        first, last = _port(opening.get("fromPort"), 0), _port(opening.get("toPort"), 65535)
        if first == last and first in (80, 443):
            continue
        for part in _objects(opening):
            for key, value in part.items():
                if key.lower().startswith("cidrip") and is_internet(text(value)):
                    yield f"{protocol} {first}-{last} from {value}"


def used_outside(event: Event, config: Config) -> Iterable[str]:
    if not dig(event.identity, "sessionContext", "ec2RoleDelivery") or event.identity.get("invokedBy"):
        return ()
    # a private address can belong to another VPC
    endpoint_owner = text(event.record.get("vpcEndpointAccountId"))
    if account_of(endpoint_owner) and endpoint_owner not in _own(event, config):
        return [f"through a VPC endpoint of account {endpoint_owner}"]
    try:
        address = ip_address(event.source_ip)
    except ValueError:
        return ()
    inside = not address.is_global or any(address in network for network in config.instance_networks)
    return () if inside else [f"from {address}"]


def user_data_replaced(event: Event, _: Config) -> Iterable[str]:
    replaced = event.action == "ec2:ModifyInstanceAttribute" and "userData" in event.params and not event.error
    return ["user data replaced"] if replaced else ()


def instance_ids(event: Event) -> Iterable[str]:
    several = [text(dig(item, "instanceId")) for item in listed(event.params.get("instancesSet"))]
    return filter(None, [text(event.params.get("instanceId")), *several])


def secrets_requested(event: Event, _: Config) -> Iterable[str]:
    params = event.params
    match event.action:
        case "secretsmanager:GetSecretValue":
            kind, names = "secret", [params.get("secretId")]
        case "ssm:GetParameter" | "ssm:GetParameters" if params.get("withDecryption"):
            kind, names = "parameter", [params.get("name"), *listed(params.get("names"))]
        case "ssm:GetParametersByPath" if params.get("withDecryption"):
            # the request does not list the parameters, so a page counts as one
            page = _digest(params.get("nextToken"))[:8]
            kind, names = f"parameters, page {page}, of", [params.get("path")]
        case "ec2:GetPasswordData":
            kind, names = "password of", [params.get("instanceId")]
        case "ec2:DescribeInstanceAttribute" if params.get("attribute") == "userData":
            kind, names = "user data of", [params.get("instanceId")]
        case _:
            return ()
    return [f"{kind} {name}" for name in map(text, names) if name]


def refused(event: Event, _: Config) -> Iterable[str]:
    denied = event.error.startswith("AccessDenied") or event.error.endswith("UnauthorizedOperation")
    # console pages make many calls, which log no tlsDetails
    by_page = event.record.get("sessionCredentialFromConsole") == "true" and "tlsDetails" not in event.record
    if not denied or by_page or event.identity.get("invokedBy"):
        return ()
    target = _request(event)
    if not target:  # STS and IAM log no parameters for refused calls
        named = _REFUSED_RESOURCE.search(text(event.record.get("errorMessage")))
        target = named.group(1) if named else ""
    return [f"{event.action} {target}".strip()]


def _own(event: Event, config: Config) -> frozenset[str]:
    return config.trusted_accounts | {event.account}


def _request(event: Event) -> str:
    kept = {key: value for key, value in event.params.items() if not key.lower().endswith("token")}
    line = json.dumps(kept, sort_keys=True) if kept else ""
    return line if len(line) <= 200 else f"{line[:150]}... (sha256 {_digest(kept)[:16]})"


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _objects(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            yield from _objects(item)


def _port(value: Any, default: int) -> int:
    digits = str(value)
    return int(digits) if digits.isdecimal() and len(digits) <= 5 else default

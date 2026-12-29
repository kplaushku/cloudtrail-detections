import json
from ipaddress import ip_network
from itertools import count
from typing import NamedTuple

from cloudtrail_detections.config import Config
from cloudtrail_detections.events import Event

from .recordings import ACCOUNT, stamp

STRANGER = "999988887777"
PARTNER = "444455556666"
CONFIG = Config(frozenset({PARTNER}), instance_networks=(ip_network("18.236.254.0/24"),))
HOUR = 3600


class Example(NamedTuple):
    rule: str
    label: str
    records: list[dict]
    fires: bool


EXAMPLES: list[Example] = []


def fires(rule: str, label: str, *records: dict) -> None:
    EXAMPLES.append(Example(rule, label, list(records), True))


def quiet(rule: str, label: str, *records: dict) -> None:
    EXAMPLES.append(Example(rule, label, list(records), False))


ids = count(1)


def user(name: str) -> dict:
    return {
        "type": "IAMUser",
        "userName": name,
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
    }


def session(role: str, name: str, **context) -> dict:
    issuer = {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}", "accountId": ACCOUNT, "userName": role}
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{name}",
        "accountId": ACCOUNT,
        "sessionContext": {"sessionIssuer": issuer, "attributes": {"mfaAuthenticated": "false"}, **context},
    }


ROOT = {"type": "Root", "arn": f"arn:aws:iam::{ACCOUNT}:root", "accountId": ACCOUNT}
ALICE, BOB = user("alice"), user("bob")
DEPLOY = session("deploy", "run-7")


def call(action: str, params: dict | None = None, by: dict = ALICE, at: int = 0, **fields) -> dict:
    service, name = action.split(":")
    return {
        "eventVersion": "1.11",
        "eventID": f"00000000-0000-4000-8000-{next(ids):012}",
        "eventTime": stamp(at),
        "eventSource": f"{service}.amazonaws.com",
        "eventName": name,
        "eventType": "AwsApiCall",
        "awsRegion": "eu-south-1",
        "sourceIPAddress": "18.236.253.47",
        "userIdentity": by,
        "recipientAccountId": ACCOUNT,
        "requestParameters": params,
        "responseElements": None,
        "tlsDetails": {"tlsVersion": "TLSv1.3"},
        **fields,
    }


def refused(action: str, params: dict | None = None, **fields) -> dict:
    return call(action, params, errorCode="AccessDenied", **fields)


def policy(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def allow(principal: str | dict, **more) -> dict:
    return {"Effect": "Allow", "Principal": principal, "Action": "*", "Resource": "*", **more}


def root_of(account: str) -> dict:
    return {"AWS": f"arn:aws:iam::{account}:root"}


fires("root-used", "a call by root", call("iam:ListUsers", by=ROOT))
fires("root-used", "a refused call by root", refused("iam:ListUsers", by=ROOT))
quiet("root-used", "the same call by a user", call("iam:ListUsers"))
quiet(
    "root-used", "a service acting for root", call("kms:Decrypt", by=ROOT | {"invokedBy": "cloudtrail.amazonaws.com"})
)
quiet("root-used", "an event of the service itself", call("kms:RotateKey", by=ROOT, eventType="AwsServiceEvent"))


def login(by: dict, mfa: str, outcome: str = "Success", at: int = 0) -> dict:
    extra = {"MFAUsed": mfa, "MobileVersion": "No"}
    answer = {"ConsoleLogin": outcome}
    return call("signin:ConsoleLogin", by=by, at=at, responseElements=answer, additionalEventData=extra)


fires("console-login-without-mfa", "a user with a password alone", login(ALICE, "No"))
fires("console-login-without-mfa", "root with a password alone", login(ROOT, "No"))
quiet("console-login-without-mfa", "a user with a second factor", login(ALICE, "Yes"))
quiet("console-login-without-mfa", "a failed attempt", login(ALICE, "No", "Failure"))
quiet("console-login-without-mfa", "single sign-on, where MFAUsed is always No", login(session("sso", "alice"), "No"))


def selectors(**basic) -> dict:
    return {"trailName": "main", "eventSelectors": [{"dataResources": [], **basic}]}


def advanced(*fields: dict) -> dict:
    return {"trailName": "main", "advancedEventSelectors": [{"fieldSelectors": list(fields)}]}


MANAGEMENT = {"field": "eventCategory", "equals": ["Management"]}
fires("trail-disabled", "stopped", call("cloudtrail:StopLogging", {"name": "main"}))
fires("trail-disabled", "a refused attempt to delete", refused("cloudtrail:DeleteTrail", {"name": "main"}))
fires("trail-disabled", "one region", call("cloudtrail:UpdateTrail", {"name": "main", "isMultiRegionTrail": False}))
for label, params in {
    "no management events": selectors(includeManagementEvents=False, readWriteType="All"),
    "reads only": selectors(includeManagementEvents=True, readWriteType="ReadOnly"),
    "data events only": advanced({"field": "eventCategory", "equals": ["Data"]}),
    "reads only, in the newer form": advanced(MANAGEMENT, {"field": "readOnly", "equals": ["true"]}),
}.items():
    fires("trail-disabled", label, call("cloudtrail:PutEventSelectors", params))
quiet("trail-disabled", "started", call("cloudtrail:StartLogging", {"name": "main"}))
quiet("trail-disabled", "extended", call("cloudtrail:UpdateTrail", {"name": "main", "isMultiRegionTrail": True}))
for label, params in {
    "management events, without the noise of KMS": selectors(
        includeManagementEvents=True, readWriteType="All", excludeManagementEventSources=["kms.amazonaws.com"]
    ),
    "writes only": selectors(includeManagementEvents=True, readWriteType="WriteOnly"),
    "the same in the newer form": advanced(MANAGEMENT, {"field": "eventSource", "notEquals": ["kms.amazonaws.com"]}),
}.items():
    quiet("trail-disabled", label, call("cloudtrail:PutEventSelectors", params))


def stop(at: int, by: dict = ALICE) -> dict:
    return call("cloudtrail:StopLogging", {"name": "main"}, by=by, at=at)


SEQUENCE = "trail-disabled-after-login-without-mfa"
fires(SEQUENCE, "an hour later", login(ALICE, "No", at=100), stop(100 + HOUR))
fires(SEQUENCE, "in the same second", stop(100), login(ALICE, "No", at=100))
quiet(SEQUENCE, "an hour and a second later", login(ALICE, "No", at=100), stop(101 + HOUR))
quiet(SEQUENCE, "before the sign-in", stop(99), login(ALICE, "No", at=100))
quiet(SEQUENCE, "by someone else", login(ALICE, "No", at=100), stop(200, by=BOB))
quiet(SEQUENCE, "after a sign-in with MFA", login(ALICE, "Yes", at=100), stop(200))


def block(**flags) -> dict:
    names = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    return {"accountId": ACCOUNT, "PublicAccessBlockConfiguration": dict.fromkeys(names, True) | flags}


OFF = "protection-disabled"
fires(OFF, "GuardDuty deleted", call("guardduty:DeleteDetector", {"detectorId": "d1"}))
fires(OFF, "GuardDuty suspended", call("guardduty:UpdateDetector", {"detectorId": "d1", "enable": False}))
fires(OFF, "a refused attempt on flow logs", refused("ec2:DeleteFlowLogs", {"DeleteFlowLogsRequest": {}}))
fires(OFF, "account-wide S3 block weakened", call("s3:PutAccountPublicAccessBlock", block(BlockPublicPolicy=False)))
fires(OFF, "serial console allowed", call("ec2:EnableSerialConsoleAccess", {"EnableSerialConsoleAccessRequest": ""}))
quiet(OFF, "GuardDuty changed but on", call("guardduty:UpdateDetector", {"detectorId": "d1", "enable": True}))
quiet(OFF, "account-wide S3 block set", call("s3:PutAccountPublicAccessBlock", block()))
quiet(OFF, "the block of one bucket removed", call("s3:DeleteBucketPublicAccessBlock", {"bucketName": "site"}))
quiet(OFF, "flow logs created", call("ec2:CreateFlowLogs", {"CreateFlowLogsRequest": {}}))

ORGANIZATIONS = {"type": "AWSService", "invokedBy": "organizations.amazonaws.com", "accountId": ACCOUNT}
fires("organization-left", "a refused attempt", refused("organizations:LeaveOrganization"))
fires(
    "organization-left",
    "the notice in the management account",
    call(
        "organizations:AccountDepartedOrganization",
        by=ORGANIZATIONS,
        eventType="AwsServiceEvent",
        serviceEventDetails={"accountId": PARTNER, "departureMethod": "LEFT"},
    ),
)
quiet("organization-left", "an invitation accepted", call("organizations:AcceptHandshake", {"handshakeId": "h-1"}))

OTHER = "credential-for-another-user"
fires(OTHER, "a key for someone else", call("iam:CreateAccessKey", {"userName": "bob"}))
fires(OTHER, "a password for someone else", call("iam:CreateLoginProfile", {"userName": "bob"}))
fires(OTHER, "a key made by a role", call("iam:CreateAccessKey", {"userName": "bob"}, by=DEPLOY))
quiet(OTHER, "a key of one's own", call("iam:CreateAccessKey", {"userName": "alice"}))
quiet(OTHER, "a key of one's own, with the name left out", call("iam:CreateAccessKey"))
quiet(OTHER, "a refused attempt", refused("iam:CreateAccessKey", {"userName": "bob"}))

ADMIN = "admin-rights-granted"
AWS_POLICY = "arn:aws:iam::aws:policy/"
fires(
    ADMIN,
    "the managed policy on a role",
    call("iam:AttachRolePolicy", {"roleName": "app", "policyArn": AWS_POLICY + "AdministratorAccess"}),
)
quiet(
    ADMIN,
    "a managed policy to read",
    call("iam:AttachRolePolicy", {"roleName": "app", "policyArn": AWS_POLICY + "ReadOnlyAccess"}),
)


def inline(**statement) -> dict:
    return call("iam:PutUserPolicy", {"userName": "bob", "policyName": "p", "policyDocument": policy(statement)})


fires(ADMIN, "everything", inline(Effect="Allow", Action="*", Resource="*"))
fires(ADMIN, "all of IAM, in odd capitals", inline(Effect="Allow", Action=["s3:Get*", "IAM:*"], Resource=["*"]))
fires(ADMIN, "everything except S3", inline(Effect="Allow", NotAction="s3:*", Resource="*"))
fires(ADMIN, "everything except one bucket", inline(Effect="Allow", Action="*", NotResource="arn:aws:s3:::logs"))
quiet(ADMIN, "everything except IAM", inline(Effect="Allow", NotAction=["iam:*", "account:*"], Resource="*"))
quiet(ADMIN, "all of one service", inline(Effect="Allow", Action="s3:*", Resource="*"))
quiet(ADMIN, "everything on one bucket", inline(Effect="Allow", Action="*", Resource="arn:aws:s3:::logs"))
quiet(ADMIN, "everything denied", inline(Effect="Deny", Action="*", Resource="*"))


def trust(*statements: dict, **fields) -> dict:
    return call("iam:UpdateAssumeRolePolicy", {"roleName": "app", "policyDocument": policy(*statements)}, **fields)


TRUST = "role-trust-opened"
EC2 = {"Service": "ec2.amazonaws.com"}
fires(TRUST, "an unknown account next to a service", trust(allow(EC2), allow(root_of(STRANGER))))
fires(TRUST, "an unknown account by number", trust(allow({"AWS": [ACCOUNT, STRANGER]})))
fires(
    TRUST,
    "anyone who knows an external id",
    trust(allow({"AWS": "*"}, Condition={"StringEquals": {"sts:ExternalId": "42"}})),
)
fires(
    TRUST,
    "anyone, narrowed to an unknown account",
    trust(allow("*", Condition={"StringEquals": {"aws:PrincipalAccount": STRANGER}})),
)
for label, operator in {
    "anyone in any organization": "Null",
    "anyone, if they are in no organization": "ForAllValues:StringEquals",
    "anyone, if they do not say": "StringEqualsIfExists",
    "anyone but one organization": "StringNotEquals",
}.items():
    fires(TRUST, label, trust(allow("*", Condition={operator: {"aws:PrincipalOrgID": "o-1"}})))
quiet(TRUST, "a service", trust(allow(EC2)))
quiet(TRUST, "the account itself and a trusted one", trust(allow({"AWS": [ACCOUNT, PARTNER]})))
quiet(TRUST, "anyone in the organization", trust(allow("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}})))
quiet(TRUST, "an unknown account shut out", trust(allow(root_of(STRANGER)) | {"Effect": "Deny"}))
quiet(TRUST, "a refused attempt", trust(allow(root_of(STRANGER)), errorCode="AccessDenied"))


def bucket(*statements: dict) -> dict:
    return call("s3:PutBucketPolicy", {"bucketName": "data", "bucketPolicy": json.loads(policy(*statements))})


OPENED = "resource-policy-opened"
CLOUDFRONT = {"AWS": "arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E1"}
fires(OPENED, "a bucket for everyone", bucket(allow("*")))
fires(
    OPENED,
    "a bucket for every address there is",
    bucket(allow("*", Condition={"IpAddress": {"aws:SourceIp": ["0.0.0.0/1", "128.0.0.0/1"]}})),
)
TO_STRANGER = {"keyId": "k", "policy": policy(allow(root_of(STRANGER)))}
EVE = user("eve") | {"arn": f"arn:aws:iam::{STRANGER}:user/eve", "accountId": STRANGER}
fires(OPENED, "a key", call("kms:PutKeyPolicy", TO_STRANGER))
fires(OPENED, "a key, by the outsider it is opened to", call("kms:PutKeyPolicy", TO_STRANGER, by=EVE))
fires(
    OPENED,
    "a secret",
    call("secretsmanager:PutResourcePolicy", {"secretId": "s", "resourcePolicy": policy(allow({"AWS": STRANGER}))}),
)
quiet(OPENED, "a bucket behind CloudFront", bucket(allow(CLOUDFRONT)))
quiet(
    OPENED,
    "a bucket for one office",
    bucket(allow("*", Condition={"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}})),
)
quiet(OPENED, "a key for the account itself", call("kms:PutKeyPolicy", {"policy": policy(allow(root_of(ACCOUNT)))}))
quiet(
    OPENED,
    "a function called by a service",
    call("lambda:AddPermission20150331v2", responseElements={"statement": json.dumps(allow(EC2))}),
)

PROVIDER = "identity-provider-added"
fires(PROVIDER, "SAML", call("iam:CreateSAMLProvider", {"name": "sso"}))
fires(PROVIDER, "OpenID Connect", call("iam:CreateOpenIDConnectProvider", {"url": "https://ci.example.com"}))
quiet(PROVIDER, "removed", call("iam:DeleteSAMLProvider", {"sAMLProviderArn": "arn"}))
quiet(PROVIDER, "a refused attempt", refused("iam:CreateSAMLProvider", {"name": "sso"}))


def snapshot(change: str, **who) -> dict:
    return call(
        "ec2:ModifySnapshotAttribute", {"snapshotId": "snap-1", "createVolumePermission": {change: {"items": [who]}}}
    )


SHARED = "data-shared-outside"
RESTORE = {"dBClusterSnapshotIdentifier": "db", "attributeName": "restore"}
OWN_ORGANIZATION = f"arn:aws:organizations::{PARTNER}:organization/o-1"
fires(SHARED, "a snapshot with an unknown account", snapshot("add", userId=STRANGER))
fires(
    SHARED,
    "an image with everyone",
    call("ec2:ModifyImageAttribute", {"launchPermission": {"add": {"items": [{"group": "all"}]}}}),
)
fires(
    SHARED,
    "a database with everyone",
    call("rds:ModifyDBClusterSnapshotAttribute", RESTORE | {"valuesToAdd": ["all"]}),
)
quiet(SHARED, "a snapshot with a trusted account", snapshot("add", userId=PARTNER))
quiet(SHARED, "a snapshot no longer shared", snapshot("remove", userId=STRANGER))
quiet(
    SHARED,
    "a database no longer shared",
    call("rds:ModifyDBClusterSnapshotAttribute", RESTORE | {"valuesToRemove": ["all"]}),
)
quiet(
    SHARED,
    "a resource with the organization of a trusted account",
    call("ram:CreateResourceShare", {"name": "net", "principals": [OWN_ORGANIZATION]}),
)


def ingress(first: int, last: int, cidr: str, protocol: str = "tcp", **fields) -> dict:
    ranges = {"ipRanges": {"items": [{"cidrIp": cidr}]}, "ipv6Ranges": {}, "groups": {}, "prefixListIds": {}}
    opening = {"ipProtocol": protocol, "fromPort": first, "toPort": last, **ranges}
    return call(
        "ec2:AuthorizeSecurityGroupIngress", {"groupId": "sg-1", "ipPermissions": {"items": [opening]}}, **fields
    )


PORT = "port-opened-to-internet"
fires(PORT, "SSH", ingress(22, 22, "0.0.0.0/0"))
fires(PORT, "half of the internet", ingress(22, 22, "128.0.0.0/1"))
fires(PORT, "a range that starts and ends at a web port", ingress(80, 443, "0.0.0.0/0"))
fires(
    PORT,
    "every protocol, which is logged without ports",
    call("ec2:AuthorizeSecurityGroupIngress", {"groupId": "sg-1", "ipProtocol": "-1", "cidrIp": "0.0.0.0/0"}),
)
MODIFIED = {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "CidrIpv6": "::/0"}
fires(
    PORT,
    "an existing rule widened",
    call(
        "ec2:ModifySecurityGroupRules",
        {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-1", "SecurityGroupRule": {"SecurityGroupRule": MODIFIED}}},
    ),
)
quiet(PORT, "HTTPS", ingress(443, 443, "0.0.0.0/0"))
quiet(PORT, "SSH from an office", ingress(22, 22, "198.51.100.0/24"))
quiet(PORT, "SSH from private addresses", ingress(22, 22, "10.0.0.0/8"))
quiet(PORT, "ping", ingress(-1, -1, "0.0.0.0/0", protocol="icmp"))
quiet(PORT, "a refused attempt", ingress(22, 22, "0.0.0.0/0", errorCode="Client.UnauthorizedOperation"))

KEY = "kms-key-destroyed"
fires(KEY, "deletion scheduled", call("kms:ScheduleKeyDeletion", {"keyId": "k", "pendingWindowInDays": 7}))
fires(KEY, "imported material deleted", call("kms:DeleteImportedKeyMaterial", {"keyId": "k"}))
quiet(KEY, "deletion cancelled", call("kms:CancelKeyDeletion", {"keyId": "k"}))

INSTANCE = session("web", "i-0abc", ec2RoleDelivery="2.0")
OUTSIDE = "instance-credentials-outside"
fires(OUTSIDE, "an address nobody listed", call("s3:ListBuckets", by=INSTANCE))
fires(
    OUTSIDE,
    "a private address in someone else's VPC",
    call("s3:ListBuckets", by=INSTANCE, sourceIPAddress="10.0.0.8", vpcEndpointAccountId=STRANGER),
)
quiet(OUTSIDE, "the NAT gateway", call("s3:ListBuckets", by=INSTANCE, sourceIPAddress="18.236.254.9"))
quiet(
    OUTSIDE,
    "a private address in the account's own VPC",
    call("s3:ListBuckets", by=INSTANCE, sourceIPAddress="10.0.0.8", vpcEndpointAccountId=ACCOUNT),
)
quiet(OUTSIDE, "a service", call("s3:ListBuckets", by=INSTANCE, sourceIPAddress="athena.amazonaws.com"))
quiet(OUTSIDE, "a person with the same role", call("s3:ListBuckets", by=session("web", "alice")))


def replace(at: int, **fields) -> dict:
    params = {"instanceId": "i-1", "userData": "<sensitiveDataRemoved>"}
    return call("ec2:ModifyInstanceAttribute", params, at=at, **fields)


def start(at: int, instance: str = "i-1", by: dict = ALICE) -> dict:
    return call("ec2:StartInstances", {"instancesSet": {"items": [{"instanceId": instance}]}}, at=at, by=by)


RESTARTED = "instance-restarted-with-new-user-data"
fires(RESTARTED, "started by someone else who found it stopped", start(300, by=BOB), replace(60))
quiet(RESTARTED, "started without a change", start(300))
quiet(RESTARTED, "another instance started", replace(60), start(300, "i-2"))
quiet(RESTARTED, "changed after the start", start(60), replace(300))
quiet(RESTARTED, "a refused change", replace(60, errorCode="Client.UnauthorizedOperation"), start(300))


def secrets(names: range, gap: int, **fields) -> list[dict]:
    return [
        call("secretsmanager:GetSecretValue", {"secretId": f"s{name}"}, at=position * gap, **fields)
        for position, name in enumerate(names)
    ]


BULK = "secrets-read-in-bulk"
NAMES = [f"/app/{n}" for n in range(10)]
fires(BULK, "ten in five minutes", *secrets(range(10), 30))
fires(BULK, "ten refused", *secrets(range(10), 0, errorCode="AccessDeniedException"))
fires(BULK, "ten parameters in one call", call("ssm:GetParameters", {"names": NAMES, "withDecryption": True}))
fires(
    BULK,
    "secrets, parameters and passwords together",
    *secrets(range(4), 1),
    *[call("ssm:GetParameter", {"name": name, "withDecryption": True}) for name in NAMES[:3]],
    *[call("ec2:GetPasswordData", {"instanceId": f"i-{n}"}) for n in range(3)],
)
quiet(BULK, "nine", *secrets(range(9), 0))
quiet(BULK, "ten in an hour and a half", *secrets(range(10), 600))
quiet(BULK, "one, a hundred times", *[secrets(range(1), 0)[0] for _ in range(100)])
quiet(BULK, "ten parameters left encrypted", call("ssm:GetParameters", {"names": NAMES, "withDecryption": False}))
quiet(BULK, "ten by two people", *secrets(range(5), 0), *secrets(range(5, 10), 0, by=BOB))


def probe(role: int) -> dict:
    message = (
        f"User: {ALICE['arn']} is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::1:role/{role}"
    )
    return refused("sts:AssumeRole", at=role, errorMessage=message)


BURST = "access-denied-burst"
LISTS = [f"iam:List{thing}" for thing in ("Users", "Roles", "Groups", "Policies", "AccessKeys", "MFADevices")]
LISTS += [f"ec2:Describe{thing}" for thing in ("Instances", "Vpcs", "Snapshots", "Images", "KeyPairs", "Volumes")]
fires(BURST, "twelve different calls", *[refused(action, at=n) for n, action in enumerate(LISTS)])
fires(BURST, "one call on ten roles, logged without parameters", *map(probe, range(10)))
quiet(
    BURST,
    "one call tried again and again with a new token",
    *[refused("ec2:RunInstances", {"instanceType": "m7g.large", "clientToken": str(n)}) for n in range(50)],
)
page = [refused(action, sessionCredentialFromConsole="true") for action in LISTS]
for record in page:
    del record["tlsDetails"]
quiet(BURST, "one page of the console", *page)
quiet(BURST, "a service without permission", *[refused(a, by=DEPLOY | {"invokedBy": "config.aws"}) for a in LISTS])
quiet(BURST, "calls that failed for other reasons", *[call(a, errorCode="ThrottlingException") for a in LISTS])


def events(example: Example) -> list[Event]:
    return [Event.parse(record) for record in example.records]

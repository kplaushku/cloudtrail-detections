# Coverage of recorded attacks

The rules raise an alert on 27 of the 36 AWS attacks for which Stratus Red Team has
published CloudTrail logs. This page is the output of

    python -m cloudtrail_detections coverage tests/data/stratus --config detections.example.toml

The recordings were at hand while the rules were written. The count shows that the rules work on real logs; it does not
predict how they would do on an attack that nobody has recorded. `instance-credentials-outside` needs a configuration
file, and without one the count is one lower.

| Attack | Events | Alerts from |
| --- | ---: | --- |
| [aws.credential-access.ec2-get-password-data](https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.ec2-get-password-data/) | 34 | `secrets-read-in-bulk`, `access-denied-burst` |
| [aws.credential-access.ec2-steal-instance-credentials](https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.ec2-steal-instance-credentials/) | 45 | `instance-credentials-outside` |
| [aws.credential-access.secretsmanager-batch-retrieve-secrets](https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.secretsmanager-batch-retrieve-secrets/) | 5 | missed |
| [aws.credential-access.secretsmanager-retrieve-secrets](https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.secretsmanager-retrieve-secrets/) | 21 | `secrets-read-in-bulk` |
| [aws.credential-access.ssm-retrieve-securestring-parameters](https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.ssm-retrieve-securestring-parameters/) | 10 | `secrets-read-in-bulk` |
| [aws.defense-evasion.cloudtrail-delete](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-delete/) | 1 | `trail-disabled` |
| [aws.defense-evasion.cloudtrail-event-selectors](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-event-selectors/) | 1 | `trail-disabled` |
| [aws.defense-evasion.cloudtrail-stop](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-stop/) | 1 | `trail-disabled` |
| [aws.defense-evasion.dns-delete-logs](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.dns-delete-logs/) | 1 | `protection-disabled` |
| [aws.defense-evasion.organizations-leave](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.organizations-leave/) | 3 | `organization-left` |
| [aws.defense-evasion.vpc-remove-flow-logs](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.vpc-remove-flow-logs/) | 1 | `protection-disabled` |
| [aws.discovery.ec2-download-user-data](https://stratus-red-team.cloud/attack-techniques/AWS/aws.discovery.ec2-download-user-data/) | 19 | `secrets-read-in-bulk`, `access-denied-burst` |
| [aws.execution.ec2-launch-unusual-instances](https://stratus-red-team.cloud/attack-techniques/AWS/aws.execution.ec2-launch-unusual-instances/) | 3 | missed |
| [aws.execution.ec2-user-data](https://stratus-red-team.cloud/attack-techniques/AWS/aws.execution.ec2-user-data/) | 35 | `instance-restarted-with-new-user-data` |
| [aws.execution.ssm-send-command](https://stratus-red-team.cloud/attack-techniques/AWS/aws.execution.ssm-send-command/) | 56 | missed |
| [aws.execution.ssm-start-session](https://stratus-red-team.cloud/attack-techniques/AWS/aws.execution.ssm-start-session/) | 29 | missed |
| [aws.exfiltration.ec2-security-group-open-port-22-ingress](https://stratus-red-team.cloud/attack-techniques/AWS/aws.exfiltration.ec2-security-group-open-port-22-ingress/) | 1 | `port-opened-to-internet` |
| [aws.exfiltration.ec2-share-ami](https://stratus-red-team.cloud/attack-techniques/AWS/aws.exfiltration.ec2-share-ami/) | 1 | `data-shared-outside` |
| [aws.exfiltration.ec2-share-ebs-snapshot](https://stratus-red-team.cloud/attack-techniques/AWS/aws.exfiltration.ec2-share-ebs-snapshot/) | 1 | `data-shared-outside` |
| [aws.exfiltration.ec2-share-ebs-volume](https://stratus-red-team.cloud/attack-techniques/AWS/aws.exfiltration.ec2-share-ebs-volume/) | 1 | `data-shared-outside` |
| [aws.exfiltration.rds-share-snapshot](https://stratus-red-team.cloud/attack-techniques/AWS/aws.exfiltration.rds-share-snapshot/) | 1 | `data-shared-outside` |
| [aws.impact.bedrock-invoke-model](https://stratus-red-team.cloud/attack-techniques/AWS/aws.impact.bedrock-invoke-model/) | 15 | missed |
| [aws.initial-access.console-login-without-mfa](https://stratus-red-team.cloud/attack-techniques/AWS/aws.initial-access.console-login-without-mfa/) | 1 | `console-login-without-mfa` |
| [aws.lateral-movement.ec2-instance-connect](https://stratus-red-team.cloud/attack-techniques/AWS/aws.lateral-movement.ec2-instance-connect/) | 3 | missed |
| [aws.lateral-movement.ec2-serial-console-send-ssh-public-key](https://stratus-red-team.cloud/attack-techniques/AWS/aws.lateral-movement.ec2-serial-console-send-ssh-public-key/) | 4 | `protection-disabled` |
| [aws.persistence.iam-backdoor-role](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-backdoor-role/) | 1 | `role-trust-opened` |
| [aws.persistence.iam-backdoor-user](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-backdoor-user/) | 1 | `credential-for-another-user` |
| [aws.persistence.iam-create-admin-user](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-create-admin-user/) | 3 | `credential-for-another-user`, `admin-rights-granted` |
| [aws.persistence.iam-create-backdoor-role](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-create-backdoor-role/) | 2 | `admin-rights-granted`, `role-trust-opened` |
| [aws.persistence.iam-create-user-login-profile](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.iam-create-user-login-profile/) | 3 | `credential-for-another-user` |
| [aws.persistence.lambda-backdoor-function](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.lambda-backdoor-function/) | 1 | `resource-policy-opened` |
| [aws.persistence.lambda-layer-extension](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.lambda-layer-extension/) | 1 | missed |
| [aws.persistence.lambda-overwrite-code](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.lambda-overwrite-code/) | 1 | missed |
| [aws.persistence.rolesanywhere-create-trust-anchor](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.rolesanywhere-create-trust-anchor/) | 2 | `identity-provider-added` |
| [aws.persistence.sts-federation-token](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.sts-federation-token/) | 2 | missed |
| [aws.privilege-escalation.iam-update-user-login-profile](https://stratus-red-team.cloud/attack-techniques/AWS/aws.privilege-escalation.iam-update-user-login-profile/) | 1 | `credential-for-another-user` |

## Missed

- [aws.credential-access.secretsmanager-batch-retrieve-secrets](https://stratus-red-team.cloud/attack-techniques/AWS/aws.credential-access.secretsmanager-batch-retrieve-secrets/): The recording has five BatchGetSecretValue calls that name a filter and not the secrets. AWS documents one GetSecretValue entry for each secret returned, which `secrets-read-in-bulk` would count, but the recording has none.
- [aws.execution.ec2-launch-unusual-instances](https://stratus-red-team.cloud/attack-techniques/AWS/aws.execution.ec2-launch-unusual-instances/): One refused RunInstances for a p2.xlarge. Whether a GPU instance is unusual depends on what the account runs, and there is no setting for that.
- [aws.execution.ssm-send-command](https://stratus-red-team.cloud/attack-techniques/AWS/aws.execution.ssm-send-command/): One SendCommand to three instances, as in any deployment or patch run.
- [aws.execution.ssm-start-session](https://stratus-red-team.cloud/attack-techniques/AWS/aws.execution.ssm-start-session/): Three sessions. A threshold that low would fire for anyone on call.
- [aws.impact.bedrock-invoke-model](https://stratus-red-team.cloud/attack-techniques/AWS/aws.impact.bedrock-invoke-model/): Access to a model was requested and the model called, as a developer would. An account that should not use Bedrock is better served by a service control policy than by an alert.
- [aws.lateral-movement.ec2-instance-connect](https://stratus-red-team.cloud/attack-techniques/AWS/aws.lateral-movement.ec2-instance-connect/): Three SendSSHPublicKey calls. EC2 Instance Connect makes one for each connection.
- [aws.persistence.lambda-layer-extension](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.lambda-layer-extension/): The layer added to the function belongs to the same account, so nothing in the event points outside.
- [aws.persistence.lambda-overwrite-code](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.lambda-overwrite-code/): One UpdateFunctionCode, as in every deployment. The event has a hash of the code and not the code.
- [aws.persistence.sts-federation-token](https://stratus-red-team.cloud/attack-techniques/AWS/aws.persistence.sts-federation-token/): One GetFederationToken. Accounts with a sign-in portal of their own make this call for every user. In any other account a rule on it would be worth adding.

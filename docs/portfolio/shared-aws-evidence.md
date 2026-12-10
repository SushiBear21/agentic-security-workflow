# Shared AWS landing-zone and monitoring evidence

This commercial AWS design uses four distinct account roles. Management owns the organization trail and attaches the logging SCP to the workload OU. Security owns the Config aggregator and a read-only audit role confined to one workload's CloudTrail prefix. The log archive account owns the private, encrypted, versioned S3 bucket. The workload account owns a private subnet and paired client/service HTTPS rules. The Terraform module defines no internet gateway, public address assignment, custom routes, or workload hosts.

## Offline reproduction

```sh
python -m unittest discover -s tests -p test_shared_aws_evidence.py -v
python -m tower.shared_aws_evidence --output shared-aws-evidence
python -m tower.fedramp_conmon --verify shared-aws-evidence/conmon
terraform -chdir=infra/landing-zone fmt -check -recursive
terraform -chdir=infra/landing-zone init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/landing-zone validate
terraform -chdir=infra/landing-zone test
```

The index binds the Terraform and policy files to a revision and lists the mocked procedures for AC-3, SC-7 and AU-2. This includes the allowed operator ARN and read-only object prefix, a rejected operator from the workload account, and a private subnet configured for HTTPS between fixture groups. The guardrail drill checks the explicit workload SCP denial. CloudTrail delivery is represented in the design and fixture. Delivery to the archive needs an actual receipt.

The November fixture yields six control mappings and three asset observations, one current, one stale and one missing. The daily configuration drill produces five passing, one failed and two stale checks. The ConMon manifest and POA&M tie SI-2 finding SYN-003 to the failed baseline and passing retest. The package records owners, the 24-hour configuration limit and 30-day asset limit, and exposes the index to the two-product audit and monitoring workstreams.

## Sandbox verification and rollback

Before an authorized sandbox plan, confirm the account IDs, profile owners, AWS Organizations prerequisites, SCP attachment, Config recorders, CloudTrail configuration, and ownership of the security operator role. Check the chosen CIDR for overlap. Review the plan for replacements and costs. Authorized sandbox verification would record both accepted and denied requests against the scoped audit role, positive and negative network reachability, and a workload audit event found in the destination account with its receipt timestamp. Record results under the revision, environment, actor, control, evidence source and observation time.

For rollback, retain the log archive and validation trail. Restore the last approved policy versions and access rules in the plan, and recheck the original access and route conditions before ending the change. Keep drift remediation and primary archive receipts in the independent review packet. Sandbox application, effective IAM/network testing, service delivery, and rollback rehearsal remain pending. The selected [20x extension](https://github.com/SushiBear21/agentic-security-workflow/pull/46) carries separate official schema, applicability and operating-history gaps.

On December 10, 2026, the reconstructed source snapshot passed 111 Python tests, generated and verified the monitoring bundle, and passed Terraform formatting. Local Terraform provider installation was blocked by network restrictions. The existing Cloud and AI governance workflow runs Terraform validation and mock plans against the pull request.

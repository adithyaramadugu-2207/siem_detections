# Google SecOps release guide

[Deploy your first disabled rule in development](FIRST_DEPLOYMENT.md) with Cloud Shell, GitHub environments and Terraform.

The [rule manifest](secops_rules.yaml) tracks 835 production YARA-L files by family, path, actual rule identifier and list dependencies. The [list manifest](secops_reference_lists.yaml) covers 212 STRING and two CIDR lists used by 109 families. Each selected family creates one rule and one deployment. Lists are shared within a tenant. The separate login example and the Sigma and endpoint translations stay outside this release.

## Change and test

Edit the original YARA-L file. Keep its family key stable across edits. Update the catalog registration and regenerate the manifests from the repository root with `python secops/catalog.py --write`. Review changes to identifiers, list dependencies and source files. The generator ignores comment lines and URL escapes. Run these checks using Python 3.10+ and Terraform 1.13.5.

```sh
python check_rules.py
python attack/build.py --check
python secops/catalog.py
python secops/test_release.py
cd secops
terraform fmt -check -recursive
terraform init -backend=false -lockfile=readonly
terraform validate
python test_catalog.py
cd bootstrap
terraform init -backend=false -lockfile=readonly
terraform validate
terraform test
```

The full mock plan uses synthetic lists and rotates all three deployment modes. It exercises 1,874 resources without tenant access. It cannot compile YARA-L, check product entitlements, validate parser output or measure detection quality. Run the Rules Editor tests with representative data before enabling alerts. The [workflow](../.github/workflows/secops.yaml) uses read-only validation on pull requests and pushes to main. Cloud authentication runs only on manual main-branch releases.

## Establish trust once

1. Create three GitHub environments named development, staging and production. Restrict deployments to main. Configure required reviewers and prevent self-review for staging and production before granting cloud access. Protect changes to the workflow, Terraform, rules and promotion files. Anyone able to change trusted main code could otherwise change release behavior.
2. Prepare an administrative Google Cloud project with IAM, STS and Service Account Credentials APIs enabled. Enable the Chronicle API for the tenant projects. Use separate private, versioned GCS buckets for bootstrap state and each environment. Limit object access and enable audit logging. Never share tenant state between environments.
3. From the repository, get the immutable numeric identifiers with `gh api repos/adithyaramadugu-2207/siem_detections --jq '[.id,.owner.id]'`. As an authorized administrator using Application Default Credentials, run the following in secops/bootstrap. Review the plan before applying.

```sh
terraform init -reconfigure -backend-config="bucket=<ADMIN_STATE_BUCKET>" -backend-config="prefix=secops/bootstrap"
terraform plan -var="project=<TRUST_PROJECT>" -var="repository_id=<REPO_ID>" -var="owner_id=<OWNER_ID>" -out=trust.tfplan
terraform apply trust.tfplan
terraform output github_variables
```

Each environment gets a separate pool, GitHub OIDC provider and service account. Federation checks repository and owner IDs, branch, workflow path, manual trigger and environment. The bootstrap grants impersonation only. Assign each identity the minimum tenant permissions for reading and managing Chronicle rules, deployments and lists, object access to its own state and receipt paths, and read access to its private list object. Give staging and production read-only access to the previous bucket's corresponding releases/ prefix only. Do not grant access to the earlier tenant's state. Use a separate security review for IAM changes. No service account key is needed.

Set these GitHub **environment variables** per environment.

| Variables | Value |
|---|---|
| WIF_PROVIDER, WIF_SERVICE_ACCOUNT | Corresponding bootstrap outputs |
| SECOPS_PROJECT, SECOPS_LOCATION, SECOPS_INSTANCE | Project ID, SecOps location and instance UUID |
| STATE_BUCKET | Environment bucket name without gs:// |
| PRIOR_BUCKET | Previous environment bucket name for staging and production |
| LIST_URI | Private gs:// object URI when selected rules use lists |

Verify that each environment targets a distinct SecOps instance. Import existing rules, deployments and lists into the correct state before onboarding. Review the provider import formats and ensure the plan shows no duplicate creates. Terraform addresses are keyed by family for google_chronicle_rule.family and google_chronicle_rule_deployment.family, and list ID for google_chronicle_reference_list.managed.

## Select families and private values

The three [environment manifests](environments/) use the JSON subset of YAML. Empty maps prevent accidental adoption. A missing key is unmanaged. Use disabled to retain an enrolled rule while stopping detection, detect for monitoring and alert for alerting. Example for a pilot without external lists:

```json
{"idp_brute_force_single_account_lockout": "detect"}
```

For bulk enrollment use `{"*":"disabled"}`. Explicit family keys can override that default. A wildcard includes future additions. Check tenant quotas and onboard in batches where appropriate. Each stage must be a subset of the previous stage at an equal or lower mode. Production alerting requires both earlier stages to allow alerting. Disable downstream first for rollback. Never remove an enrolled key to disable it. Terraform blocks destruction and the release guard rejects replacements and deletions, including an orphaned list. Use a separately reviewed state migration for retiring resources.

For each stage store exactly its required lists in one protected JSON object. Use a map from list ID without the percent sign to a nonempty array of unique strings. For example, a synthetic fragment is `{"internal_source_networks":["192.0.2.0/24"]}`. Supply real approved values only through private storage. Review changes to these values separately because they affect detection behavior. Empty, missing, duplicate and extra lists or malformed CIDRs fail validation. State, plan and generated variable files contain sensitive data. Never commit them.

## Promote a reviewed commit

1. Merge the reviewed changes. Run **SecOps catalog** from main for development with an empty approved_digest. Review the commit, selected tenant, resource actions and digest. The job prints resource addresses only. Inspect detailed changes securely if needed.
2. Dispatch the same workflow at the same main commit and environment with the reviewed digest. The workflow regenerates the plan, checks the digest and applies that exact saved plan. A changed commit, target, bucket, input or planned resource change invalidates the approval. Review a fresh plan on mismatch.
3. Confirm the result and replay representative logs. A successful apply records the commit under releases/<environment>/<commit> in the state bucket. Repeat the two steps for staging and then production. Each checks the preceding receipt for that commit. A receipt proves an apply ran, not that data quality or alert precision was acceptable. Enforce those checks through environment reviewers.
4. For rollback, revert the relevant rule text or lower deployment mode through a new reviewed commit. Promote it through the same sequence. Direct pushes never trigger an apply.

This design follows the [Google Cloud walkthrough](https://medium.com/google-cloud/detection-as-code-in-google-secops-with-terraform-part-2-907a5cffe3d8) and [sample repository](https://github.com/ashnaiku/secops-detection-as-code). See [Google federation guidance](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines) and [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc).

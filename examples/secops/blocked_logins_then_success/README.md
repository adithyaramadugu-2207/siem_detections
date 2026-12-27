# Blocked logins followed by success

Standalone Google SecOps example outside the production catalog. Keep this directory together in Git. No required substitutions. Replace <YOUR_SOC_TEAM> for attribution.

Use authentication logs with one final decision per event, stable target.user.userid, principal.ip containing the real client IP and one identity realm per metadata.product_name. Verify BLOCK represents invalid credentials and ALLOW completed login. Exclude policy denials, intermediate MFA events and duplicate feeds upstream. SecOps assigns metadata.id. Empty group keys are ignored.

Five blocks in the ten minutes preceding a success suggest password guessing. High priority (85) reflects potential access. Verify the session, MFA and activity after login. Cached credentials, changed passwords and sanctioned tests can look similar. Shared IPs can merge clients. IP rotation can evade this rule. Only enable the commented exact-match lists for verified test identities or dedicated test addresses. The lists apply independently. Review owners and expiry. Never exclude a whole shared gateway by default.

## Test and release

Run python test_cases.py in this directory. This checks fixture expectations independently of the vendor engine. Each JSON file is an array of normalized event bodies, not an ingestion request. Replay separately through a test feed, preserving relative times and shifting timestamps into retention. Confirm parsed fields in UDM Search. Never replay both batches together with overlapping timestamps.

1. Open the Rules Editor, create a rule and paste the complete .yaral file. Run test over each isolated batch. Expect one detection with five blocked attempts, HIGH and 85 for positive.json and none for negative.json (success first).
2. Review the diff, test evidence and version in a pull request. After approval, save the same revision in production. Enable detection with alerting off, inspect historical volume and enable alerting after tuning. Roll back by restoring the previous reviewed version or disabling a first release.

[Window semantics](https://docs.cloud.google.com/chronicle/docs/yara-l/windowing-logic) · [UDM fields](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) · [Rule management](https://docs.cloud.google.com/chronicle/docs/detection/manage-all-rules)

## Terraform promotion

Alternative to manual deployment. Use the editor for testing only when Terraform owns the rule. If a rule or list already exists, import it and review the plan before applying. Never manage the same live resource from two states.

This example adapts the [Part 2 article](https://medium.com/google-cloud/detection-as-code-in-google-secops-with-terraform-part-2-907a5cffe3d8) and [sample project](https://github.com/ashnaiku/secops-detection-as-code). The YAML key selects the adjacent YARA-L file. No other catalog rules are selected. Keep the provider lock file under version control. The ten-minute correlation uses LIVE_CUSTOMIZABLE. Initial deployment and alerting are disabled. Force deletion is off.

### Pull request checks

Run from this example directory in a fresh checkout. No tenant credentials are needed for the mock plan. Provider installation requires network access.

```powershell
python test_cases.py
Set-Location terraform
terraform fmt -check
terraform init -backend=false -lockfile=readonly
terraform validate
terraform test
```

The mock plan checks the manifest and resource wiring. Test the actual YARA-L and log mappings separately as described above.

### Authorized release

Use a private, versioned GCS bucket with restricted access and a distinct state prefix per tenant and environment. Copy backend.hcl.example to backend.hcl and terraform.tfvars.example to terraform.tfvars. Replace every placeholder. Use Application Default Credentials locally or Workload Identity Federation with a protected release environment in GitHub Actions. Keep cloud credentials away from untrusted pull requests. No automated apply is installed.

```powershell
terraform init -reconfigure -backend-config=backend.hcl -lockfile=readonly
terraform plan -out=release.tfplan
terraform show release.tfplan
```

Verify tenant, rule text and deployment flags. Stop on unrelated changes or deletions. After approval run `terraform apply release.tfplan`. Treat saved plans as sensitive. Promote through reviewed changes to secops_rules.yaml, first enabled, then alerting. Repeat the plan and approval for each step. Roll back by reverting the change and reviewing a new plan. Disable a first release instead of destroying it.

### Optional exclusions

Use secops_reference_lists.yaml to declare STRING lists named approved_login_test_ips or approved_login_test_accounts. Supply matching text files in terraform/reference_lists and uncomment only the corresponding predicates in the YARA-L file. Review exclusion owners and expiry. Terraform creates managed lists before the rule. Keep the empty map and commented predicates for a deployment without exclusions.

# Deploy your first Google SecOps rule with Terraform

**Goal** — Create one disabled rule in development, verify it in SecOps, then enable monitoring and alerting in separate releases. Follow this guide with the [release workflow](../.github/workflows/secops.yaml) and [Terraform configuration](main.tf).

| Pilot setting | Value |
|---|---|
| Git family key | `idp_brute_force_single_account_lockout` |
| SecOps rule identifier | `at_least_10_blocked_login_attempts_against_one_account` |
| [Rule source](../google-secops-yaral/identity-saas/idp_brute_force_single_account_lockout.yaral) | 10 blocked logins against one account within 15 minutes |
| ATT&CK and severity | T1110.001, medium. The risk score increases with three or more distinct source IPs. |
| External lists | None |

The pilot counts blocks. A later successful sign-in is not required. The [separate login example](../examples/secops/blocked_logins_then_success/README.md) tests a different sequence.

## 1. Choose the project and tenant

Use an administrator account for initial setup. You need permission to enable APIs, manage buckets, create IAM roles, service accounts and federation resources, and configure GitHub environments. Use the project linked to your SecOps instance for this walkthrough. With one instance, keep one deployment state and use the three rule modes. Never have multiple states manage the same rule.

In Google Cloud Console, select the linked project and record its ID under **IAM & Admin → Settings**. In SecOps, check **Settings → SIEM Settings → Profile** for the SIEM customer ID (instance UUID). Confirm the exact SecOps location with your administrator. Choose an approved GCS location separately.

Run the Bash blocks in the same [Cloud Shell](https://shell.cloud.google.com/) session. Replace angle-bracket placeholders. Keep all credentials, saved plans, private lists and state out of Git.

```bash
export PROJECT_ID="<SECOPS_LINKED_PROJECT_ID>"
export SECOPS_LOCATION="<SECOPS_LOCATION>"
export SECOPS_INSTANCE="<SECOPS_INSTANCE_UUID>"
export BUCKET_LOCATION="<APPROVED_GCS_LOCATION>"
export GITHUB_REPO="adithyaramadugu-2207/siem_detections"

gcloud auth list
gcloud config set project "$PROJECT_ID"
gcloud projects describe "$PROJECT_ID" --format="table(projectId,projectNumber)"
terraform version
```

Use Terraform 1.13.5 to match CI. The Terraform roots require version 1.9 or later and below 2.0. If Terraform cannot find Application Default Credentials, authenticate with `gcloud auth application-default login` using your authorized operator account. GitHub uses short-lived OIDC credentials.

## 2. Enable APIs and prepare private state

```bash
gcloud services enable iam.googleapis.com iamcredentials.googleapis.com \
  sts.googleapis.com cloudresourcemanager.googleapis.com \
  serviceusage.googleapis.com storage.googleapis.com chronicle.googleapis.com \
  --project="$PROJECT_ID"

export BOOTSTRAP_BUCKET="${PROJECT_ID}-secops-tf-bootstrap"
export DEV_BUCKET="${PROJECT_ID}-secops-tf-dev"
```

Bucket names must be globally unique. Adjust the names if necessary. If your team already manages these resources, confirm the existing state paths and permissions before proceeding. Run the following only for new buckets.

```bash
for bucket in "$BOOTSTRAP_BUCKET" "$DEV_BUCKET"; do
  gcloud storage buckets create "gs://$bucket" --project="$PROJECT_ID" \
    --location="$BUCKET_LOCATION" --uniform-bucket-level-access \
    --public-access-prevention || break
  gcloud storage buckets update "gs://$bucket" --versioning || break
  gcloud storage buckets describe "gs://$bucket"
done
```

Verify both buckets have uniform access, public access prevention and versioning enabled. Reserve the bootstrap bucket for administrators. The development account needs access only to the dedicated development bucket. See [HashiCorp's GCS backend guide](https://developer.hashicorp.com/terraform/language/backend/gcs).

## 3. Protect GitHub environments

In [Settings → Environments](https://github.com/adithyaramadugu-2207/siem_detections/settings/environments), create `development`, `staging` and `production`. Under **Deployment branches and tags**, choose selected branches and tags and add only the branch `main`. Configure required reviewers for staging and production and prevent self-review when another reviewer is available. Protect changes to main and the release workflow. The plan digest checks consistency and does not provide independent human approval.

Leave staging and production without tenant permissions until needed. See [GitHub environment protections](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).

## 4. Bootstrap Workload Identity Federation

```bash
git clone "https://github.com/$GITHUB_REPO.git"
cd siem_detections
python3 secops/catalog.py

repo_json=$(curl -fsS "https://api.github.com/repos/$GITHUB_REPO")
export REPOSITORY_ID=$(jq -er '.id' <<<"$repo_json")
export OWNER_ID=$(jq -er '.owner.id' <<<"$repo_json")
jq '{full_name, id, owner_id: .owner.id}' <<<"$repo_json"
```

Verify the returned repository and owner before creating trust. At initial setup the repository ID was `1505838182` and the owner ID was `300782921`. The [bootstrap](bootstrap/main.tf) also pins the workflow path, main branch, manual dispatch and environment. A fork or renamed repository requires a trust review.

```bash
cd secops/bootstrap
terraform init -reconfigure \
  -backend-config="bucket=$BOOTSTRAP_BUCKET" \
  -backend-config="prefix=secops/bootstrap"
terraform fmt -check
terraform validate
terraform plan -var="project=$PROJECT_ID" \
  -var="repository_id=$REPOSITORY_ID" -var="owner_id=$OWNER_ID" \
  -out=bootstrap.tfplan
```

**Review before applying.** A fresh bootstrap should propose 12 additions across three environments. Each gets a pool, GitHub OIDC provider, service account and impersonation binding. Stop on unexpected deletions, replacements or existing unmanaged identities. Reconcile existing resources with the intended state first.

```bash
terraform apply bootstrap.tfplan
terraform output github_variables
export WIF_PROVIDER=$(terraform output -json github_variables | jq -er '.development.WIF_PROVIDER')
export DEV_SA=$(terraform output -json github_variables | jq -er '.development.WIF_SERVICE_ACCOUNT')
gcloud iam service-accounts get-iam-policy "$DEV_SA" --project="$PROJECT_ID"
```

Confirm `roles/iam.workloadIdentityUser` is bound to the expected development pool and repository. No service account JSON key is needed. See [Google's federation guide](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines).

## 5. Authorize the development account

Confirm `$DEV_SA` is the development service account. Grant object access on the dedicated development bucket.

```bash
gcloud storage buckets add-iam-policy-binding "gs://$DEV_BUCKET" \
  --member="serviceAccount:$DEV_SA" --role="roles/storage.objectAdmin"
```

Review this pilot role with your IAM administrator. It excludes deletion and reference list administration. These permissions apply to the linked project, so a service account can affect other rules there. Check any additional tenant restrictions. See [Chronicle API permissions](https://docs.cloud.google.com/chronicle/docs/reference/feature-rbac-permissions-roles).

```bash
role_file=$(mktemp)
cat > "$role_file" <<'YAML'
title: SecOps Detection Rule Deployer
description: Manage pilot detections and deployments
stage: GA
includedPermissions:
  - chronicle.rules.create
  - chronicle.rules.get
  - chronicle.rules.list
  - chronicle.rules.update
  - chronicle.rules.verifyRuleText
  - chronicle.rules.listRevisions
  - chronicle.ruleDeployments.get
  - chronicle.ruleDeployments.list
  - chronicle.ruleDeployments.update
YAML
gcloud iam roles create SecOpsRuleDeployer --project="$PROJECT_ID" --file="$role_file"
```

If the role already exists, inspect its permissions before granting it. Stop if creation or review fails.

```bash
for role in "projects/$PROJECT_ID/roles/SecOpsRuleDeployer" roles/serviceusage.serviceUsageConsumer; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:$DEV_SA" --role="$role" || break
done
gcloud projects get-iam-policy "$PROJECT_ID" --flatten="bindings[].members" \
  --filter="bindings.members:serviceAccount:$DEV_SA" --format="table(bindings.role)"
```

## 6. Add development environment variables

In GitHub, open **Settings → Environments → development → Environment variables**. Add these six variables using the corresponding Cloud Shell values. Enter actual values without shell syntax or surrounding quotes.

| GitHub variable | Cloud Shell value |
|---|---|
| `SECOPS_PROJECT` | `$PROJECT_ID` |
| `SECOPS_LOCATION` | `$SECOPS_LOCATION` |
| `SECOPS_INSTANCE` | `$SECOPS_INSTANCE` |
| `STATE_BUCKET` | `$DEV_BUCKET` without `gs://` |
| `WIF_PROVIDER` | `$WIF_PROVIDER` including the full projects/.../providers/... path |
| `WIF_SERVICE_ACCOUNT` | `$DEV_SA` |

Leave `PRIOR_BUCKET` and `LIST_URI` unset. Development has no previous stage and the pilot has no lists.

## 7. Enroll one disabled rule

Search SecOps for the internal rule identifier first. If it already exists, import the existing rule and deployment into the correct Terraform state before proceeding. Avoid creating a duplicate in the Rules Editor.

In your authenticated Git checkout, edit [development.yaml](environments/development.yaml). This example assumes the initial empty map. Preserve any existing enrollments. Use JSON syntax in this YAML file.

```json
{
  "idp_brute_force_single_account_lockout": "disabled"
}
```

From the repository root in Windows PowerShell, run the checks and review the diff. Stop if any check fails.

```powershell
python secops/catalog.py
python secops/test_release.py
git diff -- secops/environments/development.yaml
```

For a fresh pilot expect one development family and zero staging and production families. Submit the change through your normal review process. For a direct push from a clean main branch:

```powershell
git add -- secops/environments/development.yaml
git diff --cached
git commit -m "Enroll the blocked-login pilot in development with detection disabled"
git push origin main
```

Wait for the push validation to pass. Pushes do not apply Terraform.

## 8. Plan, review and apply

1. Open [Actions → SecOps catalog](https://github.com/adithyaramadugu-2207/siem_detections/actions/workflows/secops.yaml). Choose **Run workflow**, branch `main`, target `development`. Leave `approved_digest` blank.
2. Open **release → Plan and verify approval**. A fresh state should show only these two creates. Verify the tenant, committed rule and disabled mode separately because the log shows resource addresses and actions only.

```text
google_chronicle_rule.family["idp_brute_force_single_account_lockout"] create
google_chronicle_rule_deployment.family["idp_brute_force_single_account_lockout"] create
```

3. Confirm the apply step was skipped. Record the commit SHA and copy the 64-character value after `Reviewed plan digest`.
4. Run the same workflow again on the same main commit and target, this time supplying the reviewed digest. Complete any environment review. The workflow regenerates the plan, checks the digest, applies that saved plan and writes a release receipt.
5. Stop on a digest mismatch. Review a new plan for the current commit. Never approve unrelated actions.

## 9. Verify and test

In SecOps rule management, find `at_least_10_blocked_login_attempts_against_one_account`. Compare its source with Git and verify detection, alerting and archiving are all off. In Cloud Shell, verify the state and the receipt for the applied SHA.

```bash
gcloud storage ls "gs://$DEV_BUCKET/secops/development/default.tfstate"
gcloud storage ls "gs://$DEV_BUCKET/releases/development/"
```

Check authentication telemetry in UDM Search.

```text
metadata.event_type = "USER_LOGIN"
security_result.action = "BLOCK"
```

Confirm `target.user.userid` contains the account, `principal.ip` identifies the source, and BLOCK has the intended meaning. In the Rules Editor, test historical or isolated lab events without saving another rule. Use separate test windows.

| Test within 15 minutes | Expected |
|---|---|
| Nine blocks for one user | No detection |
| Ten blocks for one user from one IP | Detection, risk 60 |
| Ten blocks for one user from three distinct IPs | Detection, risk 82 |
| Five blocks each for two users | No detection |

## 10. Monitor, enable alerts and roll back

Change only the pilot value in development.yaml. Repeat the checks, Git review and two workflow runs for each change.

| Mode | Detection | Alerting |
|---|---|---|
| `disabled` | Off | Off |
| `detect` | On | Off |
| `alert` | On | On |

Start with `detect`. Review volume, password resets, cached credentials, service accounts and source attribution over representative business days. Move to `alert` after the SOC accepts the results. To stop alerts, return to `detect`. To stop detection, return to `disabled`. Keep the key enrolled. Removing it requests destruction, which the workflow blocks.

For separate tenants, configure staging and production with their own identities, private buckets and reviewers. Set `PRIOR_BUCKET` to the preceding bucket name and grant read access only to the preceding release receipt prefix. Promote the same commit through each stage. See the [release guide](README.md#promote-a-reviewed-commit) for promotion order, list inputs and rollback.

## Troubleshooting

| Symptom | First check |
|---|---|
| OIDC exchange rejected | Compare owner ID, repository ID, workflow path, branch, event and environment with bootstrap trust. |
| `iam.serviceAccounts.getAccessToken` denied | Check the development pool binding and service account email. |
| GCS permission error | Check bucket name, active identity, object permissions and backend prefix. |
| Chronicle 403 or 404 | Confirm project, region, UUID and API enablement. Inspect the exact missing permission before expanding IAM. |
| Rule compilation error | Test the committed source against your parser in SecOps. Mock plans do not compile YARA-L. |
| No families enrolled | Check the selected stage and the manifest on main. |
| Missing list entries | Confirm only the intended pilot is enrolled. Other families may require private values. |
| Apply succeeded but receipt failed | Inspect Terraform state and the tenant. Review a fresh plan before retrying the workflow. |

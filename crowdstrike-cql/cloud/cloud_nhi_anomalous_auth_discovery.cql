// Cross-Cloud NHI Abuse - Endpoint Cloud CLI Credential & Discovery Hunt
#event_simpleName=ProcessRollup2
| CommandLine=/(aws\s+(sts|iam|s3)\s+(get-caller-identity|list-|describe-)|az\s+(ad|account|role)\s+list|gcloud\s+(auth|iam|projects)\s+list)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine])

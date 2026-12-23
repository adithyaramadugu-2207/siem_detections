// Description: Curl arguments reference a mounted Kubernetes service account token as binary request data.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A service credential may be disclosed to an unintended recipient.
// Source: Linux container process creation with host, target image and arguments.
// Tuning: Verify file access and destination ownership. Exclude approved token validation workflows and avoid logging credential contents.
// MITRE ATT&CK: T1528
// Enterprise visibility: Partial
// Related YARA-L rule: review_mounted_token_upload

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)curl$/i
| CommandLine=/--data-binary\s+@\/var\/run\/secrets\//i
| CommandLine=/kubernetes\.io\/serviceaccount\/token/i
| CommandLine=/:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

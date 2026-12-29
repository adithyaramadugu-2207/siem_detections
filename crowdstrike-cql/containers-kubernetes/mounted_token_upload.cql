// Description: Curl arguments reference a mounted Kubernetes service account token as binary request data.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1528
// Technique scope: Steal Application Access Token (Partial)
// Rule name: Curl arguments reference a mounted Kubernetes service account token as binary request data
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Containers kubernetes
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: curl_arguments_reference_a_mounted_kubernetes_service_account_token_as_binary_request_data
// Severity: HIGH
// Rationale: A service credential may be disclosed to an unintended recipient.
// Source: Linux container process creation with host, target image and arguments.
// Tuning: Verify file access and destination ownership. Exclude approved token validation workflows and avoid logging credential contents.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)curl$/i
| CommandLine=/--data-binary\s+@\/var\/run\/secrets\//i
| CommandLine=/kubernetes\.io\/serviceaccount\/token/i
| CommandLine=/:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

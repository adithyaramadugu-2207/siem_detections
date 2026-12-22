// Description: Flags command lines referencing the mounted Kubernetes service account token with a file reading utility.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: k8s_service_token_read_command
// MITRE ATT&CK: T1552.001
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/\b(cat|cp|base64|head|tail)\s+.*\/var\/run\/secrets\/kubernetes\.io\/serviceaccount\/token/ | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])

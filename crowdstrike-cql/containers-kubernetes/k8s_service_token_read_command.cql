// Description: Flags command lines referencing the mounted Kubernetes service account token with a file reading utility.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1552.001
// Technique scope: Credentials In Files (Partial)
// Rule name: Command lines referencing the mounted Kubernetes service account token with a file reading utility
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Containers kubernetes
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, aid, ComputerName, ImageFileName
// Related YARA-L rule: command_lines_referencing_the_mounted_kubernetes_service_account_token_with_a_file_reading_utility
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/\b(cat|cp|base64|head|tail)\s+.*\/var\/run\/secrets\/kubernetes\.io\/serviceaccount\/token/ | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])

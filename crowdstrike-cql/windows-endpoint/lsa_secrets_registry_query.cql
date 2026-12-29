// Description: Registry console queries the LSA Secrets tree recursively or targets a current or previous secret value.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.004
// Technique scope: LSA Secrets (Direct)
// Rule name: Registry console queries the LSA Secrets tree recursively or targets a current or previous secret value
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_queries_the_lsa_secrets_tree_recursively_or_targets_a_current_or_previous_secret_value
// Severity: HIGH
// Rationale: An explicit read attempt against protected secret material can expose service credentials.
// Source: Windows process creation with full image path, original arguments and host identity.
// Tuning: Review authorized recovery and forensic collection by account and host. Check token privileges and read results.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\squery\s+"?(hklm|hkey_local_machine)\\security\\policy\\secrets(\\[^\\"]+\\(currval|oldval)"?(\s|$)|"?\s+\/s(\s|$))/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

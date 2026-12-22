// Description: Registry console queries the LSA Secrets tree recursively or targets a current or previous secret value.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An explicit read attempt against protected secret material can expose service credentials.
// Source: Windows process creation with full image path, original arguments and host identity.
// Tuning: Review authorized recovery and forensic collection by account and host. Check token privileges and read results.
// MITRE ATT&CK: T1003.004
// Enterprise visibility: Direct
// Related YARA-L rule: lsa_secrets_registry_query

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\squery\s+"?(hklm|hkey_local_machine)\\security\\policy\\secrets(\\[^\\"]+\\(currval|oldval)"?(\s|$)|"?\s+\/s(\s|$))/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

// Description: Hashcat requests an NTLM dictionary attack with an NTDS-named input.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1110.002
// Technique scope: Password Cracking (Partial)
// Rule name: Hashcat requests an NTLM dictionary attack with an NTDS-named input
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: hashcat_requests_an_ntlm_dictionary_attack_with_an_ntds_named_input
// Severity: HIGH
// Rationale: The combined options indicate attempted offline password recovery against potential directory hashes.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude authorized recovery hosts and confirm input classification without collecting hashes. Check for display-only or benchmark options.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)hashcat\.exe$/i
| CommandLine=/\s+-m\s+1000\s+/i
| CommandLine=/\s+-a\s+0\s+/i
| CommandLine=/\.ntds/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

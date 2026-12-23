// Description: Hashcat requests an NTLM dictionary attack with an NTDS-named input.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The combined options indicate attempted offline password recovery against potential directory hashes.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude authorized recovery hosts and confirm input classification without collecting hashes. Check for display-only or benchmark options.
// MITRE ATT&CK: T1110.002
// Enterprise visibility: Partial
// Related YARA-L rule: review_ntds_cracking

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)hashcat\.exe$/i
| CommandLine=/\s+-m\s+1000\s+/i
| CommandLine=/\s+-a\s+0\s+/i
| CommandLine=/\.ntds/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

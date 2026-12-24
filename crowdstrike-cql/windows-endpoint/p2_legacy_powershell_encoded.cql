// Description: PowerShell requests version two alongside hidden encoded execution.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A legacy engine request may reduce modern logging coverage.
// Source: Windows process creation with full image path, host and command line.
// Tuning: Check legacy automation and confirm actual engine startup and version.
// MITRE ATT&CK: T1689
// Enterprise visibility: Partial
// Related YARA-L rule: p2_legacy_powershell_encoded

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| CommandLine=/-Version 2/i
| CommandLine=/-EncodedCommand/i
| CommandLine=/-WindowStyle Hidden/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

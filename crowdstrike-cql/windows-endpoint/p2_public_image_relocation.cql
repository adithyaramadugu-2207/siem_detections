// Description: PowerShell references moving and launching an executable across public and temporary locations.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Relocation may remove evidence from the original delivery path.
// Source: Windows process creation with full image path, host and command line.
// Tuning: Exclude installers and verify identical digests and the actual move direction.
// MITRE ATT&CK: T1070.010
// Enterprise visibility: Partial
// Related YARA-L rule: p2_public_image_relocation

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| CommandLine=/Move-Item/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/AppData\\Local\\Temp/i
| CommandLine=/\.exe/i
| CommandLine=/Start-Process/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

// Description: A ClickOnce handler references a remote application manifest.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An external deployment manifest can trigger code execution.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review enterprise publishing endpoints and verify the signer and installation result.
// MITRE ATT&CK: T1127.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_remote_clickonce_handler

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)rundll32\.exe$/i
| CommandLine=/dfshim/i
| CommandLine=/ShOpenVerbApplication/i
| CommandLine=/https:\/\//i
| CommandLine=/\.application/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

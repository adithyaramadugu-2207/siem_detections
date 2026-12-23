// Description: PowerShell combines Base64 decoding with a managed assembly load and entry point invocation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This combination suggests in-memory execution of decoded code.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review signed deployment wrappers and test harnesses. Confirm the decoded bytes flow into the loader using script block logs.
// MITRE ATT&CK: T1620
// Enterprise visibility: Partial
// Related YARA-L rule: review_managed_memory_load

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Reflection\.Assembly\]::Load\(/i
| CommandLine=/FromBase64String\(/i
| CommandLine=/\.EntryPoint\.Invoke\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

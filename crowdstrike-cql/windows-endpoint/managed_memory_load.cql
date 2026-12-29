// Description: PowerShell combines Base64 decoding with a managed assembly load and entry point invocation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1620
// Technique scope: Reflective Code Loading (Partial)
// Rule name: PowerShell combines Base64 decoding with a managed assembly load and entry point invocation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_base64_decoding_with_a_managed_assembly_load_and_entry_point_invocation
// Severity: HIGH
// Rationale: This combination suggests in-memory execution of decoded code.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review signed deployment wrappers and test harnesses. Confirm the decoded bytes flow into the loader using script block logs.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Reflection\.Assembly\]::Load\(/i
| CommandLine=/FromBase64String\(/i
| CommandLine=/\.EntryPoint\.Invoke\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

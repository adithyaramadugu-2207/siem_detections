// Description: PowerShell references transacted file access, section creation, rollback and native process creation together.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.013
// Technique scope: Process Doppelgänging (Partial)
// Rule name: PowerShell references transacted file access, section creation, rollback and native process creation together
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_transacted_file_access_section_creation_rollback_and_native_process_creation_together
// Severity: HIGH
// Rationale: This uncommon combination suggests a process created from a transient image.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude approved interop and security tests. Verify the transaction, section backing and resulting process identity.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/CreateFileTransacted/i
| CommandLine=/NtCreateSection/i
| CommandLine=/RollbackTransaction/i
| CommandLine=/::NtCreateProcessEx\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

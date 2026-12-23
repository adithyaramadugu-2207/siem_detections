// Description: PowerShell references transacted file access, section creation, rollback and native process creation together.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This uncommon combination suggests a process created from a transient image.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude approved interop and security tests. Verify the transaction, section backing and resulting process identity.
// MITRE ATT&CK: T1055.013
// Enterprise visibility: Partial
// Related YARA-L rule: review_transaction_section_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/CreateFileTransacted/i
| CommandLine=/NtCreateSection/i
| CommandLine=/RollbackTransaction/i
| CommandLine=/::NtCreateProcessEx\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

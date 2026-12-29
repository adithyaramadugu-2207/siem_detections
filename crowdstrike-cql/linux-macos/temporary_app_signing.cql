// Description: Code signing utility requests replacement of an application signature in temporary storage using a Developer ID.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1553.002
// Technique scope: Code Signing (Partial)
// Rule name: Developer ID signature replacement on a temporary application
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: developer_id_signature_replacement_on_a_temporary_application
// Severity: HIGH
// Rationale: Unexpected signing can give a staged application a trusted identity.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Exclude approved build workers and verify the resulting certificate and artifact digest.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)codesign$/i
| CommandLine=/--force/i
| CommandLine=/--sign/i
| CommandLine=/Developer\s+ID\s+Application:/i
| CommandLine=/\/tmp\/[^"]*\.app(\s|"|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

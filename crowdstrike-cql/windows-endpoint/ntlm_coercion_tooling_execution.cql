// Description: Process arguments reference forced authentication or relay tooling.
// CVE: No specific CVE mapped
// Rule name: Process arguments reference forced authentication or relay tooling
// Prerequisites: CrowdStrike Falcon LogScale | windows-endpoint | Windows process creation with full arguments
// Related YARA-L rule: ntlm_coercion_tooling_execution
// Scope: Validate parent context and expected administrative activity.
// Severity: CRITICAL
// MITRE ATT&CK: T1187, T1557.001
// Enterprise visibility: Partial
// Tuning: Confirm tool execution and distinguish relay from coercion. Exclude authorized assessments.

#event_simpleName=ProcessRollup2
| CommandLine=/(PetitPotam|SpoolSample|DFSCoerce|ShadowCoerce|ntlmrelayx|krbrelayx)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])

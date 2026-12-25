// Description: Flags non-browser command lines referencing browser credential or session stores.
// CVE: No specific CVE mapped
// Rule name: Non-browser access or command references to browser credential and session stores
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName
// Related YARA-L rule: non_browser_access_or_command_references_to_browser_credential_and_session_stores
// Severity: CRITICAL
// MITRE ATT&CK: T1555.003, T1539
// Enterprise visibility: Partial
// Scope: Command-line evidence only. Collect file reads in the SIEM for direct database access.

#event_simpleName=ProcessRollup2 | ImageFileName!=/(chrome|msedge|firefox|brave)\.exe$/i | CommandLine=/\\User Data\\.*(Login Data|Cookies|Local State|Web Data)/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])

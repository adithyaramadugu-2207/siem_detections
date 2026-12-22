// Description: Flags non-browser command lines referencing browser credential or session stores.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: infostealer_browser_cookie_cred_access
// MITRE ATT&CK: T1555.003, T1539
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName!=/(chrome|msedge|firefox|brave)\.exe$/i | CommandLine=/\\User Data\\.*(Login Data|Cookies|Local State|Web Data)/i | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])

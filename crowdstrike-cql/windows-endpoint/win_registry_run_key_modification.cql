// Description: Flags changes to Windows Run or RunOnce persistence keys.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: win_registry_run_key_modification
// MITRE ATT&CK: T1547.001
// Enterprise visibility: Direct

#event_simpleName=/RegValueUpdate/ | RegObjectName=/\\Software\\Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce)/i | table([@timestamp, cid, ComputerName, UserName, RegObjectName, RegStringValue])

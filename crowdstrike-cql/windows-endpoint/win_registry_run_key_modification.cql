// Description: Flags changes to Windows Run or RunOnce persistence keys.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.001
// Technique scope: Registry Run Keys / Startup Folder (Direct)
// Rule name: Changes to Windows Run or RunOnce persistence keys
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: /RegValueUpdate/
// Query fields: #event_simpleName, RegObjectName, @timestamp, cid, ComputerName, UserName, RegStringValue
// Related YARA-L rule: changes_to_windows_run_or_runonce_persistence_keys
// Severity: MEDIUM
// Enterprise visibility: Direct

#event_simpleName=/RegValueUpdate/ | RegObjectName=/\\Software\\Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce)(\\|$)/i | table([@timestamp, cid, ComputerName, UserName, RegObjectName, RegStringValue])

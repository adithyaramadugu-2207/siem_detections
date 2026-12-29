// Description: Flags launch agent or launch daemon property list writes on macOS.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1543.001, T1543.004
// Technique scope: Launch Agent | Launch Daemon (Partial)
// Rule name: Launch agent or launch daemon property list writes on macOS
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: /FileWritten/
// Query fields: #event_simpleName, TargetFileName, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: launch_agent_or_launch_daemon_property_list_writes_on_macos
// Severity: MEDIUM
// Enterprise visibility: Partial

#event_simpleName=/FileWritten/ | TargetFileName=/\/Library\/(LaunchAgents|LaunchDaemons)\/.*\.plist$/i | table([@timestamp, cid, ComputerName, UserName, TargetFileName])

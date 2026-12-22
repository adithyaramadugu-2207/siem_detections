// Description: Flags launch agent or launch daemon property list writes on macOS.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: macos_launchagent_launchdaemon_persistence
// MITRE ATT&CK: T1543.001, T1543.004
// Enterprise visibility: Partial

#event_simpleName=/FileWritten/ | TargetFileName=/\/Library\/(LaunchAgents|LaunchDaemons)\/.*\.plist$/i | table([@timestamp, cid, ComputerName, UserName, TargetFileName])

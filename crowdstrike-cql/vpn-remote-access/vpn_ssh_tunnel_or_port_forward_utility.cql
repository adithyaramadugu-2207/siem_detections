// Description: Flags SSH commands requesting local, remote or dynamic forwarding.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1572
// Technique scope: Protocol Tunneling (Direct)
// Rule name: SSH commands requesting local, remote or dynamic forwarding
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | VPN and remote access
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: ssh_commands_requesting_local_remote_or_dynamic_forwarding
// Severity: MEDIUM
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | CommandLine=/ssh.*\s-[LRD]\s+/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])

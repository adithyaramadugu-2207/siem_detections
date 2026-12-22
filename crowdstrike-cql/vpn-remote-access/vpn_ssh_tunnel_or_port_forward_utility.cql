// Description: Flags SSH commands requesting local, remote or dynamic forwarding.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1572
// Severity: MEDIUM
// Related YARA-L rule: vpn_ssh_tunnel_or_port_forward_utility

#event_simpleName=ProcessRollup2 | CommandLine=/ssh.*\s-[LRD]\s+/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])

// Description: Flags launches of tunneling tools such as Chisel, Ligolo, Plink or ngrok.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1572
// Technique scope: Protocol Tunneling (Partial)
// Rule name: Launches of tunneling tools such as Chisel, Ligolo, Plink or ngrok
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | VPN and remote access
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: launches_of_tunneling_tools_such_as_chisel_ligolo_plink_or_ngrok
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(^|[\\\/])(chisel|ligolo|plink|ngrok|frpc)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])

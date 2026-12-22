// Description: Flags launches of tunneling tools such as Chisel, Ligolo, Plink or ngrok.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: vpn_rdp_tunneling_chisel_ligolo_plink
// MITRE ATT&CK: T1572
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(chisel|ligolo|plink|ngrok|frpc)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])

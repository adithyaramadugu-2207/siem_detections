// Description: Flags launches of tunneling tools such as Chisel, Ligolo, Plink or ngrok.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1572, T1090
// Severity: CRITICAL
// Related YARA-L rule: vpn_rdp_tunneling_chisel_ligolo_plink

#event_simpleName=ProcessRollup2 | ImageFileName=/(chisel|ligolo|plink|ngrok|frpc)(\.exe)?$/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])

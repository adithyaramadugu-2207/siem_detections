// Description: Certificate utility adds a temporary CER file to a root trust store.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An unapproved root can enable trusted interception.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify enterprise PKI deployment and certificate fingerprint.
// MITRE ATT&CK: T1553.004
// Enterprise visibility: Direct
// Related YARA-L rule: gap_temp_root_certificate

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)certutil\.exe$/i
| CommandLine=/-addstore/i
| CommandLine=/\s"?root"?\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.cer\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

// Description: Certificate services enumeration or tooling in process arguments.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1649
// Technique scope: Steal or Forge Authentication Certificates (Partial)
// Rule name: Certificate services enumeration or tooling in process arguments
// Prerequisites: CrowdStrike Falcon LogScale | windows-endpoint | Windows process creation with full arguments
// Related YARA-L rule: adcs_certipy_certify_enumeration
// Scope: Validate parent context and expected administrative activity.
// Severity: MEDIUM
// Enterprise visibility: Partial
// Tuning: Enumeration is a lead only. Inspect certificate operations and exclude PKI administrators.

#event_simpleName=ProcessRollup2
| CommandLine=/(Certify\.exe|certipy|ForgeCert|certutil.*-template|certutil.*-ca)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])

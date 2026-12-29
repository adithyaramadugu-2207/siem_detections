// Description: Certutil requests adding a CER file from a temporary path to a root trust store. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1553.004
// Technique scope: Install Root Certificate (Direct)
// Rule name: Certutil requests adding a CER file from a temporary path to a root trust store
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: certutil_temp_cer_root_store_add_request
// Severity: HIGH
// Rationale: An unapproved root can enable trusted interception.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify enterprise PKI deployment and certificate fingerprint.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)certutil\.exe$/i
| CommandLine=/-addstore/i
| CommandLine=/\s"?root"?\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.cer\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

// Description: Registry console requests a numbered cached domain logon value.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.005
// Technique scope: Cached Domain Credentials (Direct)
// Rule name: Registry console requests a numbered cached domain logon value
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_requests_a_numbered_cached_domain_logon_value
// Severity: HIGH
// Rationale: This protected value can contain cached domain credential material.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved forensics. Confirm access status and token privileges without exporting values.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/\\SECURITY\\Cache"?\s/i
| CommandLine=/\/v\s+"?NL\$[0-9]+"?(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

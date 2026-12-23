// Description: Registry console requests a numbered cached domain logon value.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This protected value can contain cached domain credential material.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved forensics. Confirm access status and token privileges without exporting values.
// MITRE ATT&CK: T1003.005
// Enterprise visibility: Direct
// Related YARA-L rule: priority_domain_cache_query

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/\\SECURITY\\Cache"?\s/i
| CommandLine=/\/v\s+"?NL\$[0-9]+"?(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

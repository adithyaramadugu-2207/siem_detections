// Description: Registry console assigns a signature retrieval provider to a public user path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Trust verification may load a library writable by ordinary users.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Verify provider registration, signer and actual module load.
// MITRE ATT&CK: T1553.003
// Enterprise visibility: Direct
// Related YARA-L rule: watch_sip_provider_redirect

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Cryptography\\OID\\EncodingType\s+0\\CryptSIPDllGetSignedDataMsg/i
| CommandLine=/\/v\s+Dll/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

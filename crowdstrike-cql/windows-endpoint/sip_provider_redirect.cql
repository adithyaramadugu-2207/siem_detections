// Description: Registry console assigns a signature retrieval provider to a public user path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1553.003
// Technique scope: SIP and Trust Provider Hijacking (Direct)
// Rule name: Registry console assigns a signature retrieval provider to a public user path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_assigns_a_signature_retrieval_provider_to_a_public_user_path
// Severity: HIGH
// Rationale: Trust verification may load a library writable by ordinary users.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Verify provider registration, signer and actual module load.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Cryptography\\OID\\EncodingType\s+0\\CryptSIPDllGetSignedDataMsg/i
| CommandLine=/\/v\s+Dll/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

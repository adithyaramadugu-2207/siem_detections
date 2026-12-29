// Description: Chrome policy forces an extension with a cleartext update URL.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1176.001
// Technique scope: Browser Extensions (Direct)
// Rule name: Chrome policy forces an extension with a cleartext update URL
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: chrome_policy_forces_an_extension_with_a_cleartext_update_url
// Severity: HIGH
// Rationale: Forced extensions can receive browser privileges without an interactive install.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Validate managed extension policy, extension ID, effective browser policy and publisher.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Google\\Chrome\\ExtensionInstallForcelist/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/[a-p]{32};http:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

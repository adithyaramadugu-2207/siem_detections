// Description: Chrome policy forces an extension with a cleartext update URL.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Forced extensions can receive browser privileges without an interactive install.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Validate managed extension policy, extension ID, effective browser policy and publisher.
// MITRE ATT&CK: T1176.001
// Enterprise visibility: Direct
// Related YARA-L rule: signal_extension_insecure_update

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Google\\Chrome\\ExtensionInstallForcelist/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/[a-p]{32};http:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

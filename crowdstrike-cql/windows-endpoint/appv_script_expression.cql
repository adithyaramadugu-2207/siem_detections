// Description: App-V publishing arguments reference PowerShell and a download method.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1216.002
// Technique scope: SyncAppvPublishingServer (Partial)
// Rule name: App-V publishing arguments reference PowerShell and a download method
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: app_v_publishing_arguments_reference_powershell_and_a_download_method
// Severity: HIGH
// Rationale: Publishing utilities rarely need inline script retrieval.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify management scripts and network activity.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)SyncAppvPublishingServer\.exe$/i
| CommandLine=/powershell/i
| CommandLine=/downloadstring/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

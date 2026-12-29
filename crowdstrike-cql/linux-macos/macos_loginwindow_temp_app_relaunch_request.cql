// Description: The macOS defaults utility requests a loginwindow relaunch entry referencing a temporary application. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.007
// Technique scope: Re-opened Applications (Partial)
// Rule name: The macOS defaults utility requests a loginwindow relaunch entry referencing a temporary application
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: macos_loginwindow_temp_app_relaunch_request
// Severity: HIGH
// Rationale: Session restoration may launch the application at sign-in.
// Source: macOS process creation with host, parent image, target image and arguments.
// Tuning: Verify the saved application entry, login settings and subsequent process launch. Exclude managed restore workflows.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)defaults$/i
| CommandLine=/-currentHost/i
| CommandLine=/\s+write\s+/i
| CommandLine=/com\.apple\.loginwindow/i
| CommandLine=/TALAppsToRelaunchAtLogin/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.app/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

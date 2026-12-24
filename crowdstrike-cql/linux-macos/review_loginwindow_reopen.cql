// Description: A host-specific macOS login window change references a temporary application for reopening.
// CVE: No specific CVE mapped
// Rule name: Host-specific macOS login window change references a temporary application for reopening
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: host_specific_macos_login_window_change_references_a_temporary_application_for_reopening
// Severity: HIGH
// Rationale: Session restoration may launch the application at sign-in.
// Source: macOS process creation with host, parent image, target image and arguments.
// Tuning: Verify the saved application entry, login settings and subsequent process launch. Exclude managed restore workflows.
// MITRE ATT&CK: T1547.007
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

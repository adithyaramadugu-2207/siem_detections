// Description: A web worker launches rc-update to request an OpenRC service addition to the default runlevel. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547
// Technique scope: Boot or Logon Autostart Execution (Partial)
// Rule name: A web worker launches rc-update to request an OpenRC service addition to the default runlevel
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: web_worker_openrc_default_runlevel_add_request
// Severity: MEDIUM
// Rationale: An unexpected boot registration can persist after restart. Success remains unverified.
// Enterprise visibility: Partial
// Kill chain: Installation
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude approved management portals and verify runlevel membership.
// Reference: https://attack.mitre.org/techniques/T1547/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)rc-update$/i
| ParentBaseFileName=/^(nginx|httpd|apache2|php-fpm)$/i
| CommandLine=/ default/i
| CommandLine=/ add /i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])

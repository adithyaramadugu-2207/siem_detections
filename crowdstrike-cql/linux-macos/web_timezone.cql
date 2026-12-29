// Description: A web worker directly requests the system time zone using timedatectl.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1614
// Technique scope: System Location Discovery (Partial)
// Rule name: Web worker directly requests the system time zone using timedatectl
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: web_worker_directly_requests_the_system_time_zone_using_timedatectl
// Severity: MEDIUM
// Rationale: Direct inventory from a web worker can indicate unauthorized command execution. Success remains unverified.
// Enterprise visibility: Partial
// Kill chain: Actions on Objectives
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude verified diagnostics by service and host. Check adjacent requests and process ancestry.
// Reference: https://attack.mitre.org/techniques/T1614/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)timedatectl$/i
| ParentBaseFileName=/^(nginx|httpd|apache2|php-fpm)$/i
| CommandLine=/ --property=Timezone/i
| CommandLine=/ show/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])

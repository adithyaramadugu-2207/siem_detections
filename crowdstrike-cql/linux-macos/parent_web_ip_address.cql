// Description: A web worker directly launches ip to list interface addresses.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Direct inventory from a web worker can indicate unauthorized command execution. Success remains unverified.
// MITRE ATT&CK: T1016
// Enterprise visibility: Partial
// Kill chain: Actions on Objectives
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude verified diagnostics by service and host. Check adjacent requests and process ancestry.
// Reference: https://attack.mitre.org/techniques/T1016/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)ip$/i
| ParentBaseFileName=/^(nginx|httpd|apache2|php-fpm)$/i
| CommandLine=/ addr show/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])

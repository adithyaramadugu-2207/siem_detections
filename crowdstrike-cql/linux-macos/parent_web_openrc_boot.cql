// Description: A web worker directly adds an OpenRC service to the default runlevel.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: An unexpected boot registration can persist after restart. Success remains unverified.
// MITRE ATT&CK: T1547
// Enterprise visibility: Partial
// Kill chain: Installation
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude approved management portals and verify runlevel membership.
// Reference: https://attack.mitre.org/techniques/T1547/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)rc-update$/i
| ParentBaseFileName=/^(nginx|httpd|apache2|php-fpm)$/i
| CommandLine=/ add /i
| CommandLine=/ default/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])

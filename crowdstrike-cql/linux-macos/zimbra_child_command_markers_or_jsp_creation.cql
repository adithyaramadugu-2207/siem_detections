// Description: A service on a Zimbra server launches an interpreter or transfer utility with command markers. This query covers only process creation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059, T1505.003
// Technique scope: Command and Scripting Interpreter | Web Shell (Partial)
// Rule name: Zimbra service launches an interpreter or transfer tool with command markers or creates a JSP file
// Severity: HIGH
// Enterprise visibility: Partial
// Prerequisites: Linux Zimbra hosts only. Process creation with hostname, child and parent image paths and child arguments. Process branch only. Monitor JSP creation separately.
// Related YARA-L rule: zimbra_child_command_markers_or_jsp_creation

#event_simpleName=ProcessRollup2
| event_platform=Lin
| ParentBaseFileName=/^(zmsnmptrap|snmptrapd|snmpd|postfix|java|nginx)$/i
| ImageFileName=/(^|[\\\/])(sh|bash|dash|python|python3|perl|curl|wget)$/i
| CommandLine=/(id|whoami|curl|wget|bash|base64|\/opt\/zimbra)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])

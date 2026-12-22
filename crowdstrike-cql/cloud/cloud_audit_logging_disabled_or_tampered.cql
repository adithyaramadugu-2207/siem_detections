// General: Endpoint Cloud CLI Disabling Audit Logging
#event_simpleName=ProcessRollup2
| CommandLine=/(aws\s+cloudtrail\s+(stop-logging|delete-trail)|az\s+monitor\s+diagnostic-settings\s+delete|gcloud\s+logging\s+sinks\s+delete)/i
| table([@timestamp, cid, ComputerName, UserName, CommandLine])

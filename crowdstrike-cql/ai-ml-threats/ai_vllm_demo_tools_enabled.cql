// Description: A vLLM serving process enables the built-in demo tool server with code execution capability.
// CVE: No specific CVE mapped
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: VLLM serving process enables the built-in demo tool server with code execution capability
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: vllm_serving_process_enables_the_built_in_demo_tool_server_with_code_execution_capability
// Severity: MEDIUM
// OWASP LLM 2026: LLM10
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(vllm|python([23](\.[0-9]+)?)?)(\.exe)?$/i
| CommandLine=/\bvllm(\.exe)?["\x27]?\s+serve\s+(.+\s)?--tool-server(=|\s+)demo(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

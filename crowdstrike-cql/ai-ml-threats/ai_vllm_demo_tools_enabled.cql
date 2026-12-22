// Description: A vLLM serving process enables the built-in demo tool server with code execution capability.
// CVE: No specific CVE mapped
// Severity: HIGH
// OWASP LLM 2026: LLM10
// Related YARA-L rule: ai_vllm_demo_tools_enabled
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(vllm|python([23](\.[0-9]+)?)?)(\.exe)?$/i
| CommandLine=/\bvllm(\.exe)?["\x27]?\s+serve\s+(.+\s)?--tool-server(=|\s+)demo(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])

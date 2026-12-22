// Automated Vulnerability Scanner User-Agent Burst (Nuclei/Nikto) (T1595.002)
#event_simpleName=ProcessRollup2 | ImageFileName=/(nuclei|nikto|gobuster|ffuf|nmap)(\.exe)?$/i | table([@timestamp, cid, ComputerName, CommandLine])

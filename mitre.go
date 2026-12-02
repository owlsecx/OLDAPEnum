package main

import (
	"fmt"
	"sort"
)

// ---------------------------------------------------------------------------
//  MITRE reference table (subset relevant to Batch-3 offensive tooling)
// ---------------------------------------------------------------------------

var mitreTable = map[string]string{
	"T1027":     "Obfuscated Files or Information",
	"T1027.009": "Embedded Payloads",
	"T1027.010": "Command Obfuscation",
	"T1059":     "Command and Scripting Interpreter",
	"T1059.001": "PowerShell",
	"T1059.003": "Windows Command Shell",
	"T1059.004": "Unix Shell",
	"T1059.005": "Visual Basic",
	"T1059.006": "Python",
	"T1059.007": "JavaScript",
	"T1105":     "Ingress Tool Transfer",
	"T1090":     "Proxy",
	"T1087":     "Account Discovery",
	"T1087.002": "Domain Account Discovery",
	"T1110":     "Brute Force",
	"T1110.003": "Password Spraying",
	"T1134":     "Access Token Manipulation",
	"T1134.001": "Token Impersonation/Theft",
	"T1134.002": "Create Process with Token",
	"T1134.005": "SID-History Injection",
	"T1135":     "Network Share Discovery",
	"T1548":     "Abuse Elevation Control Mechanism",
	"T1548.002": "Bypass User Account Control",
	"T1548.003": "Sudo and Sudo Caching",
	"T1558":     "Steal or Forge Kerberos Tickets",
	"T1558.003": "Kerberoasting",
	"T1558.004": "AS-REP Roasting",
	"T1611":     "Escape to Host",
	"T1210":     "Exploitation of Remote Services",
	"T1021":     "Remote Services",
	"T1021.002": "SMB/Windows Admin Shares",
	"T1069":     "Permission Groups Discovery",
	"T1482":     "Domain Trust Discovery",
	"T1078":     "Valid Accounts",
	"T1003":     "OS Credential Dumping",
	"TA0001":    "Initial Access",
	"TA0002":    "Execution",
	"TA0003":    "Persistence",
	"TA0004":    "Privilege Escalation",
	"TA0005":    "Defense Evasion",
	"TA0006":    "Credential Access",
	"TA0007":    "Discovery",
	"TA0008":    "Lateral Movement",
	"TA0010":    "Exfiltration",
	"TA0011":    "Command and Control",
}

func mitreName(id string) string {
	if n, ok := mitreTable[id]; ok {
		return n
	}
	return "technique"
}

// mitreTally counts technique IDs across findings.
func mitreTally(fs []Finding) map[string]int {
	t := map[string]int{}
	for _, f := range fs {
		for _, m := range f.Mitre {
			t[m]++
		}
	}
	return t
}

func topMitre(fs []Finding, n int) []string {
	t := mitreTally(fs)
	type kv struct {
		k string
		v int
	}
	var arr []kv
	for k, v := range t {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	var out []string
	for i, e := range arr {
		if i >= n {
			break
		}
		out = append(out, fmt.Sprintf("%s x%d (%s)", e.k, e.v, mitreName(e.k)))
	}
	return out
}

// ============================================================================
//  DOMAIN ENGINE — OLDAPEnum : LDAP/AD Enumerator (offline LDIF/CSV analyzer)
//  Parses exported LDAP/AD directory data — users, groups, ACLs, SPNs,
//  UAC flags — and surfaces kerberoastable / AS-REP / privileged / stale
//  accounts. Does NOT bind to live LDAP. MITRE T1087 / T1069
// ============================================================================

var MITRE_PRIMARY = "T1087"

var MITRE_TAGS = []string{"T1087", "T1087.002", "T1069", "T1069.002", "T1482", "T1558.003", "T1558.004", "TA0007"}

package main

import (
	"fmt"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
//  HOW TO USE screen  (MANDATORY — menu item + --howto flag)
// ---------------------------------------------------------------------------

func howtoSections() []Section {
	var secs []Section
	secs = append(secs, Section{
		Title: "LEGAL & ETHICAL WARNING",
		Lines: []string{
			APPNAME + " is an offensive-security tool for AUTHORIZED testing only.",
			"Use it solely on systems and data you own or have EXPLICIT, WRITTEN",
			"permission to assess. Unauthorized access, interception, or attack is",
			"illegal in most jurisdictions (e.g. CFAA, Computer Misuse Act, GDPR).",
			"This build performs OFFLINE analysis, parsing, planning and lab",
			"generation only; it does not attack third parties. You are solely",
			"responsible for staying within the scope of your engagement and law.",
			"Keep all artifacts, hashes and credentials in your authorized vault.",
		},
	})
	steps := domainHowtoSteps()
	secs = append(secs, Section{Title: "HOW TO USE", Lines: numbered(steps)})
	secs = append(secs, Section{
		Title: "NAVIGATION",
		Lines: []string{
			"Launch with no arguments for the interactive TUI.",
			"At each menu type the number of an option and press Enter.",
			"[H] opens Help & Usage (this screen); also available via --howto.",
			"[0] exits the current menu or the program.",
			"Every result view can be exported (txt/md/json/csv/sarif).",
			"Use --input FILE for non-interactive (CLI) analysis and export.",
		},
	})
	secs = append(secs, Section{Title: "REQUIREMENTS", Lines: domainRequirements()})
	secs = append(secs, domainHowtoNotes()...)
	secs = append(secs, Section{
		Title: "EXPORT & REPORTING",
		Lines: []string{
			"Formats: txt (console report), md (Markdown), json (machine),",
			"csv (spreadsheet), sarif (SARIF 2.1.0 for CI/code-scanning).",
			"Findings carry MITRE ATT&CK technique IDs and an A+..F grade.",
			"Example: --input data --format sarif --output report.sarif",
		},
	})
	return secs
}

func printHowto() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  HOW TO USE — "+APPNAME, CY+B))
	fmt.Println()
	renderSections(howtoSections())
}

func domainDemoResult() AnalysisResult {
	demo := strings.Join([]string{
		"dn: CN=John Doe,OU=Users,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: jdoe",
		"userPrincipalName: jdoe@corp.local",
		"userAccountControl: 512",
		"memberOf: CN=Domain Users,CN=Users,DC=corp,DC=local",
		"",
		"dn: CN=svc_backup,OU=Service,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: svc_backup",
		"userAccountControl: 4194816",
		"servicePrincipalName: HOST/backup.corp.local",
		"adminCount: 0",
		"",
		"dn: CN=svc_sql,OU=Service,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: svc_sql",
		"userAccountControl: 66048",
		"servicePrincipalName: MSSQLSvc/sql01.corp.local:1433",
		"servicePrincipalName: MSSQLSvc/sql01:1433",
		"",
		"dn: CN=legacy_scan,OU=Service,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: legacy_scan",
		"userAccountControl: 544",
		"",
		"dn: CN=fileroot$,OU=Servers,DC=corp,DC=local",
		"objectClass: computer",
		"sAMAccountName: FILEROOT$",
		"userAccountControl: 524800",
		"",
		"dn: CN=Domain Admins,CN=Users,DC=corp,DC=local",
		"objectClass: group",
		"sAMAccountName: Domain Admins",
		"member: CN=Administrator,CN=Users,DC=corp,DC=local",
		"adminCount: 1",
		"",
		"dn: CN=Administrator,CN=Users,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: Administrator",
		"objectSid: S-1-5-21-1000-2000-3000-500",
		"userAccountControl: 512",
		"adminCount: 1",
	}, "\n")
	dir := parseLDAPDirectory(demo)
	res := analyzeLDAP(dir, "demo-ldap")
	res.Notes = append(res.Notes, "Demo LDIF: AS-REP (svc_backup), Kerberoast (svc_sql), PASSWD_NOTREQD (legacy_scan), unconstrained delegation (FILEROOT$), privileged Administrator.")
	return res
}

func domainHowtoSteps() []string {
	return []string{
		"Export directory data via authorized ldapsearch/csvde/ldifde/SharpHound LDAP collection.",
		"Save as LDIF, CSV (sam,uac,spn,…), or JSON accounts array.",
		"Run OLDAPEnum --input FILE for offline analysis.",
		"Prioritize AS-REP, Kerberoast SPNs, PASSWD_NOTREQD, unconstrained delegation.",
		"Export findings; remediate flags; feed roastable accounts to OKerberang / lab cracking.",
	}
}

func domainRequirements() []string {
	return []string{
		"Offline LDIF/CSV/JSON directory export from authorized collection.",
		"No live LDAP bind required by this tool.",
		"Written authorization covering the assessed domain.",
	}
}

func domainHowtoNotes() []Section {
	return []Section{
		{Title: "KEY UAC FLAGS", Lines: []string{
			"0x0002 ACCOUNTDISABLE",
			"0x0020 PASSWD_NOTREQD",
			"0x10000 DONT_EXPIRE_PASSWORD",
			"0x80000 TRUSTED_FOR_DELEGATION (unconstrained)",
			"0x1000000 TRUSTED_TO_AUTH_FOR_DELEGATION (T2A4D)",
			"0x200000 USE_DES_KEY_ONLY",
			"0x400000 DONT_REQ_PREAUTH (AS-REP roastable)",
		}},
		{Title: "v1.1 OFFLINE FLAGS", Lines: []string{
			"--input FILE     LDIF / CSV / JSON (auto-detected)",
			"--roastable OUT  export AS-REP + Kerberoast accounts (feed OKerberang)",
			"--stale N        flag accounts with lastLogon older than N days",
			"--paths          print prioritized attack-path hints",
			"CSV header: sam,uac,spn,class,…  |  JSON: accounts array",
		}},
		{Title: "DISTINCT FROM", Lines: []string{
			"OLdapX — config / anonymous-bind auditor",
			"OAD — BloodHound misconfig auditor",
			"OKerberang — hash/ticket roast analyzer",
			"OLDAPEnum — directory CONTENTS enumerator/analyzer",
		}},
	}
}

func domainCatalogSections() []Section {
	var flags []string
	keys := make([]int, 0, len(uacFlags))
	for k := range uacFlags {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		flags = append(flags, fmt.Sprintf("0x%05X  %s", k, uacFlags[k]))
	}
	return []Section{
		{Title: "USERACCOUNTCONTROL FLAGS", Lines: flags},
		{Title: "OPERATOR NOTES", Lines: []string{
			"gMSA / MSA accounts are preferred for SPNs.",
			"Protected Users group blocks NTLM/delegation/DES.",
			"adminCount=1 sticks after group removal — clean orphaned adminSDHolder.",
			"Correlate SPN findings with OKerberang hash exports.",
			"Stale pwdLastSet + never-expires = long-lived credential risk.",
		}},
	}
}

func domainMenuItems() []MenuItem {
	return []MenuItem{
		{Label: "Decode a UAC value", Action: actionLDAPUAC},
		{Label: "UAC flag reference", Action: actionLDAPFlags},
		{Label: "Check privileged RID", Action: actionLDAPRID},
	}
}

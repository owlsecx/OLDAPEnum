package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  SELF-TEST — verifies the LDAP parser, analyzer, UAC decoder & export.
// ====================================================================

func containsFinding(fs []Finding, prefix string) bool {
	for _, f := range fs {
		if strings.HasPrefix(f.ID, prefix) {
			return true
		}
	}
	return false
}

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func runSelfTest() int {
	banner()
	fmt.Println("  " + col("⬡  Self-Test — "+APPNAME+" engine", B+CY))
	rule()
	fmt.Println()
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	// UAC decoder against the canonical flag set.
	check("decodeUAC(0x400000) = DONT_REQ_PREAUTH", containsStr(decodeUAC(0x400000), "DONT_REQ_PREAUTH"))
	check("decodeUAC(0x20) = PASSWD_NOTREQD", containsStr(decodeUAC(0x20), "PASSWD_NOTREQD"))
	check("decodeUAC(0x80000) = TRUSTED_FOR_DELEGATION", containsStr(decodeUAC(0x80000), "TRUSTED_FOR_DELEGATION"))
	check("decodeUAC(0x10200) decodes multiple flags", len(decodeUAC(0x10200)) == 2)
	check("decodeUAC(0) = empty", len(decodeUAC(0)) == 0)
	check("parseUAC reads decimal", parseUAC("66048") == 0x10200)
	check("parseUAC reads hex", parseUAC("0x400000") == 0x400000 && parseUAC(" 0X10200 ") == 0x10200)
	check("parseUAC rejects junk and negatives", parseUAC("abc") == -1 && parseUAC("-5") == -1 && parseUAC("") == -1)
	check("uacFlags has 512=NORMAL_ACCOUNT", uacFlags[0x200] == "NORMAL_ACCOUNT")

	// LDIF parser.
	ldif := strings.Join([]string{
		"dn: CN=svc_roast,OU=Svc,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: svc_roast",
		"userAccountControl: 66048",
		"servicePrincipalName: MSSQLSvc/db01.corp.local:1433",
		"",
		"dn: CN=noauth,OU=Svc,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: noauth",
		"userAccountControl: 4194816", // 0x400000 + 0x200 => DONT_REQ_PREAUTH
		"",
		"dn: CN=weak,OU=Svc,DC=corp,DC=local",
		"objectClass: user",
		"sAMAccountName: weak",
		"userAccountControl: 544", // 0x20 PASSWD_NOTREQD + 0x200
	}, "\n")
	dir := parseLDAPDirectory(ldif)
	check("parseLDAPDirectory returns a directory", dir != nil)

	res := analyzeLDAP(dir, "selftest")
	check("analyze finds a Kerberoastable SPN", containsFinding(res.Findings, "LDAP-SPN"))
	check("analyze finds an AS-REP roastable account", containsFinding(res.Findings, "LDAP-ASREP"))
	check("analyze finds a PASSWD_NOTREQD account", containsFinding(res.Findings, "LDAP-NOPWD"))

	// demo path (rich LDIF) exercises every detector.
	demo := domainDemoResult()
	finalize(&demo)
	check("demo result has findings", len(demo.Findings) > 0)
	check("demo result is graded", demo.Grade != "")
	check("demo finds unconstrained delegation", containsFinding(demo.Findings, "LDAP-DELEG"))

	// grading & severity ranking.
	check("sevRank critical > high", sevRank("critical") > sevRank("high"))
	check("sevRank high > low", sevRank("high") > sevRank("low"))
	check("gradeFromFindings('') clean = A+", gradeFromFindings(nil) == "A+")

	// export.
	js := exportJSON(&demo)
	var parsed interface{}
	check("exportJSON produces valid JSON", json.Unmarshal([]byte(js), &parsed) == nil)
	check("exportJSON is non-trivial", len(js) > 50)

	// catalog + summary hooks.
	check("domainCatalogSections non-empty", len(domainCatalogSections()) > 0)
	check("domainSummary non-empty", len(strings.TrimSpace(domainSummary())) > 0)

	// UI helpers.
	check("stripANSI removes colour", stripANSI(col("hi", CY)) == "hi")
	check("visw counts runes", visw("abc") == 3)

	// CSV & JSON directory input parse to the same accounts as LDIF.
	csvDir, eCSV := parseCSVDirectory("sam,uac,spn,class\nsvc,66048,MSSQLSvc/db:1433,user\nnoauth,4194816,,user\n")
	check("parseCSVDirectory reads rows", eCSV == nil && len(csvDir.Accounts) == 2)
	jsonDir, eJSON := parseJSONDirectory(`[{"sam":"svc","uac":66048,"spn":"MSSQLSvc/db:1433","class":"user"}]`)
	check("parseJSONDirectory reads array", eJSON == nil && len(jsonDir.Accounts) == 1)
	check("CSV account keeps SPN (service account)", csvDir.Accounts[0].ServiceAccount)

	// Roastable export.
	ro := exportRoastable(csvDir)
	check("exportRoastable lists a kerberoast line", strings.Contains(ro, "kerberoast,svc"))
	check("exportRoastable lists an asrep line", strings.Contains(ro, "asrep,noauth"))

	// Stale detection (FILETIME + ISO).
	oldFT := strconv.FormatInt((time.Now().AddDate(-2, 0, 0).Unix()+11644473600)*10000000, 10)
	days, ok := staleDays(oldFT)
	check("staleDays decodes a 2-year-old FILETIME", ok && days > 600)
	_, ok0 := staleDays("0")
	check("staleDays rejects zero", !ok0)
	dISO, okISO := staleDays("2000-01-01")
	check("staleDays parses an ISO date", okISO && dISO > 9000)

	// Attack-path hints.
	var privDir ldapDirectory
	privDir.Accounts = []ldapAccount{{SAM: "svc_sql", ServiceAccount: true, SPNs: []string{"x"}, AdminCount: true}}
	hints := attackPathHints(&privDir)
	check("attackPathHints flags roastable+privileged as CRITICAL", len(hints) == 1 && strings.Contains(hints[0], "CRITICAL"))

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}

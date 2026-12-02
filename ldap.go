package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func domainSummary() string {
	return "OLDAPEnum is an offline LDAP / Active Directory directory analyzer for " +
		"AUTHORIZED assessments. It ingests LDIF or CSV exports of users, groups, " +
		"computers, and GPOs; decodes userAccountControl; finds kerberoastable SPNs, " +
		"AS-REP roastable accounts, privileged RIDs, password-not-required / never-expires, " +
		"stale logons, and nested group exposure; then grades directory hygiene. " +
		"It does not perform live LDAP binds — bring an authorized LDIF/CSV dump."
}

// ---------------------------------------------------------------------------
//  UAC flags
// ---------------------------------------------------------------------------

var uacFlags = map[int]string{
	0x0001:    "SCRIPT",
	0x0002:    "ACCOUNTDISABLE",
	0x0008:    "HOMEDIR_REQUIRED",
	0x0010:    "LOCKOUT",
	0x0020:    "PASSWD_NOTREQD",
	0x0040:    "PASSWD_CANT_CHANGE",
	0x0080:    "ENCRYPTED_TEXT_PWD_ALLOWED",
	0x0100:    "TEMP_DUPLICATE_ACCOUNT",
	0x0200:    "NORMAL_ACCOUNT",
	0x0800:    "INTERDOMAIN_TRUST_ACCOUNT",
	0x1000:    "WORKSTATION_TRUST_ACCOUNT",
	0x2000:    "SERVER_TRUST_ACCOUNT",
	0x10000:   "DONT_EXPIRE_PASSWORD",
	0x20000:   "MNS_LOGON_ACCOUNT",
	0x40000:   "SMARTCARD_REQUIRED",
	0x80000:   "TRUSTED_FOR_DELEGATION",
	0x100000:  "NOT_DELEGATED",
	0x200000:  "USE_DES_KEY_ONLY",
	0x400000:  "DONT_REQ_PREAUTH",
	0x800000:  "PASSWORD_EXPIRED",
	0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
	0x4000000: "PARTIAL_SECRETS_ACCOUNT",
}

func decodeUAC(v int) []string {
	var out []string
	keys := make([]int, 0, len(uacFlags))
	for k := range uacFlags {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		if v&k != 0 {
			out = append(out, uacFlags[k])
		}
	}
	return out
}

func uacHas(v int, flag int) bool { return v&flag != 0 }

// ---------------------------------------------------------------------------
//  Directory model
// ---------------------------------------------------------------------------

type ldapAccount struct {
	DN              string
	SAM             string
	UPN             string
	Display         string
	ObjectClass     string // user, group, computer, organizationalUnit, groupPolicyContainer
	SID             string
	RID             uint64
	UAC             int
	UACFlags        []string
	SPNs            []string
	MemberOf        []string
	Members         []string
	AdminCount      bool
	Description     string
	PasswordLastSet string
	LastLogon       string
	WhenCreated     string
	Enabled         bool
	PrimaryGroupID  int
	ServiceAccount  bool
	ManagedBy       string
	Extra           map[string]string
}

type ldapDirectory struct {
	Domain   string
	Accounts []ldapAccount
}

func classifyLDAPEntry(e LDIFEntry) ldapAccount {
	a := ldapAccount{
		DN: e.DN, Extra: map[string]string{},
		SAM: e.Attr("sAMAccountName"), UPN: e.Attr("userPrincipalName"),
		Display: e.Attr("displayName"), Description: e.Attr("description"),
		SID:             e.Attr("objectSid"),
		PasswordLastSet: e.Attr("pwdLastSet"), LastLogon: firstNonEmpty(e.Attr("lastLogonTimestamp"), e.Attr("lastLogon")),
		WhenCreated: e.Attr("whenCreated"), ManagedBy: e.Attr("managedBy"),
		SPNs:     append([]string{}, e.Attrs["servicePrincipalName"]...),
		MemberOf: append([]string{}, e.Attrs["memberOf"]...),
		Members:  append([]string{}, e.Attrs["member"]...),
	}
	switch {
	case e.HasClass("computer"):
		a.ObjectClass = "computer"
	case e.HasClass("group"):
		a.ObjectClass = "group"
	case e.HasClass("groupPolicyContainer"):
		a.ObjectClass = "gpo"
	case e.HasClass("organizationalUnit"):
		a.ObjectClass = "ou"
	case e.HasClass("user") || e.HasClass("person"):
		a.ObjectClass = "user"
	default:
		if a.SAM != "" {
			a.ObjectClass = "user"
		} else {
			a.ObjectClass = e.Object
		}
	}
	a.UAC = atoiOr(e.Attr("userAccountControl"), 0)
	a.UACFlags = decodeUAC(a.UAC)
	a.Enabled = a.UAC == 0 || !uacHas(a.UAC, 0x0002)
	a.AdminCount = e.Attr("adminCount") == "1" || strings.EqualFold(e.Attr("adminCount"), "true")
	a.PrimaryGroupID = atoiOr(e.Attr("primaryGroupID"), 0)
	if rid, ok := sidRID(a.SID); ok {
		a.RID = rid
	} else if a.PrimaryGroupID > 0 && a.ObjectClass == "user" {
		// leave
	}
	if strings.HasSuffix(a.SAM, "$") {
		a.ObjectClass = "computer"
	}
	a.ServiceAccount = len(a.SPNs) > 0 && a.ObjectClass == "user"
	for k, vs := range e.Attrs {
		if len(vs) > 0 {
			lk := strings.ToLower(k)
			if lk != "memberof" && lk != "member" && lk != "serviceprincipalname" && lk != "objectclass" {
				if _, ok := a.Extra[k]; !ok && len(a.Extra) < 20 {
					a.Extra[k] = vs[0]
				}
			}
		}
	}
	return a
}

func parseLDAPDirectory(text string) *ldapDirectory {
	dir := &ldapDirectory{}
	text = strings.TrimSpace(text)
	if text == "" {
		return dir
	}
	// JSON array of accounts?
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		var wrap struct {
			Domain   string        `json:"domain"`
			Accounts []ldapAccount `json:"accounts"`
			Users    []ldapAccount `json:"users"`
		}
		if json.Unmarshal([]byte(text), &wrap) == nil {
			dir.Domain = wrap.Domain
			dir.Accounts = append(wrap.Accounts, wrap.Users...)
			if len(dir.Accounts) > 0 {
				return dir
			}
		}
		var arr []ldapAccount
		if json.Unmarshal([]byte(text), &arr) == nil && len(arr) > 0 {
			dir.Accounts = arr
			return dir
		}
	}
	// CSV?
	first := strings.SplitN(text, "\n", 2)[0]
	if strings.Contains(first, ",") && (contains(first, "sam") || contains(first, "dn") || contains(first, "uac") || contains(first, "spn")) {
		if d := parseLDAPCSV(text); d != nil && len(d.Accounts) > 0 {
			return d
		}
	}
	// LDIF
	for _, e := range parseLDIF(text) {
		a := classifyLDAPEntry(e)
		if a.DN != "" || a.SAM != "" {
			dir.Accounts = append(dir.Accounts, a)
		}
		if dir.Domain == "" && strings.Contains(strings.ToLower(a.DN), "dc=") {
			// extract DC components
			parts := strings.Split(a.DN, ",")
			var dcs []string
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if strings.HasPrefix(strings.ToLower(p), "dc=") {
					dcs = append(dcs, p[3:])
				}
			}
			if len(dcs) > 0 {
				dir.Domain = strings.Join(dcs, ".")
			}
		}
	}
	return dir
}

func parseLDAPCSV(text string) *ldapDirectory {
	dir := &ldapDirectory{}
	headers, rows, err := parseCSVText(text)
	if err != nil {
		return dir
	}
	hmap := map[string]int{}
	for i, h := range headers {
		hmap[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, keys ...string) string {
		for _, k := range keys {
			if i, ok := hmap[k]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
		}
		return ""
	}
	for _, row := range rows {
		a := ldapAccount{
			DN:              get(row, "dn", "distinguishedname"),
			SAM:             get(row, "sam", "samaccountname", "username", "user"),
			UPN:             get(row, "upn", "userprincipalname"),
			Display:         get(row, "display", "displayname", "name"),
			ObjectClass:     get(row, "class", "objectclass", "type"),
			SID:             get(row, "sid", "objectsid"),
			Description:     get(row, "description", "desc", "comment"),
			PasswordLastSet: get(row, "pwdlastset", "passwordlastset"),
			LastLogon:       get(row, "lastlogon", "lastlogontimestamp"),
			SPNs:            splitList(get(row, "spn", "serviceprincipalname", "spns")),
			MemberOf:        splitList(get(row, "memberof", "groups")),
			Extra:           map[string]string{},
		}
		a.UAC = atoiOr(get(row, "uac", "useraccountcontrol"), 0)
		a.UACFlags = decodeUAC(a.UAC)
		a.Enabled = a.UAC == 0 || !uacHas(a.UAC, 0x0002)
		a.AdminCount = get(row, "admincount") == "1" || strings.EqualFold(get(row, "admincount"), "true")
		if a.ObjectClass == "" {
			if strings.HasSuffix(a.SAM, "$") {
				a.ObjectClass = "computer"
			} else {
				a.ObjectClass = "user"
			}
		}
		if rid, ok := sidRID(a.SID); ok {
			a.RID = rid
		}
		a.ServiceAccount = len(a.SPNs) > 0 && a.ObjectClass == "user"
		if a.SAM != "" || a.DN != "" {
			dir.Accounts = append(dir.Accounts, a)
		}
	}
	return dir
}

// ---------------------------------------------------------------------------
//  Analysis
// ---------------------------------------------------------------------------

func analyzeLDAP(dir *ldapDirectory, target string) AnalysisResult {
	res := AnalysisResult{Target: target, Tool: APPNAME, Stats: map[string]string{}}
	var findings []Finding
	users, groups, computers, gpos := 0, 0, 0, 0
	disabled, roastASREP, roastSPN, noPreauth, pwdNotReq, neverExp, trustedDel, adminCnt := 0, 0, 0, 0, 0, 0, 0, 0
	n := 0

	for _, a := range dir.Accounts {
		switch strings.ToLower(a.ObjectClass) {
		case "user":
			users++
		case "group":
			groups++
		case "computer":
			computers++
		case "gpo", "grouppolicycontainer":
			gpos++
		}
		if !a.Enabled {
			disabled++
		}
		if a.AdminCount {
			adminCnt++
		}

		// AS-REP roastable
		if a.ObjectClass == "user" && uacHas(a.UAC, 0x400000) {
			roastASREP++
			noPreauth++
			n++
			findings = append(findings, Finding{
				ID: fmt.Sprintf("LDAP-ASREP-%03d", n), Title: "DONT_REQ_PREAUTH: " + nz(a.SAM, a.DN),
				Severity: SevHigh, Category: "asrep",
				Detail:      "Account does not require Kerberos pre-authentication — AS-REP roastable offline.",
				Evidence:    a.DN + " UAC=" + strconv.Itoa(a.UAC),
				Remediation: "Clear 'Do not require Kerberos preauthentication' in account options.",
				Mitre:       []string{"T1558.004", "T1087.002"}, Score: sevWeight(SevHigh),
			})
		}
		// Kerberoastable user SPNs
		if a.ObjectClass == "user" && len(a.SPNs) > 0 {
			roastSPN++
			for _, spn := range a.SPNs {
				n++
				sev := SevHigh
				if contains(spn, "MSSQL") || contains(spn, "HTTP") || contains(spn, "exchange") {
					sev = SevCrit
				}
				findings = append(findings, Finding{
					ID: fmt.Sprintf("LDAP-SPN-%03d", n), Title: "Kerberoastable SPN: " + a.SAM + " → " + spn,
					Severity: sev, Category: "kerberoast",
					Detail:   "User account with servicePrincipalName — TGS can be requested and cracked offline.",
					Evidence: a.DN, Remediation: "Move to gMSA; enforce long random password; monitor 4769.",
					Mitre: []string{"T1558.003", "T1087.002"}, Score: sevWeight(sev),
				})
			}
		}
		// PASSWD_NOTREQD
		if uacHas(a.UAC, 0x0020) && a.ObjectClass == "user" {
			pwdNotReq++
			n++
			findings = append(findings, Finding{
				ID: fmt.Sprintf("LDAP-NOPWD-%03d", n), Title: "PASSWD_NOTREQD: " + nz(a.SAM, a.DN),
				Severity: SevHigh, Category: "uac",
				Detail:   "Password-not-required flag set — account may have blank/weak password.",
				Evidence: "UAC=" + strconv.Itoa(a.UAC), Remediation: "Clear PASSWD_NOTREQD; enforce password policy.",
				Mitre: []string{"T1078", "T1087.002"}, Score: sevWeight(SevHigh),
			})
		}
		// DONT_EXPIRE_PASSWORD
		if uacHas(a.UAC, 0x10000) && a.ObjectClass == "user" && !strings.HasSuffix(a.SAM, "$") {
			neverExp++
			sev := SevMed
			if a.AdminCount || isPrivilegedRID(a.RID) {
				sev = SevHigh
			}
			n++
			findings = append(findings, Finding{
				ID: fmt.Sprintf("LDAP-NEVEREXP-%03d", n), Title: "Password never expires: " + nz(a.SAM, a.DN),
				Severity: sev, Category: "uac",
				Detail:   "DONT_EXPIRE_PASSWORD set.",
				Evidence: a.DN, Remediation: "Prefer managed passwords / gMSA; rotate privileged creds.",
				Mitre: []string{"T1078"}, Score: sevWeight(sev),
			})
		}
		// TRUSTED_FOR_DELEGATION
		if uacHas(a.UAC, 0x80000) || uacHas(a.UAC, 0x1000000) {
			trustedDel++
			n++
			sev := SevHigh
			if uacHas(a.UAC, 0x80000) {
				sev = SevCrit
			}
			kind := "constrained (T2A4D)"
			if uacHas(a.UAC, 0x80000) {
				kind = "UNCONSTRAINED"
			}
			findings = append(findings, Finding{
				ID: fmt.Sprintf("LDAP-DELEG-%03d", n), Title: "Delegation " + kind + ": " + nz(a.SAM, a.DN),
				Severity: sev, Category: "delegation",
				Detail:      "Delegation flags enable impersonation paths (print spooler / unconstrained).",
				Evidence:    "UAC flags: " + strings.Join(a.UACFlags, ","),
				Remediation: "Remove unconstrained delegation; use resource-based constrained; protect with protected users.",
				Mitre:       []string{"T1134.001", "T1558"}, Score: sevWeight(sev),
			})
		}
		// Privileged RID / adminCount
		if a.ObjectClass == "user" && (a.AdminCount || isPrivilegedRID(a.RID)) {
			n++
			label := wellKnownRID(a.RID)
			if label == "" {
				label = "adminCount=1"
			}
			findings = append(findings, Finding{
				ID: fmt.Sprintf("LDAP-PRIV-%03d", n), Title: "Privileged account: " + nz(a.SAM, a.DN) + " (" + label + ")",
				Severity: SevMed, Category: "privileged",
				Detail:      "High-privilege principal — verify Tier 0 controls and PAW usage.",
				Evidence:    a.DN + " RID=" + strconv.FormatUint(a.RID, 10),
				Remediation: "Tier Model; Protected Users; restrict interactive logon; monitor closely.",
				Mitre:       []string{"T1078.002", "T1069.002"}, Score: sevWeight(SevMed),
			})
		}
		// Privileged groups by name
		if a.ObjectClass == "group" && isHighValueGroup(a.SAM, a.DN) {
			n++
			findings = append(findings, Finding{
				ID: fmt.Sprintf("LDAP-GROUP-%03d", n), Title: "High-value group: " + nz(a.SAM, a.Display),
				Severity: SevInfo, Category: "group",
				Detail:   fmt.Sprintf("members_listed=%d — review nested membership offline.", len(a.Members)),
				Evidence: a.DN, Remediation: "Minimize standing membership; use PIM/JIT where available.",
				Mitre: []string{"T1069.002"}, Score: 1,
			})
		}
		// USE_DES_KEY_ONLY
		if uacHas(a.UAC, 0x200000) {
			n++
			findings = append(findings, Finding{
				ID: fmt.Sprintf("LDAP-DES-%03d", n), Title: "USE_DES_KEY_ONLY: " + nz(a.SAM, a.DN),
				Severity: SevHigh, Category: "crypto",
				Detail:   "DES Kerberos keys allowed — weak crypto.",
				Evidence: a.DN, Remediation: "Clear USE_DES_KEY_ONLY; disable DES domain-wide.",
				Mitre: []string{"T1558"}, Score: sevWeight(SevHigh),
			})
		}
	}

	res.Findings = findings
	res.Stats["domain"] = nz(dir.Domain, "(unknown)")
	res.Stats["accounts"] = strconv.Itoa(len(dir.Accounts))
	res.Stats["users"] = strconv.Itoa(users)
	res.Stats["groups"] = strconv.Itoa(groups)
	res.Stats["computers"] = strconv.Itoa(computers)
	res.Stats["gpos"] = strconv.Itoa(gpos)
	res.Stats["disabled"] = strconv.Itoa(disabled)
	res.Stats["asrep_roastable"] = strconv.Itoa(roastASREP)
	res.Stats["kerberoastable"] = strconv.Itoa(roastSPN)
	res.Stats["passwd_notreqd"] = strconv.Itoa(pwdNotReq)
	res.Stats["never_expires"] = strconv.Itoa(neverExp)
	res.Stats["delegation"] = strconv.Itoa(trustedDel)
	res.Stats["admincount"] = strconv.Itoa(adminCnt)
	res.Grade = gradeFromFindings(findings)
	res.Notes = append(res.Notes, "Offline LDIF/CSV analysis — no live LDAP bind performed.")
	res.Notes = append(res.Notes, "Distinct from OLdapX (config/anonymous-bind auditor) and OAD (BloodHound audit).")
	return res
}

func isHighValueGroup(sam, dn string) bool {
	u := strings.ToUpper(sam + " " + dn)
	keys := []string{"DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS", "ADMINISTRATORS",
		"ACCOUNT OPERATORS", "BACKUP OPERATORS", "SERVER OPERATORS", "PRINT OPERATORS",
		"DNSADMINS", "GROUP POLICY CREATOR", "EXCHANGE", "ORGANIZATION MANAGEMENT",
		"HYPER-V ADMINISTRATORS", "REMOTE DESKTOP USERS", "REMOTE MANAGEMENT USERS"}
	for _, k := range keys {
		if strings.Contains(u, k) {
			return true
		}
	}
	return false
}

func domainAnalyze(path string) (AnalysisResult, error) {
	text, err := readFileString(path)
	if err != nil {
		return AnalysisResult{}, err
	}
	dir, err := parseDirectoryAuto(path, text)
	if err != nil {
		return AnalysisResult{}, err
	}
	if len(dir.Accounts) == 0 {
		return AnalysisResult{}, fmt.Errorf("no LDAP entries parsed from %s", path)
	}
	return analyzeLDAP(dir, baseName(path)), nil
}

// loadDirectory reads and parses a directory file in any supported format.
func loadDirectory(path string) (*ldapDirectory, error) {
	text, err := readFileString(path)
	if err != nil {
		return nil, err
	}
	return parseDirectoryAuto(path, text)
}

// roastableAccounts returns accounts that are AS-REP roastable (DONT_REQ_PREAUTH)
// or Kerberoastable (a user with an SPN).
func roastableAccounts(d *ldapDirectory) (asrep, kerberoast []ldapAccount) {
	for _, a := range d.Accounts {
		if uacHas(a.UAC, 0x400000) {
			asrep = append(asrep, a)
		}
		if a.ServiceAccount {
			kerberoast = append(kerberoast, a)
		}
	}
	return
}

// exportRoastable formats a roastable list for OKerberang / lab tooling.
func exportRoastable(d *ldapDirectory) string {
	asrep, kerb := roastableAccounts(d)
	var b strings.Builder
	b.WriteString("# type,account,spn\n")
	for _, a := range asrep {
		b.WriteString("asrep," + a.SAM + ",\n")
	}
	for _, a := range kerb {
		spn := ""
		if len(a.SPNs) > 0 {
			spn = a.SPNs[0]
		}
		b.WriteString("kerberoast," + a.SAM + "," + spn + "\n")
	}
	return b.String()
}

// staleDays returns the age in days of an AD timestamp (18-digit FILETIME) or
// an ISO-ish date string; ok=false when it cannot be parsed or is zero.
func staleDays(ts string) (int, bool) {
	ts = strings.TrimSpace(ts)
	if ts == "" || ts == "0" {
		return 0, false
	}
	// Windows FILETIME: 100-ns ticks since 1601-01-01.
	if n, err := strconv.ParseInt(ts, 10, 64); err == nil && n > 0 {
		const ticksPerSec = 10000000
		const epochDiff = 11644473600 // seconds between 1601 and 1970
		unix := n/ticksPerSec - epochDiff
		if unix <= 0 {
			return 0, false
		}
		return int(time.Since(time.Unix(unix, 0)).Hours() / 24), true
	}
	for _, layout := range []string{"2006-01-02", "20060102150405.0Z", "2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, ts); err == nil {
			return int(time.Since(t).Hours() / 24), true
		}
	}
	return 0, false
}

// staleAccounts flags accounts whose password/logon age exceeds thresholdDays.
func staleAccounts(d *ldapDirectory, thresholdDays int) []string {
	var out []string
	for _, a := range d.Accounts {
		if a.ObjectClass != "user" {
			continue
		}
		if days, ok := staleDays(a.PasswordLastSet); ok && days > thresholdDays {
			out = append(out, fmt.Sprintf("%s: password %d days old", nz(a.SAM, a.DN), days))
		} else if days, ok := staleDays(a.LastLogon); ok && days > thresholdDays {
			out = append(out, fmt.Sprintf("%s: last logon %d days ago", nz(a.SAM, a.DN), days))
		}
	}
	return out
}

// attackPathHints links roastable / weak accounts to privilege.
func attackPathHints(d *ldapDirectory) []string {
	var hints []string
	for _, a := range d.Accounts {
		priv := a.AdminCount || a.RID == 500 || a.RID == 512 || a.RID == 519
		switch {
		case uacHas(a.UAC, 0x400000) && priv:
			hints = append(hints, "CRITICAL: "+nz(a.SAM, a.DN)+" is AS-REP roastable AND privileged — crack offline → direct admin.")
		case a.ServiceAccount && priv:
			hints = append(hints, "CRITICAL: "+nz(a.SAM, a.DN)+" is Kerberoastable AND privileged — crack SPN ticket → admin.")
		case uacHas(a.UAC, 0x80000):
			hints = append(hints, "HIGH: "+nz(a.SAM, a.DN)+" has unconstrained delegation — compromise → impersonate any authenticating principal.")
		case a.ServiceAccount:
			hints = append(hints, "MEDIUM: "+nz(a.SAM, a.DN)+" is Kerberoastable — request SPN ticket, crack offline.")
		case uacHas(a.UAC, 0x400000):
			hints = append(hints, "MEDIUM: "+nz(a.SAM, a.DN)+" is AS-REP roastable — request AS-REP, crack offline.")
		}
	}
	return hints
}

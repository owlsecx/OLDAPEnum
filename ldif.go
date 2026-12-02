package main

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
//  Minimal LDIF parser (shared by AD/LDAP tools)
// ---------------------------------------------------------------------------

type LDIFEntry struct {
	DN     string
	Attrs  map[string][]string
	Object string // first objectClass
}

func parseLDIF(text string) []LDIFEntry {
	var out []LDIFEntry
	var cur *LDIFEntry
	flush := func() {
		if cur != nil && cur.DN != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	lines := strings.Split(text, "\n")
	var cont string
	for _, raw := range lines {
		if strings.HasPrefix(raw, " ") && cont != "" {
			cont += strings.TrimPrefix(raw, " ")
			continue
		}
		if cont != "" {
			applyLDIFLine(&cur, cont)
			cont = ""
		}
		if strings.TrimSpace(raw) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "version:") {
			continue
		}
		cont = strings.TrimRight(raw, "\r")
	}
	if cont != "" {
		applyLDIFLine(&cur, cont)
	}
	flush()
	return out
}

func applyLDIFLine(cur **LDIFEntry, line string) {
	if strings.HasPrefix(line, "dn:") {
		if *cur == nil {
			*cur = &LDIFEntry{Attrs: map[string][]string{}}
		}
		(*cur).DN = strings.TrimSpace(strings.TrimPrefix(line, "dn:"))
		if strings.HasPrefix((*cur).DN, ":") { // base64 dn
			(*cur).DN = strings.TrimSpace(strings.TrimPrefix((*cur).DN, ":"))
			if d, err := base64.StdEncoding.DecodeString((*cur).DN); err == nil {
				(*cur).DN = string(d)
			}
		}
		return
	}
	if *cur == nil {
		*cur = &LDIFEntry{Attrs: map[string][]string{}}
	}
	i := strings.Index(line, ":")
	if i < 0 {
		return
	}
	attr := strings.TrimSpace(line[:i])
	val := strings.TrimSpace(line[i+1:])
	if strings.HasPrefix(val, ":") { // base64
		val = strings.TrimSpace(strings.TrimPrefix(val, ":"))
		if d, err := base64.StdEncoding.DecodeString(val); err == nil {
			val = string(d)
		}
	} else if strings.HasPrefix(val, "<") {
		// URL reference; keep as-is
	}
	(*cur).Attrs[attr] = append((*cur).Attrs[attr], val)
	if strings.EqualFold(attr, "objectClass") && (*cur).Object == "" {
		(*cur).Object = val
	}
}

func (e LDIFEntry) HasClass(c string) bool {
	for _, v := range e.Attrs["objectClass"] {
		if strings.EqualFold(v, c) {
			return true
		}
	}
	return false
}

func (e LDIFEntry) Attr(name string) string {
	vs := e.Attrs[name]
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

// ---------------------------------------------------------------------------
//  CSV helpers
// ---------------------------------------------------------------------------

func parseCSVText(text string) (headers []string, rows [][]string, err error) {
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	all, err := r.ReadAll()
	if err != nil {
		return nil, nil, err
	}
	if len(all) == 0 {
		return nil, nil, nil
	}
	return all[0], all[1:], nil
}

func rowMap(headers, row []string) map[string]string {
	m := map[string]string{}
	for i, h := range headers {
		if i < len(row) {
			m[h] = row[i]
		}
	}
	return m
}

// ====================================================================
//  v1.1 — CSV/JSON directory input, roastable export, stale accounts,
//         attack-path hints
// ====================================================================

// multiValAttrs are directory attributes that may carry several values.
var multiValAttrs = map[string]bool{
	"serviceprincipalname": true, "memberof": true, "member": true, "objectclass": true,
}

// entryFromMap turns a flat key→value record (CSV row / JSON object) into an
// LDIFEntry so it can reuse the existing classifier. Multi-valued attributes
// may be separated by ';' or '|'.
func entryFromMap(m map[string]string) LDIFEntry {
	e := LDIFEntry{Attrs: map[string][]string{}}
	for k, v := range m {
		if v == "" {
			continue
		}
		lk := strings.ToLower(k)
		key := k
		switch lk {
		case "dn":
			e.DN = v
			continue
		case "sam", "samaccountname":
			key = "sAMAccountName"
		case "uac", "useraccountcontrol":
			key = "userAccountControl"
		case "spn", "spns", "serviceprincipalname":
			key = "servicePrincipalName"
		case "class", "objectclass":
			key = "objectClass"
		case "admincount":
			key = "adminCount"
		}
		if multiValAttrs[strings.ToLower(key)] || strings.ContainsAny(v, ";|") {
			parts := strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == '|' })
			for _, p := range parts {
				if p = strings.TrimSpace(p); p != "" {
					e.Attrs[key] = append(e.Attrs[key], p)
				}
			}
		} else {
			e.Attrs[key] = append(e.Attrs[key], v)
		}
	}
	if oc := e.Attrs["objectClass"]; len(oc) > 0 {
		e.Object = oc[0]
	}
	if e.DN == "" {
		if sam := e.Attr("sAMAccountName"); sam != "" {
			e.DN = "CN=" + sam
		}
	}
	return e
}

func dirFromEntries(entries []LDIFEntry) *ldapDirectory {
	d := &ldapDirectory{}
	for _, e := range entries {
		d.Accounts = append(d.Accounts, classifyLDAPEntry(e))
	}
	return d
}

// parseCSVDirectory reads a header-row CSV into a directory.
func parseCSVDirectory(text string) (*ldapDirectory, error) {
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("CSV needs a header row and at least one record")
	}
	head := rows[0]
	var entries []LDIFEntry
	for _, row := range rows[1:] {
		m := map[string]string{}
		for i, h := range head {
			if i < len(row) {
				m[h] = row[i]
			}
		}
		entries = append(entries, entryFromMap(m))
	}
	return dirFromEntries(entries), nil
}

// parseJSONDirectory reads a JSON array of account objects into a directory.
func parseJSONDirectory(text string) (*ldapDirectory, error) {
	var arr []map[string]interface{}
	if err := json.Unmarshal([]byte(text), &arr); err != nil {
		// allow {"accounts":[...]}
		var wrap struct {
			Accounts []map[string]interface{} `json:"accounts"`
		}
		if err2 := json.Unmarshal([]byte(text), &wrap); err2 != nil || len(wrap.Accounts) == 0 {
			return nil, fmt.Errorf("expected a JSON array of accounts (or {\"accounts\":[...]})")
		}
		arr = wrap.Accounts
	}
	var entries []LDIFEntry
	for _, obj := range arr {
		m := map[string]string{}
		for k, v := range obj {
			switch t := v.(type) {
			case string:
				m[k] = t
			case float64:
				m[k] = strconv.FormatFloat(t, 'f', -1, 64)
			case bool:
				if t {
					m[k] = "1"
				}
			case []interface{}:
				var ps []string
				for _, x := range t {
					ps = append(ps, fmt.Sprintf("%v", x))
				}
				m[k] = strings.Join(ps, ";")
			}
		}
		entries = append(entries, entryFromMap(m))
	}
	return dirFromEntries(entries), nil
}

// parseDirectoryAuto dispatches on file extension / content shape.
func parseDirectoryAuto(path, text string) (*ldapDirectory, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return parseJSONDirectory(text)
	case ".csv":
		return parseCSVDirectory(text)
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		if d, err := parseJSONDirectory(text); err == nil && len(d.Accounts) > 0 {
			return d, nil
		}
	}
	return parseLDAPDirectory(text), nil
}

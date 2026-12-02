package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
//  Interactive TUI
// ---------------------------------------------------------------------------

func interactive() {
	for {
		items := []string{
			"Run DEMO (synthetic walkthrough)",
			"Analyze an input file",
			"Reference catalog",
		}
		dm := domainMenuItems()
		for _, m := range dm {
			items = append(items, m.Label)
		}
		items = append(items,
			"View last result",
			"Export last result",
			"HOW TO USE",
			"About / MITRE mapping",
		)
		choice := menu("MAIN MENU — "+TAGLINE, items)
		switch strings.ToLower(choice) {
		case "0", "00", "q", "exit", "":
			clear()
			okMsg("Stay authorized. Goodbye.")
			return
		case "h", "help", "?":
			printHowto()
			pause()
		case "1":
			res := domainDemoResult()
			finalize(&res)
			lastResult = &res
			renderResult(&res)
			pause()
		case "2":
			actionAnalyze()
		case "3":
			clear()
			banner()
			fmt.Println("  " + col("⬡  REFERENCE CATALOG", CY+B))
			fmt.Println()
			renderSections(domainCatalogSections())
			pause()
		default:
			handleDynamicChoice(choice, dm)
		}
	}
}

// handleDynamicChoice resolves menu numbers for domain items and trailing items.
func handleDynamicChoice(choice string, dm []MenuItem) {
	n, err := strconv.Atoi(choice)
	if err != nil {
		errMsg("invalid selection")
		pause()
		return
	}
	base := 3 // first three fixed items
	if n > base && n <= base+len(dm) {
		dm[n-base-1].Action()
		return
	}
	idx := n - base - len(dm)
	switch idx {
	case 1: // view last
		if lastResult == nil {
			warnMsg("no result yet — run DEMO or analyze a file first")
			pause()
			return
		}
		renderResult(lastResult)
		pause()
	case 2: // export last
		actionExport()
	case 3: // howto
		printHowto()
		pause()
	case 4: // about
		actionAbout()
	default:
		errMsg("invalid selection")
		pause()
	}
}

func actionAnalyze() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  ANALYZE INPUT", CY+B))
	fmt.Println()
	p := prompt("path to input file")
	if p == "" {
		warnMsg("cancelled")
		pause()
		return
	}
	res, err := domainAnalyze(p)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	finalize(&res)
	lastResult = &res
	renderResult(&res)
	pause()
}

func actionExport() {
	if lastResult == nil {
		warnMsg("no result yet — run DEMO or analyze a file first")
		pause()
		return
	}
	clear()
	banner()
	fmt.Println("  " + col("⬡  EXPORT LAST RESULT", CY+B))
	fmt.Println()
	f := prompt("format txt|md|json|csv|sarif")
	if f == "" {
		f = "txt"
	}
	o := prompt("output file (blank = screen)")
	*flFormat = f
	*flOutput = o
	if o == "" {
		var data string
		switch strings.ToLower(f) {
		case "md":
			data = exportMD(lastResult)
		case "json":
			data = exportJSON(lastResult)
		case "csv":
			data = exportCSV(lastResult)
		case "sarif":
			data = exportSARIF(lastResult)
		default:
			data = exportTXT(lastResult)
		}
		fmt.Println()
		fmt.Println(data)
	} else {
		emitExport(lastResult)
	}
	pause()
}

func actionAbout() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  ABOUT", CY+B))
	fmt.Println()
	for _, ln := range wrap(domainSummary(), 64) {
		fmt.Println("   " + col(ln, W))
	}
	fmt.Println()
	fmt.Println("  " + col("⬡  MITRE ATT&CK", CY+B))
	fmt.Println("   primary : " + col(MITRE_PRIMARY+"  "+mitreName(MITRE_PRIMARY), W))
	for _, t := range MITRE_TAGS {
		fmt.Println("   " + col(pad(t, 12), CY) + col(mitreName(t), GY))
	}
	fmt.Println()
	fmt.Println("  " + col("author khaled.s.haddad  ·  owlsec.org  ·  "+VERSION, GY))
	pause()
}

func actionLDAPUAC() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  DECODE UAC", CY+B))
	fmt.Println()
	v := atoiOr(prompt("userAccountControl (int or 0xHEX)"), -1)
	if strings.HasPrefix(strings.ToLower(prompt("")), "") {
		// already got v; allow hex via strconv
	}
	raw := prompt("value again if hex (or blank to use previous int)")
	if raw != "" {
		if strings.HasPrefix(strings.ToLower(raw), "0x") {
			n, err := strconv.ParseInt(raw[2:], 16, 64)
			if err == nil {
				v = int(n)
			}
		} else {
			v = atoiOr(raw, v)
		}
	}
	if v < 0 {
		warnMsg("invalid")
		pause()
		return
	}
	okMsg(fmt.Sprintf("UAC=%d (0x%X)", v, v))
	for _, f := range decodeUAC(v) {
		info(f)
	}
	pause()
}

func actionLDAPFlags() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  UAC FLAGS", CY+B))
	fmt.Println()
	keys := make([]int, 0, len(uacFlags))
	for k := range uacFlags {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	rows := [][]string{}
	for _, k := range keys {
		rows = append(rows, []string{fmt.Sprintf("0x%X", k), strconv.Itoa(k), uacFlags[k]})
	}
	table([]string{"Hex", "Dec", "Flag"}, rows)
	pause()
}

func actionLDAPRID() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  RID / SID", CY+B))
	fmt.Println()
	s := prompt("SID or RID number")
	if rid, ok := sidRID(s); ok {
		okMsg(fmt.Sprintf("RID=%d %s privileged=%v", rid, wellKnownRID(rid), isPrivilegedRID(rid)))
	} else if n := atoiOr(s, -1); n >= 0 {
		okMsg(fmt.Sprintf("RID=%d %s privileged=%v", n, wellKnownRID(uint64(n)), isPrivilegedRID(uint64(n))))
	} else {
		warnMsg("not a SID/RID")
	}
	pause()
}

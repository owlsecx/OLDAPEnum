// OLDAPEnum — LDAP/AD Enumerator
// OWL Batch-3 offensive security toolkit.
// Author : khaled.s.haddad    Website : owlsec.org
// Language: Go (standard library only; static, CGO-free build).
// AUTHORIZED TESTING ONLY. See --howto for the legal & ethical warning.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OLDAPEnum"

const SUITE = "Owl Offensive Suite"

const TAGLINE = "LDAP/AD Enumerator"

const SUBLINE = "Users · Groups · Computers · GPO · Trusts · ACLs · Kerberos attrs (offline)"

const VERSION = "1.1"

const CATEGORY = "OAttack"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ---------------------------------------------------------------------------
//  Global flags / state
// ---------------------------------------------------------------------------

var (
	flHelp    = flag.Bool("help", false, "show rich usage help and exit")
	flH       = flag.Bool("h", false, "alias for --help")
	flVersion = flag.Bool("version", false, "print version and exit")
	flHowto   = flag.Bool("howto", false, "show the HOW TO USE screen and exit")
	flDemo    = flag.Bool("demo", false, "run a self-contained synthetic demonstration")
	flInput   = flag.String("input", "", "path to an input file to analyze")
	flPath    = flag.String("path", "", "alias for --input (subject path/file)")
	flTarget  = flag.String("target", "", "logical target name/label for the report")
	flFormat  = flag.String("format", "txt", "export format: txt|md|json|csv|sarif")
	flOutput  = flag.String("output", "", "write export to FILE instead of stdout")
	flNoColor = flag.Bool("no-color", false, "disable ANSI colors")
	flCatalog = flag.Bool("catalog", false, "print the built-in reference catalog and exit")
	flList    = flag.Bool("list", false, "alias for --catalog")
	flQuiet   = flag.Bool("quiet", false, "suppress banner in CLI export mode")
	flSelf    = flag.Bool("selftest", false, "run built-in self-tests and exit")
	flRoast   = flag.Bool("roastable", false, "export AS-REP/Kerberoastable accounts (for OKerberang)")
	flStale   = flag.Int("stale", 0, "list accounts with password/logon older than N days")
	flPaths   = flag.Bool("paths", false, "print attack-path hints (roastable → privilege)")
)

var lastResult *AnalysisResult

// ---------------------------------------------------------------------------
//  main
// ---------------------------------------------------------------------------

func main() {
	flag.Usage = usage
	flag.Parse()

	if *flNoColor {
		noColor = true
	}

	switch {
	case *flHelp || *flH:
		usage()
		return
	case *flVersion:
		fmt.Printf("%s %s  (author khaled.s.haddad, owlsec.org)\n", APPNAME, VERSION)
		return
	case *flSelf:
		os.Exit(runSelfTest())
	case *flHowto:
		printHowto()
		return
	case *flCatalog || *flList:
		printCatalog()
		return
	case *flDemo:
		res := domainDemoResult()
		finalize(&res)
		lastResult = &res
		if !*flQuiet {
			renderResult(&res)
		}
		if *flOutput != "" || *flFormat != "txt" {
			emitExport(&res)
		}
		return
	}

	in := firstNonEmpty(*flInput, *flPath)
	// v1.1 sub-modes operate on the loaded directory.
	if in != "" && (*flRoast || *flStale > 0 || *flPaths) {
		dir, err := loadDirectory(in)
		if err != nil {
			errMsg("load failed: " + err.Error())
			os.Exit(1)
		}
		if *flRoast {
			out := exportRoastable(dir)
			if *flOutput != "" {
				if err := os.WriteFile(*flOutput, []byte(out), 0644); err != nil {
					errMsg(err.Error())
				} else {
					okMsg("Wrote " + *flOutput)
				}
			} else {
				fmt.Print(out)
			}
		}
		if *flStale > 0 {
			st := staleAccounts(dir, *flStale)
			if len(st) == 0 {
				fmt.Printf("# no accounts older than %d days\n", *flStale)
			}
			for _, s := range st {
				fmt.Println(s)
			}
		}
		if *flPaths {
			for _, h := range attackPathHints(dir) {
				fmt.Println(h)
			}
		}
		return
	}
	if in != "" {
		res, err := domainAnalyze(in)
		if err != nil {
			errMsg("analysis failed: " + err.Error())
			os.Exit(1)
		}
		finalize(&res)
		lastResult = &res
		if !*flQuiet {
			renderResult(&res)
		}
		emitExport(&res)
		return
	}

	// No actionable flags -> interactive TUI.
	interactive()
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
//  Usage / help
// ---------------------------------------------------------------------------

func usage() {
	if !*flQuiet {
		banner()
	}
	fmt.Println("  " + col("USAGE", CY+B))
	fmt.Printf("    %s [flags]\n", strings.ToLower(APPNAME))
	fmt.Println()
	fmt.Println("  " + col("DESCRIPTION", CY+B))
	for _, ln := range wrap(domainSummary(), 68) {
		fmt.Println("    " + ln)
	}
	fmt.Println()
	fmt.Println("  " + col("CORE FLAGS", CY+B))
	helpRow("-h, --help", "show this rich usage help")
	helpRow("--version", "print version and exit")
	helpRow("--howto", "show the HOW TO USE screen (legal, steps, nav)")
	helpRow("--demo", "run a self-contained synthetic demonstration")
	helpRow("--catalog, --list", "print the built-in reference catalog")
	helpRow("--input FILE", "analyze FILE (also --path)")
	helpRow("--target NAME", "label the engagement/target in the report")
	helpRow("--format FMT", "export format: txt|md|json|csv|sarif")
	helpRow("--output FILE", "write export to FILE (default stdout)")
	helpRow("--no-color", "disable ANSI colors")
	helpRow("--quiet", "suppress banner in export mode")
	helpRow("--roastable", "export AS-REP/Kerberoastable accounts (feeds OKerberang)")
	helpRow("--stale N", "list accounts with password/logon older than N days")
	helpRow("--paths", "print attack-path hints (roastable → privilege)")
	fmt.Println()
	fmt.Println("  " + col("INPUT FORMATS", CY+B))
	fmt.Println("    LDIF (default), CSV (header row: sam,uac,spn,class,…), or a JSON")
	fmt.Println("    array of account objects — detected by extension/content.")
	fmt.Println()
	fmt.Println("  " + col("EXAMPLES", CY+B))
	fmt.Printf("    %s                      # interactive cyan TUI\n", strings.ToLower(APPNAME))
	fmt.Printf("    %s --input export.ldif --format sarif --output out.sarif\n", strings.ToLower(APPNAME))
	fmt.Printf("    %s --input dir.csv --roastable --output roast.csv\n", strings.ToLower(APPNAME))
	fmt.Printf("    %s --input dir.json --stale 180\n", strings.ToLower(APPNAME))
	fmt.Printf("    %s --input export.ldif --paths\n", strings.ToLower(APPNAME))
	fmt.Println()
	fmt.Println("  " + col("MITRE ATT&CK", CY+B))
	fmt.Println("    primary: " + MITRE_PRIMARY + "  (" + mitreName(MITRE_PRIMARY) + ")")
	fmt.Println("    " + strings.Join(MITRE_TAGS, ", "))
	fmt.Println()
	line(64)
	fmt.Println("  " + col("Authorized testing only. See --howto for the legal warning.", GY))
}

func helpRow(a, b string) {
	fmt.Printf("    %s %s\n", col(pad(a, 22), W), col(b, GY))
}

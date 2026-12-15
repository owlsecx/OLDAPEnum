package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// ---------------------------------------------------------------------------
//  Domain utilities shared by every tool (entropy, hashing, encoders, text)
// ---------------------------------------------------------------------------

// shannonEntropy returns bits/byte (0..8) for a byte slice.
func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	ent := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func entropyVerdict(e float64) string {
	switch {
	case e >= 7.5:
		return "very high (encrypted/packed/compressed)"
	case e >= 6.5:
		return "high (encoded/compressed)"
	case e >= 5.0:
		return "moderate (mixed/base64-ish)"
	case e >= 3.0:
		return "low (plain text/code)"
	default:
		return "very low (repetitive/structured)"
	}
}

func b64Encode(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func b64Decode(s string) (string, error) {
	d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return string(d), err
}

func hexEncode(s string) string { return hex.EncodeToString([]byte(s)) }

func gzipB64(s string) string {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte(s))
	w.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func md5Hex(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

func sha1Hex(s string) string { h := sha1.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

func sha256Hex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// utf16leB64 encodes a string as UTF-16LE then base64 (PowerShell -EncodedCommand).
func utf16leB64(s string) string {
	var buf bytes.Buffer
	for _, r := range s {
		if r < 0x10000 {
			buf.WriteByte(byte(r))
			buf.WriteByte(byte(r >> 8))
		} else {
			r -= 0x10000
			hi := 0xD800 + (r >> 10)
			lo := 0xDC00 + (r & 0x3FF)
			buf.WriteByte(byte(hi))
			buf.WriteByte(byte(hi >> 8))
			buf.WriteByte(byte(lo))
			buf.WriteByte(byte(lo >> 8))
		}
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func xorBytes(data []byte, key []byte) []byte {
	if len(key) == 0 {
		return data
	}
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ key[i%len(key)]
	}
	return out
}

// classifyCharset reports character-class composition of a string.
func classifyCharset(s string) (lower, upper, digit, space, punct int) {
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			lower++
		case unicode.IsUpper(r):
			upper++
		case unicode.IsDigit(r):
			digit++
		case unicode.IsSpace(r):
			space++
		default:
			punct++
		}
	}
	return
}

func randHex(n int) string {
	const h = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = h[rand.Intn(16)]
	}
	return string(b)
}

func randID(prefix string) string {
	return prefix + "-" + randHex(6)
}

// ---------------------------------------------------------------------------
//  Small text/formatting helpers
// ---------------------------------------------------------------------------

func nz(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func nzPrefix(prefix, s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return prefix + s
}

func mdEsc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func wrap(s string, width int) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	words := strings.Fields(s)
	var lines []string
	cur := ""
	for _, w := range words {
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func readFileLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines, sc.Err()
}

func readFileString(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

func baseName(p string) string { return filepath.Base(p) }

func mustInt(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func reFind(pattern, s string) []string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	return re.FindStringSubmatch(s)
}

func reAll(pattern, s string) [][]string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	return re.FindAllStringSubmatch(s, -1)
}

func contains(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

// ---------------------------------------------------------------------------
//  Binary read helpers (little/big endian) for protocol parsers.
// ---------------------------------------------------------------------------

func u16LE(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off : off+2])
}

func u32LE(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off : off+4])
}

func u16BE(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.BigEndian.Uint16(b[off : off+2])
}

func u32BE(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.BigEndian.Uint32(b[off : off+4])
}

func hexDump(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	var sb strings.Builder
	for i := 0; i < len(b); i += 16 {
		end := i + 16
		if end > len(b) {
			end = len(b)
		}
		sb.WriteString(fmt.Sprintf("%08x  ", i))
		for j := i; j < i+16; j++ {
			if j < end {
				sb.WriteString(fmt.Sprintf("%02x ", b[j]))
			} else {
				sb.WriteString("   ")
			}
		}
		sb.WriteString(" |")
		for j := i; j < end; j++ {
			c := b[j]
			if c >= 32 && c < 127 {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
//  Generic parsing & text helpers (shared by domain engines)
// ---------------------------------------------------------------------------

func parseKVLine(line, sep string) (string, string, bool) {
	i := strings.Index(line, sep)
	if i < 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+len(sep):]), true
}

// tokenizeArgs splits a command line honoring simple single/double quotes.
func tokenizeArgs(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	inTok := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inTok = true
		case r == '\'' || r == '"':
			quote = r
			inTok = true
		case r == ' ' || r == '\t':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}

func splitList(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	var out []string
	for _, x := range f {
		x = strings.TrimSpace(x)
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

// parseUAC reads a userAccountControl value given as decimal ("66048")
// or hex ("0x10200"). It returns -1 if the input is not a valid value.
func parseUAC(s string) int {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32)
	if err != nil {
		return -1
	}
	return int(n)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func pct(part, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(part) * 100.0 / float64(total)
}

func trimQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func rot13(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

const b32alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

func base32Encode(data []byte) string {
	var sb strings.Builder
	var buf uint64
	var bits int
	for _, b := range data {
		buf = (buf << 8) | uint64(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			sb.WriteByte(b32alpha[(buf>>uint(bits))&0x1f])
		}
	}
	if bits > 0 {
		sb.WriteByte(b32alpha[(buf<<uint(5-bits))&0x1f])
	}
	for sb.Len()%8 != 0 {
		sb.WriteByte('=')
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
//  Hash format detectors (NTLM / Kerberos / Unix)
// ---------------------------------------------------------------------------

type hashKind struct {
	Name   string
	Mode   string // hashcat mode
	Sample string
	Re     *regexp.Regexp
}

var hashKinds = []hashKind{
	{"NTLM", "1000", "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0", regexp.MustCompile(`(?i)^[0-9a-f]{32}:[0-9a-f]{32}$`)},
	{"NTLM-hash-only", "1000", "31d6cfe0d16ae931b73c59d7e0c089c0", regexp.MustCompile(`(?i)^[0-9a-f]{32}$`)},
	{"NetNTLMv1", "5500", "user::domain:LMRESP:NTRESP:challenge", regexp.MustCompile(`^[^:]+:[^:]*:[^:]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]+$`)},
	{"NetNTLMv2", "5600", "user::domain:challenge:response:blob", regexp.MustCompile(`^[^:]+:[^:]*:[^:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:.+`)},
	{"Kerberos-23-TGS", "13100", "$krb5tgs$23$*user$realm$spn*$checksum$edata", regexp.MustCompile(`(?i)^\$krb5tgs\$23\$`)},
	{"Kerberos-18-TGS", "19700", "$krb5tgs$18$user$realm$*spn*$checksum$edata", regexp.MustCompile(`(?i)^\$krb5tgs\$18\$`)},
	{"Kerberos-17-TGS", "19600", "$krb5tgs$17$user$realm$*spn*$checksum$edata", regexp.MustCompile(`(?i)^\$krb5tgs\$17\$`)},
	{"Kerberos-23-ASREP", "18200", "$krb5asrep$23$user@realm$hash", regexp.MustCompile(`(?i)^\$krb5asrep\$23\$`)},
	{"Kerberos-18-ASREP", "19800", "$krb5asrep$18$user@realm$hash", regexp.MustCompile(`(?i)^\$krb5asrep\$18\$`)},
	{"md5crypt", "500", "$1$salt$hash", regexp.MustCompile(`^\$1\$[^$]+\$[./0-9A-Za-z]{22}$`)},
	{"sha256crypt", "7400", "$5$salt$hash", regexp.MustCompile(`^\$5\$(rounds=\d+\$)?[^$]+\$[./0-9A-Za-z]{43}$`)},
	{"sha512crypt", "1800", "$6$salt$hash", regexp.MustCompile(`^\$6\$(rounds=\d+\$)?[^$]+\$[./0-9A-Za-z]{86}$`)},
	{"bcrypt", "3200", "$2y$10$...", regexp.MustCompile(`^\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}$`)},
	{"yescrypt", "n/a", "$y$j9T$...", regexp.MustCompile(`^\$y\$`)},
	{"LM", "3000", "aad3b435b51404eeaad3b435b51404ee", regexp.MustCompile(`(?i)^[0-9a-f]{32}$`)},
	{"mscash2", "2100", "$DCC2$10240#user#hash", regexp.MustCompile(`(?i)^\$DCC2\$\d+#.+#[0-9a-f]{32}$`)},
	{"krb5pa-23", "7500", "$krb5pa$23$user$realm$salt$hash", regexp.MustCompile(`(?i)^\$krb5pa\$23\$`)},
	{"krb5pa-18", "19900", "$krb5pa$18$user$realm$salt$hash", regexp.MustCompile(`(?i)^\$krb5pa\$18\$`)},
}

func detectHash(line string) *hashKind {
	line = strings.TrimSpace(line)
	for i := range hashKinds {
		if hashKinds[i].Re.MatchString(line) {
			return &hashKinds[i]
		}
	}
	return nil
}

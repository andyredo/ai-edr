package ai

import (
	"encoding/base64"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"
)

// Heuristic is the result of the cheap local scorer.
type Heuristic struct {
	Score   int      `json:"score"` // 0-100
	Reasons []string `json:"reasons"`
	Entropy float64  `json:"entropy"`
	Decoded []string `json:"decoded_blobs,omitempty"` // decoded base64 snippets (untrusted)
}

type hrule struct {
	re     *regexp.Regexp
	weight int
	reason string
}

func hr(expr string, w int, reason string) hrule {
	return hrule{regexp.MustCompile(expr), w, reason}
}

var heurRules = []hrule{
	hr(`(?i)\b(powershell|pwsh)(\.exe)?\b.*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}`, 40, "PowerShell encoded command (-enc)"),
	hr(`(?i)\b(iex|invoke-expression)\b`, 25, "Invoke-Expression / IEX"),
	hr(`(?i)frombase64string|\[convert\]::frombase64`, 25, "FromBase64String decoding"),
	hr(`(?i)downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer|invoke-restmethod`, 20, "in-script download primitive"),
	hr(`(?i)\s-(nop|noprofile)\b`, 8, "PowerShell -NoProfile"),
	hr(`(?i)\s-w(indowstyle)?\s+hidden`, 15, "hidden window"),
	hr(`(?i)\s-(ep|executionpolicy)\s+bypass`, 12, "execution policy bypass"),
	hr(`(?i)\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b`, 45, "curl|sh remote script execution"),
	hr(`(?i)base64\s+(-d|--decode|-D)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`, 40, "base64-decoded payload piped to shell"),
	hr(`(?i)\bcertutil(\.exe)?\b.*-(urlcache|decode|verifyctl)`, 30, "certutil download/decode (LOLBin)"),
	hr(`(?i)\bmshta(\.exe)?\b.*(https?:|vbscript:|javascript:)`, 35, "mshta remote/script execution (LOLBin)"),
	hr(`(?i)\brundll32(\.exe)?\b.*(javascript:|shell32\.dll,\s*shellexec_rundll|mshtml)`, 30, "rundll32 script/proxy execution (LOLBin)"),
	hr(`(?i)\bregsvr32(\.exe)?\b.*(/i:https?|scrobj\.dll)`, 35, "regsvr32 Squiblydoo (LOLBin)"),
	hr(`(?i)\bbitsadmin(\.exe)?\b.*/transfer`, 25, "bitsadmin transfer (LOLBin)"),
	hr(`(?i)\bwmic(\.exe)?\b.*process\s+call\s+create`, 25, "WMI remote process creation"),
	hr(`(?i)\bmsiexec(\.exe)?\b.*https?://`, 25, "msiexec remote package"),
	hr(`(?i)/dev/tcp/|\bnc(at)?\b.*\s-e\s|\bbash\s+-i\s+>&|\bsocat\b.*exec:`, 50, "reverse shell pattern"),
	hr(`(?i)vssadmin(\.exe)?\b.*delete\s+shadows|wbadmin\b.*delete|bcdedit\b.*recoveryenabled\s+no`, 55, "backup/shadow copy destruction (ransomware)"),
	hr(`(?i)mimikatz|sekurlsa|invoke-kerberoast|procdump.*lsass|comsvcs\.dll.*minidump`, 50, "credential dumping tooling"),
	hr(`(?i)(\+\s*['"][^'"]{1,3}['"]\s*){6,}`, 15, "string concatenation obfuscation"),
	hr("(?i)(`[a-z]){4,}", 15, "backtick obfuscation"),
	hr(`(?i)(\[char\]\s*\d+\s*[,+]?\s*){4,}|(chr\(\d+\)\s*&?\s*){4,}`, 15, "character-code obfuscation"),
	hr(`(?i)-join\s*['"]{2}|-replace\s+['"][^'"]+['"]\s*,\s*['"]['"]`, 10, "join/replace obfuscation"),
	hr(`(?i)\bchmod\s+(\+x|[0-7]*7[0-7]*)\s+/(tmp|dev/shm|var/tmp)/`, 20, "executable staged in world-writable dir"),
	hr(`(?i)(/tmp|/dev/shm|/var/tmp)/\.[a-z0-9_]+`, 10, "hidden file in temp dir"),
	hr(`(?i)\bcrontab\b.*(curl|wget|base64)|\bschtasks\b.*/create.*(powershell|cmd|mshta|http)`, 25, "persistence with download/exec"),
	hr(`(?i)\bamsi(utils)?\b.*(initfailed|setvalue)|amsiscanbuffer`, 40, "AMSI bypass"),
	hr(`(?i)add-mppreference\s+-exclusionpath|set-mppreference\s+-disable`, 35, "Defender tampering"),
}

var b64Re = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

// Shannon returns the Shannon entropy in bits per byte.
func Shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// Score runs the local heuristics on a command line or script excerpt.
func Score(text string) Heuristic {
	h := Heuristic{Entropy: Shannon(text)}
	score := 0
	for _, r := range heurRules {
		if r.re.MatchString(text) {
			score += r.weight
			h.Reasons = append(h.Reasons, r.reason)
		}
	}
	for _, blob := range b64Re.FindAllString(text, 8) {
		if dec := decodeBlob(blob); dec != "" {
			h.Decoded = append(h.Decoded, dec)
			low := strings.ToLower(dec)
			if strings.Contains(low, "http") || strings.Contains(low, "powershell") || strings.Contains(low, "invoke-") || strings.Contains(low, "/bin/sh") {
				score += 25
				h.Reasons = append(h.Reasons, "base64 blob decodes to executable content")
			}
		}
	}
	if len(b64Re.FindAllString(text, 1)) > 0 && len(text) > 100 {
		score += 10
		h.Reasons = append(h.Reasons, "long base64 blob")
	}
	if len(text) > 200 && h.Entropy > 5.2 {
		score += 15
		h.Reasons = append(h.Reasons, "high entropy content")
	}
	if score > 100 {
		score = 100
	}
	h.Score = score
	sort.Strings(h.Reasons)
	h.Reasons = dedupe(h.Reasons)
	return h
}

func dedupe(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// decodeBlob returns a printable decoding (UTF-16LE as used by PowerShell
// -enc, or UTF-8), truncated, or "" if it does not look like text.
func decodeBlob(s string) string {
	b, err := base64.StdEncoding.DecodeString(pad(s))
	if err != nil || len(b) < 8 {
		return ""
	}
	cands := []string{string(b)}
	if len(b)%2 == 0 {
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		cands = append([]string{string(utf16.Decode(u))}, cands...)
	}
	for _, c := range cands {
		if printable(c) {
			if len(c) > 500 {
				c = c[:500]
			}
			return Clean(c, 500)
		}
	}
	return ""
}

func pad(s string) string {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return s
}

func printable(s string) bool {
	total, ok := 0, 0
	for _, r := range s {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r < 0x7f) {
			ok++
		}
		if total >= 2000 {
			break
		}
	}
	return total > 0 && float64(ok)/float64(total) > 0.9
}

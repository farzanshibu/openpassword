package native

import (
	"cmp"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var hasScheme = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)

// special schemes of the WHATWG URL standard, whose host names are case-insensitive
var specialSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "file": true}

// hostname is items.ts hostname: the host of a website address, without "www.", or the address itself when it
// isn't one. (Unlike browsers, international domain names are not converted to punycode.)
func hostname(raw string) string {
	s := raw
	if !hasScheme.MatchString(s) {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return raw
	}
	h := u.Hostname()
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if specialSchemes[strings.ToLower(u.Scheme)] {
		h = strings.ToLower(h)
	}
	return strings.TrimPrefix(h, "www.")
}

var hasSchemeColon = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*:`)

// normalizeURL is items.ts normalizeUrl: https:// is added to an address without a scheme.
func normalizeURL(u string) string {
	u = jsTrim(u)
	if u == "" || hasSchemeColon.MatchString(u) {
		return u
	}
	return "https://" + u
}

// collate orders names as the apps do (localeCompare with sensitivity "base" and numeric ordering), approximately:
// case and accents are ignored, digits compare as numbers, punctuation comes before digits and digits before letters.
func collate(a, b string) int {
	ka, kb := []rune(collateKey(a)), []rune(collateKey(b))
	i, j := 0, 0
	for i < len(ka) && j < len(kb) {
		ra, rb := ka[i], kb[j]
		ca, cb := collateClass(ra), collateClass(rb)
		if ca != cb {
			return cmp.Compare(ca, cb)
		}
		if ca == 1 {
			// numbers: compare the runs of digits by value
			si, sj := i, j
			for i < len(ka) && unicode.IsDigit(ka[i]) {
				i++
			}
			for j < len(kb) && unicode.IsDigit(kb[j]) {
				j++
			}
			na := strings.TrimLeft(string(ka[si:i]), "0")
			nb := strings.TrimLeft(string(kb[sj:j]), "0")
			if c := cmp.Compare(len(na), len(nb)); c != 0 {
				return c
			}
			if c := strings.Compare(na, nb); c != 0 {
				return c
			}
			continue
		}
		if ra != rb {
			return cmp.Compare(ra, rb)
		}
		i++
		j++
	}
	return cmp.Compare(len(ka)-i, len(kb)-j)
}

// collateVariant is localeCompare without options (vault order): like collate, then accents, then lower case
// before upper case.
func collateVariant(a, b string) int {
	if c := collate(a, b); c != 0 {
		return c
	}
	if c := strings.Compare(jsLower(a), jsLower(b)); c != 0 {
		return c
	}
	ra, rb := []rune(a), []rune(b)
	for i := 0; i < len(ra) && i < len(rb); i++ {
		ua, ub := unicode.IsUpper(ra[i]), unicode.IsUpper(rb[i])
		if ua != ub {
			if ua {
				return 1
			}
			return -1
		}
	}
	return strings.Compare(a, b)
}

func collateClass(r rune) int {
	switch {
	case unicode.IsDigit(r):
		return 1
	case unicode.IsLetter(r):
		return 2
	}
	return 0
}

func collateKey(s string) string {
	var b strings.Builder
	for _, r := range nfkd(s) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		b.WriteRune(r)
	}
	return jsLower(b.String())
}

// decodeUTF8 is TextDecoder("utf-8").decode: a leading byte order mark is dropped and each invalid sequence becomes
// one U+FFFD (the WHATWG Encoding standard's decoder).
func decodeUTF8(b []byte) string {
	if utf8.Valid(b) {
		return strings.TrimPrefix(string(b), "\ufeff")
	}
	var out strings.Builder
	need, seen := 0, 0
	lower, upper := byte(0x80), byte(0xBF)
	var cp rune
	for i := 0; i < len(b); i++ {
		c := b[i]
		if need == 0 {
			switch {
			case c <= 0x7F:
				out.WriteByte(c)
			case c >= 0xC2 && c <= 0xDF:
				need, cp = 1, rune(c&0x1F)
			case c >= 0xE0 && c <= 0xEF:
				if c == 0xE0 {
					lower = 0xA0
				} else if c == 0xED {
					upper = 0x9F
				}
				need, cp = 2, rune(c&0x0F)
			case c >= 0xF0 && c <= 0xF4:
				if c == 0xF0 {
					lower = 0x90
				} else if c == 0xF4 {
					upper = 0x8F
				}
				need, cp = 3, rune(c&0x07)
			default:
				out.WriteRune(utf8.RuneError)
			}
			continue
		}
		if c < lower || c > upper {
			need, seen, cp, lower, upper = 0, 0, 0, 0x80, 0xBF
			out.WriteRune(utf8.RuneError)
			i-- // this byte starts over
			continue
		}
		lower, upper = 0x80, 0xBF
		cp = cp<<6 | rune(c&0x3F)
		seen++
		if seen == need {
			out.WriteRune(cp)
			need, seen, cp = 0, 0, 0
		}
	}
	if need != 0 {
		out.WriteRune(utf8.RuneError)
	}
	return strings.TrimPrefix(out.String(), "\ufeff")
}

// decodeURIComponent is JavaScript's decodeURIComponent: malformed escapes and invalid UTF-8 are errors.
func decodeURIComponent(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, true
	}
	out, err := url.PathUnescape(s)
	if err != nil || !utf8.ValidString(out) {
		return "", false
	}
	return out, true
}

// formParams is URLSearchParams: "+" is a space, malformed escapes stay as they are, the first value of a name wins.
func formParams(q string) (keys []string, get func(string) (string, bool)) {
	vals := map[string]string{}
	for _, part := range strings.Split(q, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		k, v = formDecode(k), formDecode(v)
		keys = append(keys, k)
		if _, ok := vals[k]; !ok {
			vals[k] = v
		}
	}
	return keys, func(k string) (string, bool) { v, ok := vals[k]; return v, ok }
}

func formDecode(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			n, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b = append(b, byte(n))
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	return decodeUTF8(b)
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// jsNumber is Number(s) for strings: NaN when it isn't a number.
func jsNumber(s string) float64 {
	s = jsTrim(s)
	if s == "" {
		return 0
	}
	if len(s) > 2 && s[0] == '0' {
		base := 0
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		}
		if base != 0 {
			n, err := strconv.ParseUint(s[2:], base, 64)
			if err != nil {
				return math.NaN()
			}
			return float64(n)
		}
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
			return math.NaN()
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return math.NaN()
	}
	return f
}

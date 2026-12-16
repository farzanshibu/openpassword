package native

// JavaScript's string handling, where the protocol depends on it: the password is NFKD-normalised and trimmed, the
// email address trimmed and lower-cased, the Secret Key upper-cased (crypto.ts), and names are compared after
// trim().toLowerCase() (the SDK's lookup.ts). The data comes from Node.js (gen/tables.ts), so the results are the
// same as in the TypeScript client, Unicode version included.

import (
	"slices"
	"strconv"
	"strings"
	"sync"
)

type runeRanges [][2]rune

func (rs runeRanges) has(r rune) bool {
	_, found := slices.BinarySearchFunc(rs, r, func(e [2]rune, t rune) int {
		switch {
		case e[1] < t:
			return -1
		case e[0] > t:
			return 1
		}
		return 0
	})
	return found
}

type unicodeTables struct {
	nfkd      map[rune][]rune
	ccc       map[rune]uint8
	lower     map[rune][]rune
	upper     map[rune][]rune // only characters whose upper case has ASCII letters or digits
	space     runeRanges
	cased     runeRanges
	ignorable runeRanges
}

var (
	unicodeOnce sync.Once
	unicodeData unicodeTables
)

func hexRune(s string) rune {
	n, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		panic("native: bad generated table: " + s)
	}
	return rune(n)
}

func hexRunes(s string) []rune {
	var out []rune
	for _, f := range strings.Fields(s) {
		out = append(out, hexRune(f))
	}
	return out
}

func tableEntries(table string, add func(k rune, v string)) {
	for _, e := range strings.Split(table, ";") {
		k, v, _ := strings.Cut(e, ":")
		add(hexRune(k), v)
	}
}

func parseRanges(table string) runeRanges {
	var out runeRanges
	for _, e := range strings.Split(table, ";") {
		lo, hi, isRange := strings.Cut(e, "-")
		if !isRange {
			hi = lo
		}
		out = append(out, [2]rune{hexRune(lo), hexRune(hi)})
	}
	return out
}

func tables() *unicodeTables {
	d := &unicodeData
	unicodeOnce.Do(func() {
		d.nfkd = map[rune][]rune{}
		tableEntries(nfkdTable, func(k rune, v string) { d.nfkd[k] = hexRunes(v) })
		d.ccc = map[rune]uint8{}
		tableEntries(cccTable, func(k rune, v string) {
			n, _ := strconv.Atoi(v)
			d.ccc[k] = uint8(n)
		})
		d.lower = map[rune][]rune{}
		tableEntries(lowerTable, func(k rune, v string) { d.lower[k] = hexRunes(v) })
		d.upper = map[rune][]rune{}
		tableEntries(upperASCIITable, func(k rune, v string) { d.upper[k] = hexRunes(v) })
		d.space = parseRanges(spaceRanges)
		d.cased = parseRanges(casedRanges)
		d.ignorable = parseRanges(caseIgnorableRanges)
	})
	return d
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// jsIsSpace is JavaScript's \s: what String.prototype.trim removes.
func jsIsSpace(r rune) bool {
	if r < 0x80 {
		return r == ' ' || (r >= '\t' && r <= '\r')
	}
	return tables().space.has(r)
}

// jsTrim is String.prototype.trim.
func jsTrim(s string) string { return strings.TrimFunc(s, jsIsSpace) }

// jsLower is String.prototype.toLowerCase (no locale), including the Final_Sigma rule.
func jsLower(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	t := tables()
	rs := []rune(s)
	var b strings.Builder
	for i, r := range rs {
		if r == 'Σ' && finalSigma(t, rs, i) {
			b.WriteRune('ς')
			continue
		}
		if m, ok := t.lower[r]; ok {
			for _, x := range m {
				b.WriteRune(x)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// finalSigma: a cased letter comes before (skipping case-ignorable characters) and none comes after.
func finalSigma(t *unicodeTables, rs []rune, i int) bool {
	casedNext := func(step int) bool {
		for j := i + step; j >= 0 && j < len(rs); j += step {
			if t.ignorable.has(rs[j]) {
				continue
			}
			return t.cased.has(rs[j])
		}
		return false
	}
	return casedNext(-1) && !casedNext(1)
}

// jsEqualFold is the SDK's name comparison: a.trim().toLowerCase() === b.trim().toLowerCase().
func jsEqualFold(a, b string) bool { return jsLower(jsTrim(a)) == jsLower(jsTrim(b)) }

// normalizeSecretKey is crypto.ts normalizeSecretKey: sk.toUpperCase() with everything but 0-9 and A-Z removed.
func normalizeSecretKey(sk string) string {
	var b strings.Builder
	for _, r := range sk {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r >= 0x80:
			for _, u := range tables().upper[r] {
				if u >= 'A' && u <= 'Z' || u >= '0' && u <= '9' {
					b.WriteRune(u)
				}
			}
		}
	}
	return b.String()
}

// upperForBase32 upper-cases s for base32 (totp.ts): ok is false when a character's upper case isn't ASCII.
func upperForBase32(s string) (string, bool) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x80:
			if r >= 'a' && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
		case jsIsSpace(r):
			b.WriteRune(r)
		default:
			u := tables().upper[r]
			if u == nil {
				return "", false
			}
			for _, x := range u {
				if x >= 0x80 {
					return "", false
				}
				b.WriteRune(x)
			}
		}
	}
	return b.String(), true
}

// normalizePassword is crypto.ts normalizePassword: pw.normalize("NFKD").trim().
func normalizePassword(pw string) string { return jsTrim(nfkd(pw)) }

const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulTCount = 28
	hangulNCount = 21 * hangulTCount
	hangulSCount = 19 * hangulNCount
)

// nfkd is String.prototype.normalize("NFKD"): compatibility decomposition, then canonical ordering.
func nfkd(s string) string {
	if isASCII(s) {
		return s
	}
	t := tables()
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= hangulSBase && r < hangulSBase+hangulSCount:
			i := r - hangulSBase
			out = append(out, hangulLBase+i/hangulNCount, hangulVBase+(i%hangulNCount)/hangulTCount)
			if i%hangulTCount != 0 {
				out = append(out, hangulTBase+i%hangulTCount)
			}
		case t.nfkd[r] != nil:
			out = append(out, t.nfkd[r]...)
		default:
			out = append(out, r)
		}
	}
	for i := 0; i < len(out); {
		if t.ccc[out[i]] == 0 {
			i++
			continue
		}
		j := i
		for j < len(out) && t.ccc[out[j]] != 0 {
			j++
		}
		slices.SortStableFunc(out[i:j], func(a, b rune) int { return int(t.ccc[a]) - int(t.ccc[b]) })
		i = j
	}
	return string(out)
}

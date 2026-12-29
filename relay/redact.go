package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Best-effort removal of credentials before anything is stored. This is a safety net:
// the guest instructions already tell the agent not to send secrets.
//
// Input is untrusted and can be megabytes long, so every rule must run in linear time.
const redactionMask = "[REDACTED]"

// ErrTooComplex is returned when a HAR file cannot be parsed within the available memory.
var ErrTooComplex = errors.New("HAR file is too complex to process")

// Go's \s matches only ASCII, but text copied from web pages is full of non-breaking and other Unicode
// spaces. These class bodies cover the same characters as JavaScript's \s, all lines or one line.
const (
	lineSpaces = ` \t\x{A0}\x{1680}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}\x{FEFF}`
	allSpaces  = lineSpaces + `\n\v\f\r\x{2028}\x{2029}`
)

var (
	reSensitiveHeader = regexp.MustCompile(`(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-functions-key|x-auth-token|x-csrf-token|x-xsrf-token)$`)
	reSensitiveName   = regexp.MustCompile(`(?i)(?:password|passwd|pwd|passphrase|secret|(?:api|access|account|private|admin|secret)[_-]?key|token)\]?$|^(?:sig|code)$`)

	rePrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	reHeaderLine = regexp.MustCompile(`(?i)((?:^|[\r\n'"<>*])[ \t]*(?:proxy-)?(?:authorization|cookie|set-cookie|x-api-key|api-key|x-functions-key|x-auth-token)[ \t]*:[ \t]*)[^\r\n'"]+`)
	reURLParam   = regexp.MustCompile(`([?&#;])([^=?&#;"'` + allSpaces + `]{1,100})=([^&#"'` + allSpaces + `]+)`)
	reAssignKey  = regexp.MustCompile(`(?i)(password|passwd|pwd|passphrase|secret|(?:api|access|account|private|admin|secret)[_-]?key|token)(?:\\*["'][` + allSpaces + `]*([:=])[` + allSpaces + `]*|[` + lineSpaces + `]*([:=])[` + lineSpaces + `]*)`)
	reHarStart   = regexp.MustCompile(`^\s*\{\s*"log"\s*:`)
)

func isSensitiveName(name string) bool {
	loc := reSensitiveName.FindStringIndex(name)
	if loc == nil {
		return false
	}
	matched := name[loc[0]:loc[1]]
	trimmed := strings.TrimSuffix(matched, "]")
	if strings.EqualFold(trimmed, "token") && hasUnexpectedPrefix(name, loc[0]) {
		return false
	}
	return true
}

func hasUnexpectedPrefix(text string, idx int) bool {
	const prefix = "unexpected "
	if idx < len(prefix) {
		return false
	}
	return strings.EqualFold(text[idx-len(prefix):idx], prefix)
}

func isInvisibleRune(r rune) bool {
	switch {
	case r == 0x00AD, r == 0x200B, r == 0xFEFF:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0xE0000 && r <= 0xE007F:
		return true
	default:
		return false
	}
}

// stripInvisible removes characters that a reader cannot see but a language model can:
// tags, zero-width characters, and bidirectional controls. U+200C, U+200D and variation
// selectors stay, because ordinary text needs them.
func stripInvisible(text string) string {
	// Fast path: pure ASCII contains no invisible characters.
	hasNonASCII := false
	for i := 0; i < len(text); i++ {
		if text[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if !isInvisibleRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// stripInvisibleBytes removes UTF-8-encoded invisible characters from damaged UTF-8 or
// another 8-bit encoding. Checking the end of the output after each byte also catches a
// sequence that only forms once something inside it has been removed.
func stripInvisibleBytes(data []byte) []byte {
	out := make([]byte, len(data))
	n := 0
	for _, b := range data {
		out[n] = b
		n++
		if b < 0x80 || b > 0xbf {
			continue // Every sequence below ends in a continuation byte.
		}
		switch {
		case n >= 2 && out[n-2] == 0xc2 && b == 0xad:
			n -= 2 // U+00AD
		case n > 3 && out[n-3] == 0xef && out[n-2] == 0xbb && b == 0xbf:
			n -= 3 // U+FEFF, except as a byte-order mark
		case n >= 3 && out[n-3] == 0xe2 && out[n-2] == 0x80 && (b == 0x8b || (b >= 0xaa && b <= 0xae)):
			n -= 3 // U+200B, U+202A-202E
		case n >= 3 && out[n-3] == 0xe2 && out[n-2] == 0x81 && b >= 0xa0 && b <= 0xa9 && b != 0xa5:
			n -= 3 // U+2060-2064, U+2066-2069
		case n >= 4 && out[n-4] == 0xf3 && out[n-3] == 0xa0 && (out[n-2] == 0x80 || out[n-2] == 0x81):
			n -= 4 // U+E0000-E007F
		}
	}
	return out[:n]
}

func isWord(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isWordOrDash(c byte) bool {
	return isWord(c) || c == '-'
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isUpperAlnum(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isBearerChar(c byte) bool {
	return isWordOrDash(c) || c == '.' || c == '~' || c == '+' || c == '/' || c == '='
}

func isSchemeChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-'
}

// startsWithSpace reports whether s begins with one of the characters in allSpaces.
func startsWithSpace(s string) bool {
	if s == "" {
		return false
	}
	if c := s[0]; c < utf8.RuneSelf {
		return c == ' ' || (c >= '\t' && c <= '\r')
	}
	r, _ := utf8.DecodeRuneInString(s)
	switch r {
	case 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

// redactJWTs masks (?<![\w-])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]* in linear time.
func redactJWTs(text string) string {
	var b strings.Builder
	done := 0
	pos := 0
	for pos < len(text) {
		idx := strings.Index(text[pos:], "eyJ")
		if idx < 0 {
			break
		}
		start := pos + idx
		if start > 0 && isWordOrDash(text[start-1]) {
			pos = start + 3
			continue
		}
		i := start + 3
		for i < len(text) && isWordOrDash(text[i]) {
			i++
		}
		if i-(start+3) < 8 || i >= len(text) || text[i] != '.' {
			pos = i
			continue
		}
		p2Start := i + 1
		i = p2Start
		for i < len(text) && isWordOrDash(text[i]) {
			i++
		}
		if i-p2Start < 8 || i >= len(text) || text[i] != '.' {
			pos = i
			continue
		}
		i++
		for i < len(text) && isWordOrDash(text[i]) {
			i++
		}
		if b.Len() == 0 {
			b.Grow(len(text))
		}
		b.WriteString(text[done:start])
		b.WriteString(redactionMask)
		done = i
		pos = i
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// redactJoinCodes masks \b[0-9a-f]{16}-[0-9a-f]{32}\b (case-insensitive) in linear time.
func redactJoinCodes(text string) string {
	var b strings.Builder
	done := 0
	pos := 0
	for pos < len(text) {
		idx := strings.IndexByte(text[pos:], '-')
		if idx < 0 {
			break
		}
		dash := pos + idx
		start := dash - 16
		end := dash + 1 + 32
		if start < done || end > len(text) {
			pos = dash + 1
			continue
		}
		if (start > 0 && isWord(text[start-1])) || (end < len(text) && isWord(text[end])) {
			pos = dash + 1
			continue
		}
		ok := true
		for i := start; i < dash; i++ {
			if !isHex(text[i]) {
				ok = false
				break
			}
		}
		if ok {
			for i := dash + 1; i < end; i++ {
				if !isHex(text[i]) {
					ok = false
					break
				}
			}
		}
		if !ok {
			pos = dash + 1
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(text))
		}
		b.WriteString(text[done:start])
		b.WriteString(redactionMask)
		done = end
		pos = end
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// redactBearer masks \b(Bearer|Basic)[ \t]+[\w.~+/=-]{16,} (case-insensitive) in linear time.
func redactBearer(text string) string {
	var b strings.Builder
	done := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c != 'B' && c != 'b' {
			continue
		}
		if i > 0 && isWord(text[i-1]) {
			continue
		}
		schemeLen := 0
		if i+6 < len(text) && strings.EqualFold(text[i:i+6], "Bearer") {
			schemeLen = 6
		} else if i+5 < len(text) && strings.EqualFold(text[i:i+5], "Basic") {
			schemeLen = 5
		} else {
			continue
		}
		j := i + schemeLen
		wsStart := j
		for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
			j++
		}
		if j == wsStart {
			continue
		}
		tokStart := j
		for j < len(text) && isBearerChar(text[j]) {
			j++
		}
		if j-tokStart < 16 {
			// Too short to be a token, but it may itself be a scheme word, as in "Bearer Bearer x".
			i = tokStart - 1
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(text))
		}
		b.WriteString(text[done : i+schemeLen])
		b.WriteByte(' ')
		b.WriteString(redactionMask)
		done = j
		i = j - 1
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// matchKnownToken returns the end index of a well-known token starting at i, or -1.
func matchKnownToken(text string, i int) int {
	rem := text[i:]
	switch rem[0] {
	case 'g':
		if len(rem) >= 24 && rem[1] == 'h' && (rem[2] == 'p' || rem[2] == 'o' || rem[2] == 'u' || rem[2] == 's' || rem[2] == 'r') && rem[3] == '_' {
			j := i + 4
			for j < len(text) && isWord(text[j]) {
				j++
			}
			if j-(i+4) >= 20 {
				return j
			}
		} else if strings.HasPrefix(rem, "github_pat_") {
			j := i + 11
			for j < len(text) && isWord(text[j]) {
				j++
			}
			if j-(i+11) >= 20 {
				return j
			}
		} else if strings.HasPrefix(rem, "glpat-") {
			j := i + 6
			for j < len(text) && isWordOrDash(text[j]) {
				j++
			}
			if j-(i+6) >= 16 {
				return j
			}
		}
	case 'x':
		if len(rem) >= 15 && rem[1] == 'o' && rem[2] == 'x' && (rem[3] == 'a' || rem[3] == 'b' || rem[3] == 'p' || rem[3] == 'o' || rem[3] == 's' || rem[3] == 'r') && rem[4] == '-' {
			j := i + 5
			for j < len(text) && isWordOrDash(text[j]) {
				j++
			}
			if j-(i+5) >= 10 {
				return j
			}
		}
	case 's', 'r', 'p':
		if len(rem) >= 19 && rem[1] == 'k' && (rem[2] == '-' || rem[2] == '_') {
			j := i + 3
			for j < len(text) && isWordOrDash(text[j]) {
				j++
			}
			if j-(i+3) >= 16 {
				return j
			}
		}
	case 'A':
		if len(rem) >= 20 && (strings.HasPrefix(rem, "AKIA") || strings.HasPrefix(rem, "ASIA")) {
			ok := true
			for k := 4; k < 20; k++ {
				if !isUpperAlnum(rem[k]) {
					ok = false
					break
				}
			}
			if ok {
				return i + 20
			}
		} else if strings.HasPrefix(rem, "AIza") {
			j := i + 4
			for j < len(text) && isWordOrDash(text[j]) {
				j++
			}
			if j-(i+4) >= 30 {
				return j
			}
		}
	case 'n':
		if strings.HasPrefix(rem, "npm_") {
			j := i + 4
			for j < len(text) && isWord(text[j]) {
				j++
			}
			if j-(i+4) >= 30 {
				return j
			}
		}
	}
	return -1
}

// redactKnownTokens masks well-known token formats in a single linear pass.
func redactKnownTokens(text string) string {
	var b strings.Builder
	done := 0
	for i := 0; i < len(text); i++ {
		if i > 0 && isWord(text[i-1]) {
			continue
		}
		end := matchKnownToken(text, i)
		if end < 0 {
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(text))
		}
		b.WriteString(text[done:i])
		b.WriteString(redactionMask)
		done = end
		i = end - 1
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// startsWithPort reports whether s begins with a 1-5 digit port followed by '/', '?', '#', whitespace, quote, or end.
func startsWithPort(s string) bool {
	i := 0
	for i < len(s) && i < 6 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i > 5 {
		return false
	}
	if i == len(s) {
		return true
	}
	c := s[i]
	return c == '/' || c == '?' || c == '#' || startsWithSpace(s[i:]) || c == '"' || c == '\''
}

// redactURLCredentials masks user:password@host. The password may itself contain "/" or "@",
// so it runs to the last "@". Ports (http://localhost:3000/@vite/client) and nested URLs are skipped.
func redactURLCredentials(text string) string {
	var b strings.Builder
	done := 0
	pos := 0
	for pos < len(text) {
		idx := strings.Index(text[pos:], "://")
		if idx < 0 {
			break
		}
		sep := pos + idx
		// Walk backwards to find the start of the scheme.
		schemeStart := sep
		for schemeStart > 0 && isSchemeChar(text[schemeStart-1]) {
			schemeStart--
		}
		schemeLen := sep - schemeStart
		if schemeLen < 1 || schemeLen > 31 || !isASCIIAlpha(text[schemeStart]) {
			pos = sep + 3
			continue
		}
		// Walk forwards across userinfo ([^\s:/@"']*) to find ':'.
		colon := sep + 3
		for colon < len(text) {
			c := text[colon]
			if c == ':' || c == '/' || c == '@' || c == '"' || c == '\'' || startsWithSpace(text[colon:]) {
				break
			}
			colon++
		}
		if colon >= len(text) || text[colon] != ':' {
			pos = colon
			continue
		}
		matchEnd := colon + 1
		if matchEnd >= len(text) {
			break
		}
		c0 := text[matchEnd]
		if startsWithSpace(text[matchEnd:]) || c0 == '"' || c0 == '\'' {
			pos = matchEnd
			continue
		}
		// Check lookahead in O(1) before scanning rest, so repeated prefixes stay linear.
		if strings.HasPrefix(text[matchEnd:], "//") || startsWithPort(text[matchEnd:]) {
			pos = matchEnd
			continue
		}
		restEnd := matchEnd
		for restEnd < len(text) {
			c := text[restEnd]
			if startsWithSpace(text[restEnd:]) || c == '"' || c == '\'' {
				break
			}
			restEnd++
		}
		rest := text[matchEnd:restEnd]
		at := strings.LastIndexByte(rest, '@')
		if at > 0 {
			if b.Len() == 0 {
				b.Grow(len(text))
			}
			b.WriteString(text[done:matchEnd])
			b.WriteString(redactionMask)
			b.WriteString(rest[at:])
			done = restEnd
		}
		pos = restEnd
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

func redactURLParams(text string) string {
	locs := reURLParam.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		return text
	}
	var b strings.Builder
	done := 0
	for _, m := range locs {
		sep := text[m[2]:m[3]]
		name := text[m[4]:m[5]]
		decoded := name
		if u, err := url.PathUnescape(name); err == nil {
			decoded = u
		}
		if !isSensitiveName(decoded) {
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(text))
		}
		b.WriteString(text[done:m[0]])
		b.WriteString(sep)
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(redactionMask)
		done = m[1]
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// closingQuote finds the end of a quoted value, given how many backslashes precede its opening quote.
func closingQuote(text string, start int, quote byte, depth int) int {
	backslashes := 0
	for i := start; i < len(text); i++ {
		c := text[i]
		if c == '\\' {
			backslashes++
			continue
		}
		if c == '\n' || c == '\r' {
			return i // Unterminated: stop at the end of the line.
		}
		// Quotes inside the value are escaped once more than the quotes around it.
		if c == quote && (backslashes < depth || (backslashes-depth)%(2*(depth+1)) == 0) {
			if backslashes < depth {
				return i - backslashes
			}
			return i - depth
		}
		backslashes = 0
	}
	return len(text)
}

func nextSeparator(text string, start int) int {
	for i := start; i < len(text); i++ {
		c := text[i]
		if startsWithSpace(text[i:]) || c == '"' || c == '\'' || c == ',' || c == ';' {
			return i
		}
	}
	return len(text)
}

func nextDigit(text string, start int) int {
	for i := start; i < len(text); i++ {
		if text[i] >= '0' && text[i] <= '9' {
			return i
		}
	}
	return len(text)
}

// redactAssignments masks the value in `password=x`, `password: x`, `"password": "x"` and similar,
// including JSON that is itself escaped inside a string.
func redactAssignments(text string) string {
	separatorAt := -1
	digitAt := -1
	var b strings.Builder
	done := 0
	pos := 0
	for pos < len(text) {
		m := reAssignKey.FindStringSubmatchIndex(text[pos:])
		if m == nil {
			break
		}
		matchStart := pos + m[0]
		matchEnd := pos + m[1]
		keyWord := text[pos+m[2] : pos+m[3]]
		if strings.EqualFold(keyWord, "token") && hasUnexpectedPrefix(text, matchStart) {
			pos = pos + m[3]
			continue
		}
		var delim byte
		var delimPos int
		if m[4] >= 0 {
			delimPos = pos + m[4]
			delim = text[delimPos]
		} else {
			delimPos = pos + m[6]
			delim = text[delimPos]
		}
		if delimPos+1 < len(text) && (text[delimPos+1] == '=' || text[delimPos+1] == '>') {
			pos = delimPos + 1
			continue
		}
		if matchEnd < len(text) && (text[matchEnd] == '=' || text[matchEnd] == '>') {
			pos = matchEnd
			continue
		}

		start := matchEnd
		from := start
		to := start

		// Check for opening quote with optional preceding backslashes: (\\*)(["'])
		bs := 0
		for start+bs < len(text) && text[start+bs] == '\\' {
			bs++
		}
		if start+bs < len(text) && (text[start+bs] == '"' || text[start+bs] == '\'') {
			quote := text[start+bs]
			from = start + bs + 1
			to = closingQuote(text, from, quote, bs)
		} else if delim == '=' {
			for to < len(text) {
				c := text[to]
				if startsWithSpace(text[to:]) || c == '"' || c == '\'' || c == '&' || c == ';' || c == ',' {
					break
				}
				to++
			}
		} else {
			if separatorAt < start {
				separatorAt = nextSeparator(text, start)
			}
			if digitAt < start {
				digitAt = nextDigit(text, start)
			}
			// After a colon, require a digit, so that prose such as "password: required" survives.
			if separatorAt-start < 6 || digitAt >= separatorAt || (start < len(text) && (text[start] == '{' || text[start] == '[' || text[start] == '(')) {
				pos = start
				continue
			}
			to = separatorAt
		}
		if to == from {
			pos = start
			continue // An empty value is useful to see.
		}
		if b.Len() == 0 {
			b.Grow(len(text))
		}
		b.WriteString(text[done:from])
		b.WriteString(redactionMask)
		done = to
		pos = to
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// mask masks secrets, without first removing the invisible characters that could split one.
func mask(text string) string {
	out := text
	if strings.Contains(out, "-----BEGIN ") {
		out = rePrivateKey.ReplaceAllString(out, redactionMask)
	}
	out = redactJWTs(out)
	out = redactJoinCodes(out)
	if strings.IndexByte(out, ':') >= 0 {
		out = reHeaderLine.ReplaceAllString(out, "${1}"+redactionMask)
	}
	out = redactBearer(out)
	out = redactKnownTokens(out)
	out = redactURLCredentials(out)
	if strings.IndexByte(out, '=') >= 0 {
		out = redactURLParams(out)
	}
	if strings.IndexAny(out, ":=") >= 0 {
		out = redactAssignments(out)
	}
	return out
}

func redactText(text string) string {
	return mask(stripInvisible(text))
}

// redactHar performs a structural pass over HAR JSON where names and values live in separate fields.
func redactHar(value any, parentKey string) any {
	switch v := value.(type) {
	case string:
		return redactText(v)
	case []any:
		// In place, because a copy would nearly double the memory that a crafted file can use.
		for i := range v {
			v[i] = redactHar(v[i], parentKey)
		}
		return v
	case map[string]any:
		// Clean the property names first, so that they cannot be disguised from the checks below.
		// In place too, unless a name needs cleaning.
		entry := v
		for k := range v {
			if stripInvisible(k) != k {
				entry = make(map[string]any, len(v))
				for k, val := range v {
					entry[stripInvisible(k)] = val
				}
				break
			}
		}
		var name string
		hasName := false
		if rawName, ok := entry["name"].(string); ok {
			if _, hasVal := entry["value"]; hasVal {
				name = stripInvisible(rawName)
				hasName = true
			}
		}
		hide := hasName && (parentKey == "cookies" || reSensitiveHeader.MatchString(name) || isSensitiveName(name))
		for k, val := range entry {
			if hide && k == "value" {
				entry[k] = redactionMask
			} else {
				entry[k] = redactHar(val, k)
			}
		}
		return entry
	default:
		return value
	}
}

// maxJSONTokens caps how many JSON structural tokens we will parse for a HAR file.
const maxJSONTokens = 400_000

func requireModestJSON(text string) error {
	tokens := 0
	inString := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if inString {
			if c == '\\' {
				i++ // skip escaped byte
			} else if c == '"' {
				inString = false
			}
		} else if c == '"' {
			inString = true
		} else if c == '[' || c == '{' || c == ':' || c == ',' {
			tokens++
			if tokens > maxJSONTokens {
				return ErrTooComplex
			}
		}
	}
	return nil
}

func marshalCompactJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func redactDocument(text string) (string, error) {
	bom := ""
	if strings.HasPrefix(text, "\uFEFF") {
		bom = "\uFEFF"
	}
	body := stripInvisible(text)
	if reHarStart.MatchString(body) {
		if err := requireModestJSON(body); err != nil {
			return "", err
		}
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err == nil {
			// Only the end of the input may follow. Anything else would be lost, so then use the plain-text rules.
			if _, err := dec.Token(); errors.Is(err, io.EOF) {
				if encoded, err := marshalCompactJSON(redactHar(parsed, "")); err == nil {
					return bom + encoded, nil
				}
			}
		}
	}
	return bom + mask(body), nil
}

// PNG, JPEG, GIF, RIFF (WebP), ZIP, gzip, PDF
var binarySignatures = [][]byte{
	{0x89, 0x50, 0x4e, 0x47},
	{0xff, 0xd8, 0xff},
	{0x47, 0x49, 0x46, 0x38},
	{0x52, 0x49, 0x46, 0x46},
	{0x50, 0x4b, 0x03, 0x04},
	{0x1f, 0x8b},
	{0x25, 0x50, 0x44, 0x46},
}

type fileFormat int

const (
	formatBinary fileFormat = iota
	formatUTF16LE
	formatUTF16BE
	formatUTF8
	formatLatin1
)

func detectFormat(data []byte) fileFormat {
	for _, sig := range binarySignatures {
		if bytes.HasPrefix(data, sig) {
			return formatBinary
		}
	}
	if bytes.HasPrefix(data, []byte{0xff, 0xfe}) {
		return formatUTF16LE
	}
	if bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
		return formatUTF16BE
	}
	var nuls [2]int
	controls := 0
	for i, b := range data {
		if b == 0 {
			nuls[i&1]++
		}
		// Backspace to carriage return, and escape, are normal in logs.
		if b < 8 || (b > 13 && b < 32 && b != 27) {
			controls++
		}
	}
	pairs := float64(len(data)) / 2.0
	if float64(nuls[1]) > pairs*0.4 && float64(nuls[0]) < pairs*0.05 {
		return formatUTF16LE
	}
	if float64(nuls[0]) > pairs*0.4 && float64(nuls[1]) < pairs*0.05 {
		return formatUTF16BE
	}
	if float64(controls) > float64(len(data))*0.05 && controls > 1 {
		return formatBinary
	}
	if utf8.Valid(data) {
		return formatUTF8
	}
	return formatLatin1
}

func latin1ToString(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	for _, c := range data {
		b.WriteRune(rune(c))
	}
	return b.String()
}

func stringToLatin1(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		out = append(out, byte(r))
	}
	return out
}

func lossyUTF8(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		b.WriteRune(r)
		data = data[size:]
	}
	return b.String()
}

func decodeUTF16(data []byte, bigEndian bool) string {
	n := len(data) / 2
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		var u uint16
		if bigEndian {
			u = binary.BigEndian.Uint16(data[2*i : 2*i+2])
		} else {
			u = binary.LittleEndian.Uint16(data[2*i : 2*i+2])
		}
		// Drop a lone U+DB40 (first half of a tag character) so removing what follows it
		// cannot complete a tag character.
		if u == 0xDB40 {
			var next uint16
			if i+1 < n {
				if bigEndian {
					next = binary.BigEndian.Uint16(data[2*(i+1) : 2*(i+1)+2])
				} else {
					next = binary.LittleEndian.Uint16(data[2*(i+1) : 2*(i+1)+2])
				}
			}
			if next < 0xDC00 || next > 0xDFFF {
				continue
			}
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}

func encodeUTF16(s string, bigEndian bool) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		if bigEndian {
			binary.BigEndian.PutUint16(out[2*i:2*i+2], u)
		} else {
			binary.LittleEndian.PutUint16(out[2*i:2*i+2], u)
		}
	}
	return out
}

// redactFile redacts text attachments in whatever encoding they use. Binary data is returned unchanged.
// Returns ErrTooComplex for a HAR file that is unreasonable to parse.
func redactFile(input []byte) ([]byte, error) {
	format := detectFormat(input)
	switch format {
	case formatBinary:
		return input, nil
	case formatUTF8:
		out, err := redactDocument(string(input))
		if err != nil {
			return nil, err
		}
		return []byte(out), nil
	case formatLatin1:
		clean := stripInvisibleBytes(input)
		withoutBOM := bytes.TrimPrefix(clean, []byte{0xef, 0xbb, 0xbf})
		// HAR is defined as UTF-8, so there read any bad bytes as U+FFFD instead of preserving them.
		if reHarStart.MatchString(latin1ToString(withoutBOM)) {
			out, err := redactDocument(lossyUTF8(clean))
			if err != nil {
				return nil, err
			}
			return []byte(out), nil
		}
		return stringToLatin1(mask(latin1ToString(clean))), nil
	default:
		bigEndian := format == formatUTF16BE
		even := len(input) &^ 1
		decoded := decodeUTF16(input[:even], bigEndian)
		out, err := redactDocument(decoded)
		if err != nil {
			return nil, err
		}
		encoded := encodeUTF16(out, bigEndian)
		if even < len(input) {
			encoded = append(encoded, input[even:]...)
		}
		return encoded, nil
	}
}

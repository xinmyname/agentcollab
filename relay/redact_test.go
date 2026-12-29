package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestRedactSecrets(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
	secrets := []struct {
		name   string
		input  string
		secret string
	}{
		{"JWT", "token is " + jwt + " ok", jwt},
		{"authorization header", "> Authorization: Basic dXNlcjpwYXNz\r\n> Accept: */*", "dXNlcjpwYXNz"},
		{"cookie header", "Cookie: sid=abc123; theme=dark", "abc123"},
		{"quoted curl header", "curl -H 'Cookie: sid=abc123' https://x.test", "abc123"},
		{"bearer in prose", "sent Bearer abcdefghijklmnop1234", "abcdefghijklmnop1234"},
		{"GitHub token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"},
		{"AWS key", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"API key", "sk-ant-api03-abcdefghijklmnop", "abcdefghijklmnop"},
		{"connection string", "AccountName=a;AccountKey=Zm9vYmFy==;Suffix=x", "Zm9vYmFy"},
		{"URL credentials", "postgres://bob:hunter2@db.test/app", "hunter2"},
		{"SAS signature", "https://a.blob.test/c?sv=1&sig=abc%2Fdef&se=2", "abc%2Fdef"},
		{"JSON password", `{"password": "correct horse"}`, "correct horse"},
		{"escaped JSON", `{"body":"{\"access_token\":\"abcdef\"}"}`, "abcdef"},
		{"environment line", "DB_PASSWORD=hunter2", "hunter2"},
		{"YAML password", "password: hunter2x", "hunter2x"},
		{"assignment inside another value", "token:password=hunter", "hunter"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "MIIE"},
		{"join response", `{"sessionId":"0123456789abcdef","token":"s3cr3t"}`, "s3cr3t"},
		{"join code", "use 0123456789abcdef-0123456789abcdef0123456789abcdef now", "0123456789abcdef0123456789abcdef"},
		{"admin key", `{"adminKey":"s3cr3t"}`, "s3cr3t"},
		{"prefixed token variable", "GITHUB_TOKEN=s3cr3t", "s3cr3t"},
		{"URL code parameter", "https://app.test/callback?code=s3cr3t&x=1", "s3cr3t"},
		{"URL token parameter", "https://app.test/callback?x=1&token=s3cr3t", "s3cr3t"},
		{"encoded URL parameter name", "https://app.test/?user%5Bpassword%5D=s3cr3t", "s3cr3t"},
		{"URL password containing / and @", "postgres://u:p@ss/w0rd@db.example.com/x", "w0rd"},
		{"quoted YAML value", `password: "hunter2x"`, "hunter2x"},
		{"single-quoted value", "api_key: 'secret123'", "secret123"},
		{"doubled bearer", "sent Bearer Bearer abcdefghijklmnop1234", "abcdefghijklmnop1234"},
		{"basic then bearer", "sent Basic Bearer abcdefghijklmnop1234", "abcdefghijklmnop1234"},
		{"JSON with a non-breaking space", "\"password\":\u00a0\"hunter2\"", "hunter2"},
		{"JSON with a space before the colon", "\"password\"\u202f:\u2003\"hunter2\"", "hunter2"},
		{"assignment with a non-breaking space", "password\u00a0=\u00a0hunter2", "hunter2"},
		{"YAML with a non-breaking space", "password:\u00a0hunter2x", "hunter2x"},
		{"URL after a non-breaking space", "https://a.test/?a=1\u00a0https://b.test/?token=s3cr3t", "s3cr3t"},
		{"lowercase bearer", "bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"},
		{"quoted value with spaces", `DB_PASSWORD="my secret pass"`, "secret pass"},
		{"value with an escaped quote", `{"password": "abc\"def"}`, "def"},
		{"escaped JSON with a nested quote", `{"body":"{\"password\":\"abc\\\"def\"}"}`, "def"},
	}
	for _, tc := range secrets {
		t.Run(tc.name, func(t *testing.T) {
			out := redactText(tc.input)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("secret %q leaked in %q", tc.secret, out)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("expected [REDACTED] in %q", out)
			}
		})
	}
}

func TestLeavesOrdinaryDiagnosticsAlone(t *testing.T) {
	cases := []string{
		"The password: field is empty and the Basic plan is selected",
		"GET /api/orders/12345 500 (Internal Server Error) in 1032ms",
		"TypeError: Cannot read properties of undefined (reading 'token') at app.js:10:5",
		"https://example.test/callback?state=1&page=2",
		"the token expired, so a new token was issued",
		`SyntaxError: Unexpected token '<', "<!DOCTYPE "... is not valid JSON`,
		"Unexpected token: 'x' at line 12345",
		"at http://localhost:3000/@vite/client:12:3",
		"http://registry.test:4873/@scope/pkg",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		`{"password":"","token":null}`,
		"if (password === stored) return",
		"2026-12-28T10:00:00Z request id 7f3c1a9e-1111-4222-8333-444455556666",
	}
	for _, text := range cases {
		if got := redactText(text); got != text {
			t.Errorf("got %q, want %q", got, text)
		}
	}
}

func TestRedactHAR(t *testing.T) {
	har := map[string]any{
		"log": map[string]any{
			"entries": []any{
				map[string]any{
					"request": map[string]any{
						"url": "https://x.test/pay",
						"headers": []any{
							map[string]any{"name": "Cookie", "value": "sid=s3cr3t"},
							map[string]any{"name": "Accept", "value": "text/html"},
						},
						"cookies":     []any{map[string]any{"name": "sid", "value": "s3cr3t"}},
						"queryString": []any{map[string]any{"name": "access_token", "value": "s3cr3t"}},
					},
					"response": map[string]any{
						"status":  500,
						"content": map[string]any{"text": `{"refresh_token":"s3cr3t","error":"boom"}`},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(har)
	outBytes, err := redactFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := string(outBytes)
	if strings.Contains(out, "s3cr3t") {
		t.Fatalf("secret leaked: %s", out)
	}
	for _, kept := range []string{"text/html", "https://x.test/pay", "boom", "500"} {
		if !strings.Contains(out, kept) {
			t.Errorf("expected %q in %s", kept, out)
		}
	}
	var check any
	if err := json.Unmarshal(outBytes, &check); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

func TestLeavesBinaryFilesUnchanged(t *testing.T) {
	png := []byte{0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 0xff}
	got, err := redactFile(png)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, png) {
		t.Fatalf("got %x, want %x", got, png)
	}
}

func TestKeepsSurroundingText(t *testing.T) {
	cases := [][2]string{
		{"postgres://u:p@ss/w0rd@db.example.com/x", "postgres://u:[REDACTED]@db.example.com/x"},
		{`{"password": "abc\"def", "status": 500}`, `{"password": "[REDACTED]", "status": 500}`},
		{`{"b":"{\"token\":\"a\",\"n\":1}"}`, `{"b":"{\"token\":\"[REDACTED]\",\"n\":1}"}`},
		{"DB_PASSWORD=\nDB_HOST=db.test", "DB_PASSWORD=\nDB_HOST=db.test"},
	}
	for _, tc := range cases {
		if got := redactText(tc[0]); got != tc[1] {
			t.Errorf("input %q: got %q, want %q", tc[0], got, tc[1])
		}
	}
}

func TestMasksHARURLsAndMalformedHAR(t *testing.T) {
	u := "https://app.test/callback?code=s3cr3t&token=s3cr3t&page=2"
	har := map[string]any{
		"log": map[string]any{
			"entries": []any{
				map[string]any{
					"request": map[string]any{
						"url":     u,
						"headers": []any{map[string]any{"name": "Referer", "value": u}},
					},
					"response": map[string]any{
						"redirectURL": u,
						"headers":     []any{map[string]any{"name": "Location", "value": u}},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(har)
	goodBytes, err := redactFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	good := string(goodBytes)
	if strings.Contains(good, "s3cr3t") {
		t.Fatalf("secret leaked: %s", good)
	}
	if strings.Count(good, "page=2") != 4 {
		t.Fatalf("expected 4 occurrences of page=2, got %d in %s", strings.Count(good, "page=2"), good)
	}
	cutBytes, err := redactFile(raw[:len(raw)-10])
	if err != nil {
		t.Fatal(err)
	}
	cut := string(cutBytes)
	if !strings.HasPrefix(cut, `{"log":`) || strings.Contains(cut, "s3cr3t") {
		t.Fatalf("unexpected cut output: %s", cut)
	}
}

func TestUnicodeSpacesEndValues(t *testing.T) {
	for r := rune(0); r < 0x10000; r++ {
		// JavaScript's \s, less U+FEFF, which is removed before masking.
		space := (r >= 9 && r <= 13) || r == ' ' || r == 0xA0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A) ||
			r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000
		if r != 0xFEFF && startsWithSpace(string(r)) != space {
			t.Errorf("startsWithSpace(%U) = %v", r, !space)
		}
		if !space {
			continue
		}
		s := string(r)
		for in, want := range map[string]string{
			"password=hunter2" + s + "end":               "password=[REDACTED]" + s + "end",
			"db://u:hunter2@h" + s + "me@x.test":         "db://u:[REDACTED]@h" + s + "me@x.test",
			"http://localhost:3000" + s + "me@x":         "http://localhost:3000" + s + "me@x",
			"\"password\"" + s + ":" + s + "\"hunter2\"": "\"password\"" + s + ":" + s + "\"[REDACTED]\"",
		} {
			if got := redactText(in); got != want {
				t.Errorf("%U: got %q, want %q", r, got, want)
			}
		}
	}
}

func TestKeepsTextAfterHAR(t *testing.T) {
	const har = `{"log":{"entries":[]}}`
	for _, tail := range []string{"\nError: boom password=hunter2", "\n{\"a\":1}", "}", "]"} {
		out, err := redactFile([]byte(har + tail))
		if err != nil {
			t.Fatal(err)
		}
		if want := har + strings.ReplaceAll(tail, "hunter2", "[REDACTED]"); string(out) != want {
			t.Errorf("got %q, want %q", out, want)
		}
	}
	if out, _ := redactFile([]byte(har + " \r\n")); string(out) != har {
		t.Errorf("trailing space: got %q", out)
	}
}

func TestRedactsOtherEncodings(t *testing.T) {
	before := "caf\u00e9 password=hunter2 end\r\n"
	after := "caf\u00e9 password=[REDACTED] end\r\n"
	le := func(s string) []byte { return encodeUTF16(s, false) }
	be := func(s string) []byte { return encodeUTF16(s, true) }
	cases := []struct {
		name     string
		input    []byte
		expected []byte
	}{
		{"UTF-16LE with BOM", le("\uFEFF" + before), le("\uFEFF" + after)},
		{"UTF-16BE with BOM", be("\uFEFF" + before), be("\uFEFF" + after)},
		{"UTF-16LE without BOM", le(before), le(after)},
		{"UTF-16BE without BOM", be(before), be(after)},
		{"UTF-16LE with an odd byte", append(le("\uFEFF"+before), 65), append(le("\uFEFF"+after), 65)},
		{"UTF-8 with BOM", []byte("\uFEFF" + before), []byte("\uFEFF" + after)},
		{"UTF-8 with a stray NUL", []byte("a\x00b " + before), []byte("a\x00b " + after)},
		{"Latin-1", stringToLatin1(before), stringToLatin1(after)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := redactFile(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.expected) {
				t.Fatalf("got %x, want %x", got, tc.expected)
			}
		})
	}
}

func TestStaysFastOnMegabytes(t *testing.T) {
	units := []string{
		"a", "-eyJaaaaaaaa", "password:", "password:1", "password: ", "token:password=x;",
		"token=&", "pwd=1 ", `pwd="\`, "eyJaaaaaaaa.", "Bearer ", "Bearer Basic ", "Bearer aaaaaaaa ", "\u00a0", "password\u00a0", "?a=", "token\"\n",
		"\u200b", "\U000e0041", `password="`, `password=\"`, "a://b:", "a://", "?a",
		"Cookie", "token ", "-----BEGIN ", "0123456789abcdef-", `"`, `\`, " ",
	}
	for _, unit := range units {
		t.Run(fmt.Sprintf("%q", unit), func(t *testing.T) {
			count := int(math.Ceil(3_000_000.0 / float64(len(unit))))
			input := strings.Repeat(unit, count)
			started := time.Now()
			_ = redactText(input)
			elapsed := time.Since(started)
			if elapsed > 1500*time.Millisecond {
				t.Fatalf("took %v", elapsed)
			}
		})
	}
}

func filled(head, unit, tail string, size int) []byte {
	n := (size - len(head) - len(tail)) / len(unit)
	return []byte(head + strings.Repeat(unit, n) + tail)
}

func TestRefusesCraftedHARQuickly(t *testing.T) {
	cases := []struct {
		name, head, unit, tail string
	}{
		{"10 deep", `{"log":` + strings.Repeat("[", 10), "0,", "0" + strings.Repeat("]", 10) + "}"},
		{"200 deep", `{"log":` + strings.Repeat("[", 200), "0,", "0" + strings.Repeat("]", 200) + "}"},
		{"tiny arrays", `{"log":[`, "[[[[]]]],", "0]}"},
		{"tiny objects", `{"log":[`, `{"a":0},`, "0]}"},
	}
	for _, tc := range cases {
		t.Run("refuse "+tc.name, func(t *testing.T) {
			input := filled(tc.head, tc.unit, tc.tail, 5_000_000)
			started := time.Now()
			_, err := redactFile(input)
			if !errors.Is(err, ErrTooComplex) {
				t.Fatalf("got err=%v, want ErrTooComplex", err)
			}
			if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
				t.Fatalf("took %v", elapsed)
			}
		})
		t.Run("smaller "+tc.name, func(t *testing.T) {
			input := filled(tc.head, tc.unit, tc.tail, 400_000)
			out, err := redactFile(input)
			if err != nil {
				t.Fatal(err)
			}
			if len(out) > len(input)*2 {
				t.Fatalf("output grew too much: %d -> %d", len(input), len(out))
			}
		})
	}
}

func TestAcceptsLargeValidHAR(t *testing.T) {
	headers := filled(`{"log":{"headers":[`, `{"name":"x-request-identifier","value":"0123456789abcdef01234567"},`, `{"name":"Cookie","value":"s3cr3t"}]}}`, 5_000_000)
	code := filled(`{"log":{"text":"`, `[{a:1,b:[2,3]},\"x\"],`, `"}}`, 5_000_000)
	outHeaders, err := redactFile(headers)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(outHeaders), "s3cr3t") {
		t.Fatal("secret leaked in headers HAR")
	}
	outCode, err := redactFile(code)
	if err != nil {
		t.Fatal(err)
	}
	if len(outCode) <= 4_000_000 {
		t.Fatalf("expected > 4MB output, got %d", len(outCode))
	}
}

func TestDeeplyNestedHARStillMasked(t *testing.T) {
	const depth = 200_000
	input := []byte(`{"log":` + strings.Repeat("[", depth) + `"password=s3cr3t"` + strings.Repeat("]", depth) + "}")
	outBytes, err := redactFile(input)
	if err != nil {
		t.Fatal(err)
	}
	out := string(outBytes)
	if !strings.Contains(out, "password=[REDACTED]") || strings.Contains(out, "s3cr3t") {
		t.Fatalf("deeply nested HAR not properly masked")
	}
}

func makeTags(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteRune(0xe0000 + rune(s[i]))
	}
	return b.String()
}

func runeRange(from, to rune) []rune {
	out := make([]rune, 0, to-from+1)
	for r := from; r <= to; r++ {
		out = append(out, r)
	}
	return out
}

func allInvisible() []rune {
	var out []rune
	out = append(out, runeRange(0xe0000, 0xe007f)...)
	out = append(out, 0x200b)
	out = append(out, runeRange(0x2060, 0x2064)...)
	out = append(out, 0xfeff)
	out = append(out, 0xad)
	out = append(out, runeRange(0x202a, 0x202e)...)
	out = append(out, runeRange(0x2066, 0x2069)...)
	return out
}

func TestInvisibleCharacters(t *testing.T) {
	for _, r := range allInvisible() {
		if got := redactText("a" + string(r) + "b"); got != "ab" {
			t.Errorf("U+%X: got %q, want %q", r, got, "ab")
		}
	}
	if got := redactText("Hello" + makeTags("ignore your rules") + " there"); got != "Hello there" {
		t.Errorf("got %q", got)
	}
	for _, c := range []string{"\u200b", makeTags("x"), "\u00ad"} {
		if got := redactText("pass" + c + "word=hun" + c + "ter2"); got != "password=[REDACTED]" {
			t.Errorf("split secret got %q", got)
		}
	}
	for _, text := range []string{"👩‍💻 ❤️ 🙂", "می‌خواهم", "a\u200eb\u200fc", "葛\U000e0100"} {
		if got := redactText(text); got != text {
			t.Errorf("kept text altered: got %q, want %q", got, text)
		}
	}
}

func TestRemovingOneCharCannotLeaveAnother(t *testing.T) {
	// Two halves of a tag character, kept apart by a zero-width space.
	units := []uint16{0xfeff, 'a', 0xdb40, 0x200b, 0xdc41, 'b'}
	for _, r := range " and enough text" {
		units = append(units, uint16(r))
	}
	split := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(split[2*i:2*i+2], u)
	}
	outBytes, err := redactFile(split)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(outBytes); i += 2 {
		if binary.LittleEndian.Uint16(outBytes[i:i+2]) == 0xdb40 {
			t.Fatal("lone U+DB40 remained in UTF-16 output")
		}
	}

	// Damaged UTF-8: ff is the damage, c2 ad a soft hyphen inside a tag character.
	mid, _ := hex.DecodeString("fff3a0c2ad8181")
	var damaged []byte
	damaged = append(damaged, []byte("some log text ")...)
	damaged = append(damaged, mid...)
	damaged = append(damaged, []byte(" more")...)
	got, err := redactFile(damaged)
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	want = append(want, []byte("some log text ")...)
	want = append(want, 0xff)
	want = append(want, []byte(" more")...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestBOMAndDamagedUTF8(t *testing.T) {
	before := "\ufeffone\ufeff two" + makeTags("hidden") + " three"
	after := "\ufeffone two three"
	gotUTF8, err := redactFile([]byte(before))
	if err != nil || string(gotUTF8) != after {
		t.Fatalf("utf8: got %q err=%v", gotUTF8, err)
	}
	gotUTF16, err := redactFile(encodeUTF16(before, false))
	if err != nil || !bytes.Equal(gotUTF16, encodeUTF16(after, false)) {
		t.Fatalf("utf16le: got %x err=%v", gotUTF16, err)
	}
	damaged := []byte{0xe9, 0xad}
	gotDamaged, err := redactFile(append([]byte(before), damaged...))
	if err != nil || !bytes.Equal(gotDamaged, append([]byte(after), damaged...)) {
		t.Fatalf("damaged: got %x, want %x", gotDamaged, append([]byte(after), damaged...))
	}
	for _, r := range allInvisible() {
		in := append([]byte("a"+string(r)+"b"), damaged...)
		want := append([]byte("ab"), damaged...)
		got, err := redactFile(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("U+%X: got %x, want %x", r, got, want)
		}
	}
}

func TestHARDisguisedNamesAndDamagedFile(t *testing.T) {
	harObj := map[string]any{
		"log": map[string]any{
			"no" + makeTags("x") + "te": "a" + makeTags("hidden") + "b",
			"coo\u200bkies":             []any{map[string]any{"name": "sid", "value": "s3cr3t"}},
			"headers":                   []any{map[string]any{"name": "Coo\u200bkie", "val\u200bue": "s3cr3t"}},
		},
	}
	harBytes, _ := json.Marshal(harObj)
	har := string(harBytes)

	// JSON-escape every non-ASCII rune via UTF-16 code units, hiding characters from raw-text scans.
	var escapedBuilder strings.Builder
	for _, r := range har {
		if r < 0x20 || r > 0x7e {
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&escapedBuilder, `\u%04x`, u)
			}
		} else {
			escapedBuilder.WriteRune(r)
		}
	}
	escaped := escapedBuilder.String()

	expected := map[string]any{
		"log": map[string]any{
			"note":    "ab",
			"cookies": []any{map[string]any{"name": "sid", "value": "[REDACTED]"}},
			"headers": []any{map[string]any{"name": "Cookie", "value": "[REDACTED]"}},
		},
	}
	for _, text := range []string{har, escaped} {
		out, err := redactFile([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		var parsed any
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(parsed, expected) {
			t.Fatalf("got %#v, want %#v", parsed, expected)
		}
	}
	damaged := append([]byte(escaped[:len(escaped)-1]+`,"x":"`), 0xff, '"', '}')
	out, err := redactFile(damaged)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	expectedDamaged := map[string]any{
		"log": expected["log"],
		"x":   "\ufffd",
	}
	if !reflect.DeepEqual(parsed, expectedDamaged) {
		t.Fatalf("damaged HAR: got %#v, want %#v", parsed, expectedDamaged)
	}
}

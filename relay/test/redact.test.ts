import assert from "node:assert/strict";
import { test } from "node:test";
import { redactFile, redactText } from "../src/redact.ts";

const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r";
const secrets: [string, string, string][] = [
  ["JWT", `token is ${jwt} ok`, jwt],
  ["authorization header", "> Authorization: Basic dXNlcjpwYXNz\r\n> Accept: */*", "dXNlcjpwYXNz"],
  ["cookie header", "Cookie: sid=abc123; theme=dark", "abc123"],
  ["quoted curl header", "curl -H 'Cookie: sid=abc123' https://x.test", "abc123"],
  ["bearer in prose", "sent Bearer abcdefghijklmnop1234", "abcdefghijklmnop1234"],
  ["GitHub token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"],
  ["AWS key", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"],
  ["API key", "sk-ant-api03-abcdefghijklmnop", "abcdefghijklmnop"],
  ["connection string", "AccountName=a;AccountKey=Zm9vYmFy==;Suffix=x", "Zm9vYmFy"],
  ["URL credentials", "postgres://bob:hunter2@db.test/app", "hunter2"],
  ["SAS signature", "https://a.blob.test/c?sv=1&sig=abc%2Fdef&se=2", "abc%2Fdef"],
  ["JSON password", '{"password": "correct horse"}', "correct horse"],
  ["escaped JSON", '{"body":"{\\"access_token\\":\\"abcdef\\"}"}', "abcdef"],
  ["environment line", "DB_PASSWORD=hunter2", "hunter2"],
  ["YAML password", "password: hunter2x", "hunter2x"],
  ["assignment inside another value", "token:password=hunter", "hunter"],
  ["private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "MIIE"],
  ["join response", '{"sessionId":"0123456789abcdef","token":"s3cr3t"}', "s3cr3t"],
  ["join code", "use 0123456789abcdef-0123456789abcdef0123456789abcdef now", "0123456789abcdef0123456789abcdef"],
  ["admin key", '{"adminKey":"s3cr3t"}', "s3cr3t"],
  ["prefixed token variable", "GITHUB_TOKEN=s3cr3t", "s3cr3t"],
  ["URL code parameter", "https://app.test/callback?code=s3cr3t&x=1", "s3cr3t"],
  ["URL token parameter", "https://app.test/callback?x=1&token=s3cr3t", "s3cr3t"],
  ["encoded URL parameter name", "https://app.test/?user%5Bpassword%5D=s3cr3t", "s3cr3t"],
  ["URL password containing / and @", "postgres://u:p@ss/w0rd@db.example.com/x", "w0rd"],
  ["quoted YAML value", 'password: "hunter2x"', "hunter2x"],
  ["single-quoted value", "api_key: 'secret123'", "secret123"],
  ["lowercase bearer", "bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"],
  ["quoted value with spaces", 'DB_PASSWORD="my secret pass"', "secret pass"],
  ["value with an escaped quote", '{"password": "abc\\"def"}', "def"],
  ["escaped JSON with a nested quote", '{"body":"{\\"password\\":\\"abc\\\\\\"def\\"}"}', "def"],
];
for (const [name, input, secret] of secrets) {
  test(`redacts ${name}`, () => {
    const out = redactText(input);
    assert.ok(!out.includes(secret), out);
    assert.match(out, /\[REDACTED\]/);
  });
}

test("leaves ordinary diagnostics alone", () => {
  for (const text of [
    "The password: field is empty and the Basic plan is selected",
    "GET /api/orders/12345 500 (Internal Server Error) in 1032ms",
    "TypeError: Cannot read properties of undefined (reading 'token') at app.js:10:5",
    "https://example.test/callback?state=1&page=2",
    "the token expired, so a new token was issued",
    "SyntaxError: Unexpected token '<', \"<!DOCTYPE \"... is not valid JSON",
    "Unexpected token: 'x' at line 12345",
    "at http://localhost:3000/@vite/client:12:3",
    "http://registry.test:4873/@scope/pkg",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    '{"password":"","token":null}',
    "if (password === stored) return",
    "2026-12-28T10:00:00Z request id 7f3c1a9e-1111-4222-8333-444455556666",
  ]) {
    assert.equal(redactText(text), text);
  }
});

test("redacts HAR headers, cookies and parameters but keeps the rest", () => {
  const har = {
    log: {
      entries: [
        {
          request: {
            url: "https://x.test/pay",
            headers: [{ name: "Cookie", value: "sid=s3cr3t" }, { name: "Accept", value: "text/html" }],
            cookies: [{ name: "sid", value: "s3cr3t" }],
            queryString: [{ name: "access_token", value: "s3cr3t" }],
          },
          response: { status: 500, content: { text: '{"refresh_token":"s3cr3t","error":"boom"}' } },
        },
      ],
    },
  };
  const out = Buffer.from(redactFile(Buffer.from(JSON.stringify(har)))).toString();
  assert.ok(!out.includes("s3cr3t"), out);
  for (const kept of ["text/html", "https://x.test/pay", "boom", "500"]) assert.ok(out.includes(kept), kept);
  JSON.parse(out);
});

test("leaves binary files unchanged", () => {
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 0xff]);
  assert.deepEqual(redactFile(png), png);
});

test("keeps what surrounds a masked value", () => {
  assert.equal(redactText("postgres://u:p@ss/w0rd@db.example.com/x"), "postgres://u:[REDACTED]@db.example.com/x");
  assert.equal(redactText('{"password": "abc\\"def", "status": 500}'), '{"password": "[REDACTED]", "status": 500}');
  assert.equal(redactText('{"b":"{\\"token\\":\\"a\\",\\"n\\":1}"}'), '{"b":"{\\"token\\":\\"[REDACTED]\\",\\"n\\":1}"}');
  assert.equal(redactText("DB_PASSWORD=\nDB_HOST=db.test"), "DB_PASSWORD=\nDB_HOST=db.test");
});

test("masks secrets in HAR URLs, and in malformed HAR files", () => {
  const url = "https://app.test/callback?code=s3cr3t&token=s3cr3t&page=2";
  const har = { log: { entries: [{ request: { url, headers: [{ name: "Referer", value: url }] }, response: { redirectURL: url, headers: [{ name: "Location", value: url }] } }] } };
  const good = Buffer.from(redactFile(Buffer.from(JSON.stringify(har)))).toString();
  assert.ok(!good.includes("s3cr3t"), good);
  assert.equal(good.match(/page=2/g)?.length, 4);
  const cut = Buffer.from(redactFile(Buffer.from(JSON.stringify(har).slice(0, -10)))).toString();
  assert.ok(cut.startsWith('{"log":') && !cut.includes("s3cr3t"), cut);
});

test("redacts text in other encodings without damaging it", () => {
  const before = "caf\u00e9 password=hunter2 end\r\n";
  const after = "caf\u00e9 password=[REDACTED] end\r\n";
  const le = (s: string) => Buffer.from(s, "utf16le");
  const be = (s: string) => Buffer.from(s, "utf16le").swap16();
  const cases: [string, Buffer, Buffer][] = [
    ["UTF-16LE with BOM", le("\uFEFF" + before), le("\uFEFF" + after)],
    ["UTF-16BE with BOM", be("\uFEFF" + before), be("\uFEFF" + after)],
    ["UTF-16LE without BOM", le(before), le(after)],
    ["UTF-16BE without BOM", be(before), be(after)],
    ["UTF-16LE with an odd byte", Buffer.concat([le("\uFEFF" + before), Buffer.from([65])]), Buffer.concat([le("\uFEFF" + after), Buffer.from([65])])],
    ["UTF-8 with BOM", Buffer.from("\uFEFF" + before), Buffer.from("\uFEFF" + after)],
    ["UTF-8 with a stray NUL", Buffer.from("a\0b " + before), Buffer.from("a\0b " + after)],
    ["Latin-1", Buffer.from(before, "latin1"), Buffer.from(after, "latin1")],
  ];
  for (const [name, input, expected] of cases) assert.deepEqual(Buffer.from(redactFile(input)), expected, name);
});

// Repeating units chosen so that a rule which rescans would take minutes or hours.
for (const unit of ["a", "-eyJaaaaaaaa", "password:", "password:1", "password: ", "token:password=x;", "token=&", "pwd=1 ", "pwd=\"\\", "eyJaaaaaaaa.", "Bearer ", "?a=", "token\"\n", 'password="', 'password=\\"', "a://b:", "a://", "?a", "Cookie", "token ", "-----BEGIN ", "0123456789abcdef-", '"', "\\", " "]) {
  test(`stays fast on megabytes of ${JSON.stringify(unit)}`, () => {
    const input = unit.repeat(Math.ceil(3_000_000 / unit.length));
    const started = performance.now();
    redactText(input);
    const ms = performance.now() - started;
    assert.ok(ms < 1500, `${Math.round(ms)} ms`);
  });
}

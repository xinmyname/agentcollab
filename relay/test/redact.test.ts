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
  ["private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "MIIE"],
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

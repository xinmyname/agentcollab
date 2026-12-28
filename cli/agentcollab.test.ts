import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";

// Runs the real command against a stand-in relay that records what it receives.
const cli = fileURLToPath(new URL("./agentcollab.ts", import.meta.url));
const ID = "0123456789abcdef";
let server: Server;
let url: string;
let home: string;
let requests: { method: string; path: string; body: string }[] = [];
let reply: unknown = {};

before(async () => {
  server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    requests.push({ method: req.method!, path: req.url!, body });
    res.setHeader("content-type", "application/json").end(JSON.stringify(reply));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => {
  server.close();
  server.closeAllConnections();
});
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "agentcollab-"));
  requests = [];
  reply = {};
});

afterEach(() => rmSync(home, { recursive: true, force: true }));

function run(args: string[], stdin = ""): Promise<{ code: number | null; out: string; err: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, AGENTCOLLAB_HOME: home } });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("close", (code) => resolve({ code, out, err }));
    child.stdin.end(stdin);
  });
}
const init = () => run(["init", "--url", url]);

test("init accepts https anywhere and http only on this computer", async () => {
  const attempt = async (address: string) => (await run(["init", "--url", address])).code;
  const good = ["https://relay.test", "http://localhost:7071", "http://127.0.0.1:7071", "http://[::1]:7071"];
  const bad = ["http://relay.test", "ftp://localhost", "file:///etc/passwd", "localhost:7071", "nonsense"];
  assert.deepEqual(await Promise.all(bad.map(attempt)), bad.map(() => 1));
  assert.equal(existsSync(join(home, "config.json")), false);
  for (const address of good) assert.equal(await attempt(address), 0, address);
});

test("init keeps the key when the address changes, and never prints it", async () => {
  const first = await init();
  const key = JSON.parse(readFileSync(join(home, "config.json"), "utf8")).adminKey;
  const second = await run(["init", "--url", "https://relay.test"]);
  assert.equal(JSON.parse(first.out).admin_key_sha256, JSON.parse(second.out).admin_key_sha256);
  assert.ok(!(first.out + second.out).includes(key));
});

test("send takes text that starts with a dash, and text from stdin", async () => {
  await init();
  for (const text of ["- item 1", "--wait", "-x"]) assert.equal((await run(["send", ID, text])).code, 0, text);
  assert.equal((await run(["send", ID, "--", "- item 2"])).code, 0);
  assert.equal((await run(["send", ID], "from `stdin`")).code, 0);
  assert.deepEqual(requests.map((r) => r.body), ["- item 1", "--wait", "-x", "- item 2", "from `stdin`"]);
});

test("bad arguments fail without contacting the relay", async () => {
  await init();
  const cases: [string[], RegExp][] = [
    [["send", ID, "hello", "world"], /quotes around the text/],
    [["create", "Checkout", "page", "hangs"], /quotes around the text/],
    [["close", ID, ID], /Too many arguments/],
    [["list", "x"], /Too many arguments/],
    [["create"], /Missing TITLE/],
    [["close"], /Missing SESSION/],
    [["close", "../x"], /not a session ID/],
    [["recv", ID, "--wait", "soon"], /whole number/],
    [["recv", ID, "--bogus"], /Unknown option/],
    [["download", ID, ID], /--out/],
    [["nonsense"], /Unknown command/],
  ];
  const results = await Promise.all(cases.map(([args]) => run(args)));
  results.forEach((r, i) => {
    assert.equal(r.code, 1, cases[i]![0].join(" "));
    assert.match(r.err, cases[i]![1]);
  });
  assert.deepEqual(requests, []);
});

test("help works everywhere, and commands need init first", async () => {
  for (const args of [[], ["--help"], ["-h"], ["send", "--help"]]) assert.match((await run(args)).out, /^Usage:/);
  assert.match((await run(["list"])).err, /Not set up yet/);
});

test("recv remembers its position, and --after leaves it alone", async () => {
  await init();
  const message = { seq: 4, at: "", from: "guest", kind: "text", text: "hi" };
  reply = { state: "open", next: 4, messages: [message] };
  await run(["recv", ID]);
  reply = { state: "open", next: 99, messages: [] };
  await run(["recv", ID, "--after", "99"]);
  await run(["recv", ID, "--after", "0"]);
  reply = { state: "open", next: 4, messages: [] };
  await run(["recv", ID]);
  assert.deepEqual(requests.map((r) => /after=(\d+)/.exec(r.path)?.[1]), ["0", "99", "0", "4"]);
});

test("invisible characters are escaped by recv and removed from the transcript", async () => {
  await init();
  const text = "seen\u{e0068}\u200b\u202e\u009b 👩‍💻";
  reply = { title: "T\u{e0068}", state: "open", next: 1, messages: [{ seq: 1, at: "", from: "guest", kind: "text", text }] };
  const { out } = await run(["recv", ID]);
  assert.ok(out.includes("seen\\udb40\\udc68\\u200b\\u202e\\u009b 👩‍💻"), out);
  assert.equal(JSON.parse(out).messages[0].text, text);
  const transcript = (await run(["transcript", ID])).out;
  assert.ok(transcript.startsWith("# T\n") && transcript.includes("> seen 👩‍💻\n"), JSON.stringify(transcript));
});

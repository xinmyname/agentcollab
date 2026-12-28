import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { createApp } from "../src/app.ts";
import { limits } from "../src/config.ts";
import { sha256 } from "../src/crypto.ts";
import { Store } from "../src/store.ts";

// Runs against the real Azurite emulator, so concurrency and transactions behave as in Azure.
const [blobPort, queuePort, tablePort] = [21000, 21001, 21002];
const account = "devstoreaccount1";
const accountKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="; // Azurite's public, fixed key
const connection = `DefaultEndpointsProtocol=http;AccountName=${account};AccountKey=${accountKey};BlobEndpoint=http://127.0.0.1:${blobPort}/${account};TableEndpoint=http://127.0.0.1:${tablePort}/${account};`;

const ADMIN = "test-admin-key";
let azurite: ChildProcess;
let folder: string;
let clock = 0;
let app: ReturnType<typeof createApp>;

before(async () => {
  folder = await mkdtemp(join(tmpdir(), "azurite-"));
  const bin = new URL("../node_modules/.bin/azurite", import.meta.url).pathname;
  const ports = ["--blobPort", blobPort, "--queuePort", queuePort, "--tablePort", tablePort].map(String);
  azurite = spawn(bin, ["--silent", "--disableTelemetry", "--skipApiVersionCheck", "--location", folder, ...ports], { stdio: "ignore" });
  for (let i = 0; ; i++) {
    const up = await Promise.all([blobPort, tablePort].map((p) => fetch(`http://127.0.0.1:${p}/`).then(() => true, () => false)));
    if (up.every(Boolean)) break;
    if (i > 100) throw new Error("Azurite did not start");
    await new Promise((r) => setTimeout(r, 100));
  }
});
after(async () => {
  azurite.kill("SIGKILL"); // A polite stop waits for idle keep-alive connections.
  await rm(folder, { recursive: true, force: true });
});
beforeEach(() => {
  clock = 0;
  app = createApp({
    store: Store.fromEnv({ STORAGE_CONNECTION_STRING: connection }),
    adminKeyHash: sha256(ADMIN),
    guestInstructions: "Relay: {{RELAY_URL}}",
    now: () => Date.now() + clock,
  });
});

async function call(method: string, path: string, token?: string, body?: string | Uint8Array<ArrayBuffer>, headers: Record<string, string> = {}) {
  const res = await app.handle(
    new Request(`https://relay.test${path}`, { method, body, headers: { ...headers, ...(token ? { authorization: `Bearer ${token}` } : {}) } }),
  );
  const raw = Buffer.from(await res.arrayBuffer());
  const isJson = res.headers.get("content-type")?.includes("json");
  return { status: res.status, headers: res.headers, raw, body: isJson ? JSON.parse(raw.toString()) : undefined };
}
async function open() {
  const created = await call("POST", "/sessions", ADMIN, "Checkout hangs");
  assert.equal(created.status, 201);
  return { id: created.body.id as string, code: created.body.joinCode as string };
}
async function joined() {
  const { id, code } = await open();
  const res = await call("POST", "/join", undefined, code);
  assert.equal(res.status, 200);
  return { id, code, guest: res.body.token as string };
}

test("a full conversation", async () => {
  const { id, guest } = await joined();
  assert.equal((await call("POST", `/sessions/${id}/messages`, guest, "It hangs. Émoji 🙂")).status, 201);
  const got = await call("GET", `/sessions/${id}/messages?after=0`, ADMIN);
  assert.deepEqual(got.body.messages.map((m: any) => [m.from, m.text]), [["system", "The guest agent joined."], ["guest", "It hangs. Émoji 🙂"]]);
  await call("POST", `/sessions/${id}/messages`, ADMIN, "Any console errors?");
  const reply = await call("GET", `/sessions/${id}/messages?after=2`, guest);
  assert.deepEqual(reply.body.messages.map((m: any) => m.text), ["Any console errors?"]);
  assert.equal(reply.body.next, 3);
  const everything = await call("GET", `/sessions/${id}/messages?all=true`, ADMIN);
  assert.equal(everything.body.messages.length, 3);
});

test("developer endpoints reject everyone else", async () => {
  const { id, guest } = await joined();
  for (const token of [undefined, "wrong", guest]) {
    assert.equal((await call("POST", "/sessions", token, "x")).status, 401);
    assert.equal((await call("GET", "/sessions", token)).status, 401);
    assert.equal((await call("DELETE", `/sessions/${id}`, token)).status, 401);
    assert.equal((await call("POST", `/sessions/${id}/invite`, token)).status, 401);
  }
});

test("no admin key configured means no developer access", async () => {
  app = createApp({ store: Store.fromEnv({ STORAGE_CONNECTION_STRING: connection }), adminKeyHash: undefined, guestInstructions: "" });
  for (const token of [undefined, "", "undefined"]) assert.equal((await call("GET", "/sessions", token)).status, 401);
});

test("a guest cannot reach another session", async () => {
  const a = await joined();
  const b = await joined();
  assert.equal((await call("GET", `/sessions/${b.id}`, a.guest)).status, 401);
  assert.equal((await call("GET", `/sessions/${b.id}/messages`, a.guest)).status, 401);
  assert.equal((await call("POST", `/sessions/${b.id}/messages`, a.guest, "x")).status, 401);
  assert.equal((await call("POST", `/sessions/${b.id}/close`, a.guest)).status, 401);
  const file = await call("POST", `/sessions/${b.id}/attachments?name=a.txt`, b.guest, "data");
  assert.equal((await call("GET", `/sessions/${b.id}/attachments/${file.body.attachmentId}`, a.guest)).status, 401);
  assert.equal((await call("GET", `/sessions/${a.id}/attachments/${file.body.attachmentId}`, a.guest)).status, 404);
  // Whether a session exists is not revealed.
  assert.equal((await call("GET", "/sessions/0000000000000000", a.guest)).status, 401);
});

test("a join code works once, even when redeemed concurrently", async () => {
  const { code } = await open();
  const results = await Promise.all(Array.from({ length: 6 }, () => call("POST", "/join", undefined, code)));
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 403, 403, 403, 403, 403]);
});

test("a join code expires, and a wrong one fails", async () => {
  const { id, code } = await open();
  assert.equal((await call("POST", "/join", undefined, `${id}-${"0".repeat(32)}`)).status, 403);
  assert.equal((await call("POST", "/join", undefined, "nonsense")).status, 403);
  clock = limits.joinCodeTtlMs + 1000;
  assert.equal((await call("POST", "/join", undefined, code)).status, 403);
});

test("join attempts are limited per client address", async () => {
  // Fixed mid-minute time, so that the attempts cannot straddle two windows.
  clock = 60_000 - (Date.now() % 60_000) + 5_000;
  const attempt = (ip: string) => call("POST", "/join", undefined, "nonsense", { "x-forwarded-for": `6.6.6.6, ${ip}:1234` });
  for (let i = 0; i < limits.joinAttemptsPerMinute; i++) assert.equal((await attempt("1.1.1.1")).status, 403);
  assert.equal((await attempt("1.1.1.1")).status, 429);
  assert.equal((await attempt("2.2.2.2")).status, 403);
});

test("a new invitation revokes the earlier guest", async () => {
  const { id, guest } = await joined();
  const again = await call("POST", `/sessions/${id}/invite`, ADMIN);
  assert.equal(again.status, 201);
  assert.equal((await call("GET", `/sessions/${id}`, guest)).status, 401);
  assert.equal((await call("POST", "/join", undefined, again.body.joinCode)).status, 200);
});

test("closing ends guest access but keeps the log for the developer", async () => {
  const { id, guest } = await joined();
  await call("POST", `/sessions/${id}/messages`, guest, "hello");
  assert.equal((await call("POST", `/sessions/${id}/close`, ADMIN)).body.state, "closed");
  assert.equal((await call("GET", `/sessions/${id}/messages`, guest)).status, 410);
  assert.equal((await call("POST", `/sessions/${id}/messages`, guest, "x")).status, 410);
  assert.equal((await call("POST", `/sessions/${id}/messages`, ADMIN, "x")).status, 410);
  assert.equal((await call("GET", `/sessions/${id}/messages?all=true`, ADMIN)).body.messages.length, 3);
});

test("the guest can close the session, and an unused code dies with it", async () => {
  const { id, guest } = await joined();
  assert.equal((await call("POST", `/sessions/${id}/close`, guest)).status, 200);
  const other = await open();
  await call("POST", `/sessions/${other.id}/close`, ADMIN);
  assert.equal((await call("POST", "/join", undefined, other.code)).status, 403);
});

test("sessions expire", async () => {
  const { id, guest } = await joined();
  clock = limits.sessionTtlMs + 1000;
  assert.equal((await call("GET", `/sessions/${id}/messages`, guest)).status, 410);
  assert.equal((await call("GET", `/sessions/${id}`, ADMIN)).body.state, "expired");
});

test("waiting returns as soon as the other side writes, and ignores your own messages", async () => {
  const { id, guest } = await joined();
  const started = Date.now();
  const waiting = call("GET", `/sessions/${id}/messages?after=1&wait=20`, ADMIN);
  await call("POST", `/sessions/${id}/messages`, ADMIN, "mine");
  await new Promise((r) => setTimeout(r, 1200));
  await call("POST", `/sessions/${id}/messages`, guest, "theirs");
  const got = await waiting;
  assert.deepEqual(got.body.messages.map((m: any) => m.text), ["theirs"]);
  assert.equal(got.body.next, 3);
  assert.ok(Date.now() - started < 6000);
});

test("waiting gives up at the deadline, and stops when the session closes", async () => {
  const { id, guest } = await joined();
  const empty = await call("GET", `/sessions/${id}/messages?after=1&wait=1`, guest);
  assert.deepEqual([empty.status, empty.body.messages.length, empty.body.next], [200, 0, 1]);
  const waiting = call("GET", `/sessions/${id}/messages?after=1&wait=20`, guest);
  await call("POST", `/sessions/${id}/close`, ADMIN);
  assert.equal((await waiting).status, 410);
});

test("concurrent messages all arrive, in order, with unique numbers", async () => {
  const { id, guest } = await joined();
  const sent = await Promise.all(Array.from({ length: 8 }, (_, i) => call("POST", `/sessions/${id}/messages`, i % 2 ? guest : ADMIN, `m${i}`)));
  assert.ok(sent.every((r) => r.status === 201), JSON.stringify(sent.map((r) => r.status)));
  const all = await call("GET", `/sessions/${id}/messages?all=true`, ADMIN);
  assert.deepEqual(all.body.messages.map((m: any) => m.seq), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
});

test("attachments round-trip, with text redacted and names made safe", async () => {
  const { id, guest } = await joined();
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0, 0xff]);
  const image = await call("POST", `/sessions/${id}/attachments?name=shot.png`, guest, png);
  const back = await call("GET", `/sessions/${id}/attachments/${image.body.attachmentId}`, ADMIN);
  assert.deepEqual(new Uint8Array(back.raw), png);
  assert.equal(back.headers.get("content-disposition"), "attachment");
  const log = await call("POST", `/sessions/${id}/attachments?name=${encodeURIComponent("../../.e\nvil.log")}`, guest, "DB_PASSWORD=hunter2");
  assert.equal((await call("GET", `/sessions/${id}/attachments/${log.body.attachmentId}`, ADMIN)).raw.toString(), "DB_PASSWORD=[REDACTED]");
  const { messages } = (await call("GET", `/sessions/${id}/messages`, ADMIN)).body;
  assert.deepEqual(messages.slice(1).map((m: any) => m.name), ["shot.png", "e_vil.log"]);
});

test("messages are redacted before storage", async () => {
  const { id, guest } = await joined();
  await call("POST", `/sessions/${id}/messages`, guest, "Cookie: sid=abc123");
  const { messages } = (await call("GET", `/sessions/${id}/messages`, ADMIN)).body;
  assert.equal(messages[1].text, "Cookie: [REDACTED]");
});

test("size limits and bad input", async () => {
  const { id, guest } = await joined();
  const path = `/sessions/${id}/messages`;
  assert.equal((await call("POST", path, guest, "a".repeat(limits.messageBytes))).status, 201);
  assert.equal((await call("POST", path, guest, "a".repeat(limits.messageBytes + 1))).status, 413);
  assert.equal((await call("POST", path, guest, "")).status, 400);
  assert.equal((await call("POST", path, guest, new Uint8Array([0xff, 0xfe]))).status, 400);
  assert.equal((await call("GET", `${path}?after=-1`, guest)).status, 400);
  assert.equal((await call("POST", `/sessions/${id}/attachments?name=big`, guest, new Uint8Array(limits.attachmentBytes + 1))).status, 413);
  assert.equal((await call("POST", `/sessions/${id}/attachments`, guest, "x")).status, 400);
  assert.equal((await call("GET", "/sessions/x'%20or%20'1", ADMIN)).status, 404);
});

test("delete removes a session, and purge removes only old ones", async () => {
  const { id, guest } = await joined();
  const file = await call("POST", `/sessions/${id}/attachments?name=a.txt`, guest, "data");
  assert.equal((await call("DELETE", `/sessions/${id}`, ADMIN)).status, 200);
  assert.equal((await call("GET", `/sessions/${id}`, ADMIN)).status, 404);
  assert.equal((await call("GET", `/sessions/${id}/attachments/${file.body.attachmentId}`, ADMIN)).status, 404);
  const kept = await open();
  assert.equal(await app.purge(), 0);
  clock = limits.retentionMs + 60_000;
  assert.ok((await app.purge()) >= 1);
  assert.equal((await call("GET", `/sessions/${kept.id}`, ADMIN)).status, 404);
});

test("instructions are public and carry the relay address", async () => {
  assert.equal((await call("GET", "/instructions")).raw.toString(), "Relay: https://relay.test");
});

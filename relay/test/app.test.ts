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
let store: Store;
let app: ReturnType<typeof createApp>;
const useLimits = (overrides: Partial<typeof limits>) => {
  app = createApp({ store, adminKeyHash: sha256(ADMIN), guestInstructions: "Relay: {{RELAY_URL}}", now: () => Date.now() + clock, limits: overrides });
};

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
  store = Store.fromEnv({ STORAGE_CONNECTION_STRING: connection });
  useLimits({});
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
  await call("POST", `/sessions/${id}/messages`, ADMIN, "earlier");
  const again = await call("POST", `/sessions/${id}/invite`, ADMIN);
  assert.equal(again.status, 201);
  assert.equal((await call("GET", `/sessions/${id}`, guest)).status, 401);
  const rejoined = await call("POST", "/join", undefined, again.body.joinCode);
  assert.equal(rejoined.status, 200);
  // Deliberate: the same user reconnecting keeps the earlier conversation.
  const history = await call("GET", `/sessions/${id}/messages?all=true`, rejoined.body.token);
  assert.deepEqual(history.body.messages.map((m: any) => m.text).slice(0, 2), ["The guest agent joined.", "earlier"]);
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
  assert.deepEqual(await app.purge(), { purged: 0, failed: [] });
  clock = limits.retentionMs + 60_000;
  assert.ok((await app.purge()).purged >= 1);
  assert.equal((await call("GET", `/sessions/${kept.id}`, ADMIN)).status, 404);
});

test("instructions are public and carry the relay address", async () => {
  assert.equal((await call("GET", "/instructions")).raw.toString(), "Relay: https://relay.test");
});

test("nothing can be added behind a delete", async () => {
  const { id, guest } = await joined();
  await call("POST", `/sessions/${id}/messages`, guest, "hello");
  const list = store.messages.bind(store);
  const late: number[] = [];
  store.messages = async (...args) => {
    const found = await list(...args);
    // Lands after the delete has listed what to remove.
    late.push((await call("POST", `/sessions/${id}/messages`, ADMIN, "late")).status);
    late.push((await call("POST", `/sessions/${id}/attachments?name=a.txt`, guest, "late")).status);
    return found;
  };
  assert.equal((await call("DELETE", `/sessions/${id}`, ADMIN)).status, 200);
  assert.deepEqual(late, [410, 401]);
  assert.deepEqual(await list(id, 0), []);
});

test("simultaneous deletes all succeed", async () => {
  const { id, guest } = await joined();
  for (let i = 0; i < 5; i++) await call("POST", `/sessions/${id}/messages`, guest, `m${i}`);
  for (let i = 0; i < 3; i++) await call("POST", `/sessions/${id}/attachments?name=a.txt`, guest, "data");
  const results = await Promise.all(Array.from({ length: 5 }, () => call("DELETE", `/sessions/${id}`, ADMIN)));
  assert.deepEqual(results.map((r) => r.status), [200, 200, 200, 200, 200]);
  assert.deepEqual(await store.messages(id, 0), []);
});

test("a message that masking makes too long is refused, not failed", async () => {
  const { id, guest } = await joined();
  const path = `/sessions/${id}/messages`;
  assert.equal((await call("POST", path, guest, "pwd=1 ".repeat(2666))).status, 413);
  // "pwd=[REDACTED] " is 15 characters, so this is stored as 32,760 of the 32,768 allowed.
  assert.equal((await call("POST", path, guest, "pwd=1 ".repeat(2184))).status, 201);
});

test("blank titles and attachment names are refused", async () => {
  assert.equal((await call("POST", "/sessions", ADMIN, "  \n ")).status, 400);
  const { id, guest } = await joined();
  for (const name of ["%20%20", "..", ".%20."]) {
    assert.equal((await call("POST", `/sessions/${id}/attachments?name=${name}`, guest, "x")).status, 400, name);
  }
});

test("join limits tell IPv6 clients apart and ignore ports", async () => {
  clock = 60_000 - (Date.now() % 60_000) + 5_000;
  useLimits({ joinAttemptsPerMinute: 1 });
  const attempt = async (ip: string) => (await call("POST", "/join", undefined, "nonsense", { "x-forwarded-for": ip })).status;
  assert.deepEqual(
    [await attempt("2001:db8::1234"), await attempt("2001:db8::5678"), await attempt("[2001:db8::1234]:443"), await attempt("3.3.3.3:1"), await attempt("3.3.3.3:2")],
    [403, 403, 429, 403, 429],
  );
});

test("a session stops accepting messages and attachments at its limits", async () => {
  useLimits({ messagesPerSession: 3, attachmentsPerSession: 1 });
  const { id, guest } = await joined(); // Joining is message 1.
  const attach = () => call("POST", `/sessions/${id}/attachments?name=a.txt`, guest, "x");
  assert.equal((await attach()).status, 201);
  assert.equal((await attach()).body.error, "attachment_limit");
  assert.equal((await call("POST", `/sessions/${id}/messages`, guest, "x")).status, 201);
  assert.equal((await call("POST", `/sessions/${id}/messages`, guest, "x")).body.error, "message_limit");
  // It can still be closed.
  assert.equal((await call("POST", `/sessions/${id}/close`, guest)).status, 200);
});

test("closed and expired sessions cannot be reopened or closed again", async () => {
  const a = await joined();
  await call("POST", `/sessions/${a.id}/close`, ADMIN);
  const b = await joined();
  assert.equal((await call("POST", `/sessions/${a.id}/invite`, ADMIN)).status, 410);
  assert.equal((await call("POST", `/sessions/${a.id}/close`, ADMIN)).status, 410);
  clock = limits.sessionTtlMs + 1000;
  assert.equal((await call("POST", `/sessions/${b.id}/invite`, ADMIN)).status, 410);
  assert.equal((await call("POST", `/sessions/${b.id}/close`, ADMIN)).status, 410);
});

test("a new invitation interrupts a waiting guest", async () => {
  const { id, guest } = await joined();
  const waiting = call("GET", `/sessions/${id}/messages?after=1&wait=20`, guest);
  await new Promise((r) => setTimeout(r, 200));
  await call("POST", `/sessions/${id}/invite`, ADMIN);
  assert.equal((await waiting).status, 401);
});

test("a failed attachment leaves no file behind", async () => {
  const { id, guest } = await joined();
  const put = store.putFile.bind(store);
  let fileId = "";
  store.putFile = async (session, file, data) => {
    fileId = file;
    await put(session, file, data);
    assert.ok(await store.getFile(session, file));
    await call("POST", `/sessions/${id}/close`, ADMIN);
  };
  assert.equal((await call("POST", `/sessions/${id}/attachments?name=a.txt`, guest, "x")).status, 410);
  assert.equal(await store.getFile(id, fileId), undefined);
});

test("one failed delete does not stop the purge", async () => {
  const ids = [(await open()).id, (await open()).id, (await open()).id];
  const remove = store.delete.bind(store);
  store.delete = async (id) => {
    if (id === ids[1]) throw new Error("storage unavailable");
    await remove(id);
  };
  clock = limits.retentionMs + 60_000;
  assert.deepEqual((await app.purge()).failed, [ids[1]]);
  assert.equal(await store.get(ids[0]!), undefined);
  assert.equal(await store.get(ids[2]!), undefined);
  await remove(ids[1]!);
});

test("oversized or unauthorized bodies are refused without being read through", async () => {
  const { id } = await open();
  const send = async (path: string, headers: Record<string, string>) => {
    let pulled = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        if (pulled > 100) controller.close();
        else controller.enqueue(new Uint8Array(1024));
      },
    });
    const res = await app.handle(new Request(`https://relay.test${path}`, { method: "POST", body, headers, duplex: "half" } as RequestInit));
    return { status: res.status, pulled };
  };
  const declared = await send("/join", { "content-length": "102400" });
  const undeclared = await send("/join", {});
  const anonymous = await send(`/sessions/${id}/attachments?name=a`, {});
  assert.deepEqual([declared.status, undeclared.status, anonymous.status], [413, 413, 401]);
  for (const { pulled } of [declared, undeclared, anonymous]) assert.ok(pulled <= 3, `${pulled} chunks`);
});

test("an attachment that masking makes too large is refused and not stored", async () => {
  useLimits({ storedAttachmentBytes: 1000 });
  const { id, guest } = await joined();
  let stored = 0;
  const put = store.putFile.bind(store);
  store.putFile = async (...args) => {
    stored++;
    await put(...args);
  };
  const attach = (body: string) => call("POST", `/sessions/${id}/attachments?name=a.txt`, guest, body);
  const refused = await attach("pwd=1 ".repeat(100)); // 600 bytes, 1500 once masked
  assert.deepEqual([refused.status, refused.body.error, stored], [413, "too_large", 0]);
  assert.equal((await attach("pwd=1 ".repeat(60))).status, 201);
  assert.equal(stored, 1);
});

test("invisible characters are removed from messages and titles", async () => {
  const hidden = "\u{e0068}\u{e0069}\u200b";
  const { id, guest } = await joined();
  const path = `/sessions/${id}/messages`;
  assert.equal((await call("POST", path, guest, hidden)).body.error, "empty_body");
  await call("POST", path, guest, `seen${hidden}`);
  assert.equal((await call("GET", path, ADMIN)).body.messages.at(-1).text, "seen");
  assert.equal((await call("POST", "/sessions", ADMIN, hidden)).status, 400);
  const created = await call("POST", "/sessions", ADMIN, `Checkout${hidden} hangs`);
  assert.equal(created.body.title, "Checkout hangs");
  assert.equal((await call("GET", `/sessions/${created.body.id}`, ADMIN)).body.title, "Checkout hangs");
  assert.equal((await call("POST", "/join", undefined, created.body.joinCode)).body.title, "Checkout hangs");
});

test("a HAR file that is too complex is refused and not stored", async () => {
  const { id, guest } = await joined();
  let stored = 0;
  store.putFile = async () => void stored++;
  const refused = await call("POST", `/sessions/${id}/attachments?name=x.har`, guest, '{"log":[' + "[],".repeat(300_000) + "0]}");
  assert.deepEqual([refused.status, refused.body.error, stored], [413, "too_complex", 0]);
});

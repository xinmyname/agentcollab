#!/usr/bin/env node
// Developer-side client for the AgentCollab relay. Runs directly on Node 24+, with no dependencies.
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const HELP = `Usage: agentcollab <command>

  init --url URL            Create the admin key and save the relay address
  create TITLE              Start a session and print the invitation
  invite SESSION            Issue a new join code, so the same user can reconnect.
                            Revokes earlier guest access, but keeps the history visible
  list                      List sessions
  recv SESSION [--wait S]   Print new messages from the guest, waiting up to S seconds
       [--after N]          Read from message N, leaving the saved position as it is
  send SESSION [TEXT]       Send a message (from stdin if TEXT is omitted)
  attach SESSION FILE       Send a file
  download SESSION ID --out FILE
  transcript SESSION        Print the whole conversation as Markdown
  close SESSION             End the session
  delete SESSION            Permanently delete the session and its files
  instructions              Print the instructions for the developer's agent
`;

const dir = process.env.AGENTCOLLAB_HOME ?? join(homedir(), ".config", "agentcollab");
const configFile = join(dir, "config.json");
const cursorFile = join(dir, "cursors.json");

interface Config { url: string; adminKey: string }
interface Message { seq: number; at: string; from: string; kind: string; text: string; attachmentId?: string; name?: string; size?: number }
interface Batch { state: string; next: number; messages: Message[] }

class UserError extends Error {}

const readJson = <T>(file: string): T | undefined => (existsSync(file) ? (JSON.parse(readFileSync(file, "utf8")) as T) : undefined);

function writePrivate(file: string, value: unknown) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(file, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
  chmodSync(file, 0o600);
}

function config(): Config {
  const found = readJson<Config>(configFile);
  if (!found) throw new UserError("Not set up yet. Run: agentcollab init --url URL");
  return found;
}

async function api(method: string, path: string, body?: string | Uint8Array<ArrayBuffer>): Promise<Response> {
  const { url, adminKey } = config();
  let res: Response;
  try {
    res = await fetch(url + path, {
      method,
      body,
      headers: { authorization: `Bearer ${adminKey}`, ...(body === undefined ? {} : { "content-type": "application/octet-stream" }) },
      signal: AbortSignal.timeout(90_000),
      redirect: "error",
    });
  } catch (error) {
    const { message, cause } = error as Error;
    throw new UserError(`Cannot reach the relay at ${url}: ${(cause as Error | undefined)?.message ?? message}`);
  }
  if (!res.ok) {
    const detail = (await res.json().catch(() => undefined)) as { message?: string } | undefined;
    throw new UserError(`${detail?.message ?? "Request failed."} (HTTP ${res.status})`);
  }
  return res;
}
const apiJson = async <T>(...args: Parameters<typeof api>) => (await (await api(...args)).json()) as T;

// Characters a terminal does not show, but an agent reading the output would still see: tags, zero-width
// characters and bidirectional controls. The relay removes them too; this is its list, in redact.ts.
const INVISIBLE = "\\u00AD\\u200B\\u202A-\\u202E\\u2060-\\u2064\\u2066-\\u2069\\uFEFF\\uDB40\\u{E0000}-\\u{E007F}";
const UNSAFE_TEXT = new RegExp(`[\\0-\\x08\\x0B-\\x1F\\x7F-\\x9F${INVISIBLE}]`, "gu");
const UNSAFE_JSON = new RegExp(`[\\x7F-\\x9F${INVISIBLE}]`, "gu");

/** Removes control and invisible characters, so guest text cannot drive the terminal or hide anything. */
const clean = (text: string) => text.replace(/\r\n?/g, "\n").replace(UNSAFE_TEXT, "");
/** JSON.stringify escapes only C0 controls, so escape the rest, one UTF-16 code unit at a time. */
const printJson = (value: unknown) =>
  console.log(
    JSON.stringify(value, null, 2).replace(UNSAFE_JSON, (c) => c.split("").map((unit) => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0")).join("")),
  );

interface Invite { id: string; title: string; joinCode: string; joinExpiresAt: string }
function printInvite(s: Invite) {
  const { url } = config();
  console.log(`Session: ${s.id}
Send the text between the lines to the user, privately. The code works once and expires at ${s.joinExpiresAt}.

----------------------------------------------------------------------
I'd like your help diagnosing a problem with a web application: "${clean(s.title)}".
The developer's agent will ask you for information through a relay. Please read the
instructions first, explain to me what will be shared, and join only if I agree.

Instructions: ${url}/instructions
Join code (single use): ${s.joinCode}
----------------------------------------------------------------------`);
}

async function recv(id: string, wait: number, after?: number): Promise<Batch> {
  const cursors = readJson<Record<string, number>>(cursorFile) ?? {};
  const deadline = Date.now() + wait * 1000;
  let next = after ?? cursors[id] ?? 0;
  for (;;) {
    const left = Math.max(0, Math.min(25, Math.ceil((deadline - Date.now()) / 1000)));
    const batch = await apiJson<Batch>("GET", `/sessions/${id}/messages?after=${next}&wait=${left}`);
    next = batch.next;
    if (batch.messages.length || batch.state !== "open" || Date.now() >= deadline) {
      if (after === undefined) writePrivate(cursorFile, { ...readJson<Record<string, number>>(cursorFile), [id]: next });
      return batch;
    }
  }
}

async function transcript(id: string) {
  const s = await apiJson<{ title: string; state: string; createdAt: string }>("GET", `/sessions/${id}`);
  const { messages } = await apiJson<Batch>("GET", `/sessions/${id}/messages?after=0&all=true`);
  const out = [`# ${clean(s.title).replaceAll("\n", " ")}`, "", `Session ${id}, ${s.state}, created ${s.createdAt}`];
  for (const m of messages) {
    const file = m.attachmentId ? ` (attachment ${m.attachmentId}, ${m.size} bytes)` : "";
    // Quoting every line stops message text from imitating a heading or another speaker.
    out.push("", `## ${m.seq}. ${m.from}, ${m.at}`, "", ...(clean(m.text) + file).split("\n").map((line) => `> ${line}`));
  }
  console.log(out.join("\n"));
}

function init(url: string | undefined) {
  if (!url) throw new UserError("Give the relay address: agentcollab init --url URL");
  const parsed = URL.canParse(url) ? new URL(url) : undefined;
  const local = parsed && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (!parsed || !(parsed.protocol === "https:" || (parsed.protocol === "http:" && local))) {
    throw new UserError("The relay address must be an https:// URL. Only this computer may use http://.");
  }
  // Keep an existing key, so that changing the address does not lock the developer out.
  const adminKey = readJson<Config>(configFile)?.adminKey ?? randomBytes(32).toString("base64url");
  writePrivate(configFile, { url: parsed.origin, adminKey });
  printJson({ url: parsed.origin, config: configFile, admin_key_sha256: createHash("sha256").update(adminKey).digest("hex") });
}

/** The most positional arguments each command takes. */
const arity: Record<string, number> = {
  init: 0, create: 1, invite: 1, list: 0, recv: 1, send: 2, attach: 2, download: 2, transcript: 1, close: 1, delete: 1, instructions: 0,
};
const takesText = ["create", "send"];

function parse(argv: string[]) {
  const help = argv.includes("--help") || argv.includes("-h");
  if (!help && takesText.includes(argv[0] ?? "")) {
    // These have no options, so text such as "- item" is taken as it is. A "--" separator is allowed.
    const separator = argv.indexOf("--");
    return { values: {}, positionals: argv.filter((_, i) => i !== separator) };
  }
  return parseArgs({
    args: help ? ["--help"] : argv,
    allowPositionals: true,
    options: { url: { type: "string" }, wait: { type: "string" }, after: { type: "string" }, out: { type: "string" }, help: { type: "boolean" } },
  });
}

async function main() {
  const { values, positionals }: { values: { url?: string; wait?: string; after?: string; out?: string; help?: boolean }; positionals: string[] } =
    parse(process.argv.slice(2));
  const [command, ...args] = positionals;
  const need = (index: number, name: string) => {
    const value = args[index];
    if (!value) throw new UserError(`Missing ${name}. See: agentcollab --help`);
    return value;
  };
  const session = () => {
    const id = need(0, "SESSION");
    if (!/^[0-9a-f]{16}$/.test(id)) throw new UserError(`"${id}" is not a session ID.`);
    return id;
  };
  const count = (name: "wait" | "after") => {
    const raw = values[name];
    if (raw === undefined) return undefined;
    if (!/^\d+$/.test(raw)) throw new UserError(`--${name} must be a whole number.`);
    return Number(raw);
  };

  if (values.help || !command) return console.log(HELP);
  if (args.length > (arity[command] ?? Infinity)) {
    throw new UserError(`Too many arguments for "${command}".${takesText.includes(command) ? " Put quotes around the text." : ""}`);
  }
  switch (command) {
    case "init":
      return init(values.url);
    case "create":
      return printInvite(await apiJson<Invite>("POST", "/sessions", need(0, "TITLE")));
    case "invite":
      return printInvite(await apiJson<Invite>("POST", `/sessions/${session()}/invite`));
    case "list":
      return printJson(await apiJson("GET", "/sessions"));
    case "recv":
      return printJson(await recv(session(), count("wait") ?? 0, count("after")));
    case "send": {
      const id = session();
      return printJson(await apiJson("POST", `/sessions/${id}/messages`, args[1] ?? readFileSync(0, "utf8")));
    }
    case "attach": {
      const id = session();
      const file = need(1, "FILE");
      return printJson(await apiJson("POST", `/sessions/${id}/attachments?name=${encodeURIComponent(basename(file))}`, new Uint8Array(readFileSync(file))));
    }
    case "download": {
      const id = session();
      const fileId = need(1, "ATTACHMENT_ID");
      if (!values.out) throw new UserError("Say where to save it: --out FILE");
      const res = await api("GET", `/sessions/${id}/attachments/${encodeURIComponent(fileId)}`);
      // "wx" refuses to overwrite an existing file.
      writeFileSync(values.out, new Uint8Array(await res.arrayBuffer()), { flag: "wx", mode: 0o600 });
      return printJson({ saved: values.out });
    }
    case "transcript":
      return transcript(session());
    case "close":
      return printJson(await apiJson("POST", `/sessions/${session()}/close`));
    case "delete":
      return printJson(await apiJson("DELETE", `/sessions/${session()}`));
    case "instructions": {
      const here = dirname(realpathSync(fileURLToPath(import.meta.url)));
      return console.log(readFileSync(join(here, "..", "instructions", "developer.md"), "utf8"));
    }
    default:
      throw new UserError(`Unknown command "${command}".\n\n${HELP}`);
  }
}

main().catch((error: NodeJS.ErrnoException) => {
  const expected = error instanceof UserError || typeof error.code === "string";
  console.error(expected ? `Error: ${error.message}` : error);
  process.exitCode = 1;
});

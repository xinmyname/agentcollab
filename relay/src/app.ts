import { limits as defaultLimits } from "./config.ts";
import { matches, newId, newJoinSecret, newToken, sha256 } from "./crypto.ts";
import { redactFile, redactText, stripInvisible, TooComplexError } from "./redact.ts";
import { ConflictError, type Message, type Party, type Session, type Store, type Versioned } from "./store.ts";

export interface AppOptions {
  store: Store;
  adminKeyHash: string | undefined;
  guestInstructions: string;
  /** Public origin of the relay. Falls back to the request's own origin. */
  baseUrl?: string;
  now?: () => number;
  /** Overrides for tests. */
  limits?: Partial<typeof defaultLimits>;
}

class HttpError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const baseHeaders = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: { ...baseHeaders, "content-type": "application/json; charset=utf-8" },
  });

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const iso = (ms: number) => new Date(ms).toISOString();

/** Drops the port from "1.2.3.4:80" or "[::1]:80". A bare IPv6 address has no port to drop. */
const withoutPort = (address: string) => address.replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, "$1").replace(/^\[(.*)\](?::\d+)?$/, "$1");

export function createApp(options: AppOptions) {
  const { store, adminKeyHash, guestInstructions } = options;
  const now = options.now ?? Date.now;
  const limits = { ...defaultLimits, ...options.limits };
  const joinAttempts = new Map<string, number>();
  let joinWindow = 0;

  // --- Access control ------------------------------------------------------

  const bearer = (req: Request) => /^Bearer (\S+)$/i.exec(req.headers.get("authorization") ?? "")?.[1] ?? "";
  const unauthorized = () => new HttpError(401, "unauthorized", "Missing or invalid credentials.");

  function requireDeveloper(req: Request) {
    if (!matches(bearer(req), adminKeyHash)) throw unauthorized();
  }

  const state = (s: Session) => (s.status === "open" && Date.parse(s.expiresAt) <= now() ? "expired" : s.status);

  function requireOpen(s: Session) {
    const current = state(s);
    if (current !== "open") throw new HttpError(410, `session_${current}`, `This session is ${current}.`);
  }

  /** Identifies the caller. A guest loses all access as soon as the session closes or expires. */
  async function authorize(req: Request, id: string): Promise<Versioned & { party: Party }> {
    const secret = bearer(req);
    if (matches(secret, adminKeyHash)) {
      const found = await store.get(id);
      if (!found) throw new HttpError(404, "not_found", "No such session.");
      return { ...found, party: "developer" };
    }
    const found = secret ? await store.get(id) : undefined;
    if (!found || !matches(secret, found.session.guestHash)) throw unauthorized();
    requireOpen(found.session);
    return { ...found, party: "guest" };
  }

  // --- Helpers ---------------------------------------------------------------

  async function readBody(req: Request, max: number, hint = ""): Promise<Uint8Array> {
    const tooLarge = () => new HttpError(413, "too_large", `The limit is ${max} bytes.${hint}`);
    if (Number(req.headers.get("content-length") ?? 0) > max) throw tooLarge();
    // The header can be missing or wrong, so also stop reading once the limit is passed.
    const chunks: Uint8Array[] = [];
    let size = 0;
    // On refusal the rest is left unread, not cancelled: cancelling would break the connection.
    for await (const chunk of req.body?.values({ preventCancel: true }) ?? []) {
      size += chunk.length;
      if (size > max) throw tooLarge();
      chunks.push(chunk);
    }
    const data = Buffer.concat(chunks);
    if (data.length === 0) throw new HttpError(400, "empty_body", "The request body is empty.");
    return data;
  }

  async function readText(req: Request, max: number, hint = ""): Promise<string> {
    const data = await readBody(req, max, hint);
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(data);
    } catch {
      throw new HttpError(400, "invalid_encoding", "The request body must be UTF-8 text.");
    }
  }

  /**
   * Applies `change` to the session and appends the message it returns, retrying when another
   * writer gets in first. `change` runs against fresh state on every attempt.
   */
  async function append(id: string, change: (s: Session) => Omit<Message, "seq" | "at">): Promise<Versioned["session"]> {
    for (let attempt = 0; attempt < 10; attempt++) {
      if (attempt) await sleep(Math.random() * 50 * attempt);
      const found = await store.get(id);
      if (!found) throw new HttpError(404, "not_found", "No such session.");
      const { session, etag } = found;
      const message = change(session);
      session.lastSeq += 1;
      try {
        await store.commit(session, etag, { seq: session.lastSeq, at: iso(now()), ...message });
        return session;
      } catch (error) {
        if (!(error instanceof ConflictError)) throw error;
      }
    }
    throw new HttpError(503, "busy", "The session is busy. Try again.");
  }

  function requireCapacity(s: Session) {
    requireOpen(s);
    if (s.lastSeq >= limits.messagesPerSession) throw new HttpError(429, "message_limit", "This session has reached its message limit.");
  }

  /** Re-checks the guest's token at write time, in case it was replaced since `authorize`. */
  function requireSameGuest(req: Request, party: Party, s: Session) {
    if (party === "guest" && !matches(bearer(req), s.guestHash)) throw unauthorized();
  }

  const view = (s: Session) => ({
    id: s.id,
    title: s.title,
    state: state(s),
    createdAt: s.createdAt,
    expiresAt: s.expiresAt,
    guestJoined: s.guestHash !== "",
    messages: s.lastSeq,
  });

  function limitJoins(req: Request) {
    const window = Math.floor(now() / 60_000);
    if (window !== joinWindow) {
      joinWindow = window;
      joinAttempts.clear();
    }
    // Azure's front end appends the real client address last; earlier entries can be forged.
    const client = withoutPort(req.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim() ?? "local");
    const count = (joinAttempts.get(client) ?? 0) + 1;
    joinAttempts.set(client, count);
    if (count > limits.joinAttemptsPerMinute) throw new HttpError(429, "rate_limited", "Too many join attempts. Wait a minute.");
  }

  // --- Endpoints ---------------------------------------------------------------

  async function createSession(req: Request) {
    requireDeveloper(req);
    const title = stripInvisible(await readText(req, limits.titleBytes)).trim();
    if (!title) throw new HttpError(400, "invalid_title", "The title is blank.");
    const id = newId();
    const secret = newJoinSecret();
    const session: Session = {
      id,
      title,
      status: "open",
      createdAt: iso(now()),
      expiresAt: iso(now() + limits.sessionTtlMs),
      joinHash: sha256(secret),
      joinExpiresAt: iso(now() + limits.joinCodeTtlMs),
      guestHash: "",
      lastSeq: 0,
      attachments: 0,
    };
    await store.create(session);
    return json({ ...view(session), joinCode: `${id}-${secret}`, joinExpiresAt: session.joinExpiresAt }, 201);
  }

  /**
   * Issues a fresh join code and cuts off any guest who already joined. The new guest sees the earlier
   * conversation: this is for the same user reconnecting.
   */
  async function reinvite(req: Request, id: string) {
    requireDeveloper(req);
    const secret = newJoinSecret();
    const session = await append(id, (s) => {
      requireCapacity(s);
      s.joinHash = sha256(secret);
      s.joinExpiresAt = iso(now() + limits.joinCodeTtlMs);
      s.guestHash = "";
      return { from: "system", kind: "event", text: "The developer issued a new join code. Earlier guest access was revoked." };
    });
    return json({ ...view(session), joinCode: `${id}-${secret}`, joinExpiresAt: session.joinExpiresAt }, 201);
  }

  async function join(req: Request) {
    limitJoins(req);
    const code = (await readText(req, 200)).trim();
    const invalid = () => new HttpError(403, "invalid_code", "The join code is invalid, expired or already used. Ask the developer for a new one.");
    const [, id, secret] = /^([0-9a-f]{16})-([0-9a-f]{32})$/.exec(code) ?? [];
    if (!id || !secret || !(await store.get(id))) throw invalid();
    const token = newToken();
    const session = await append(id, (s) => {
      if (state(s) !== "open" || !matches(secret, s.joinHash) || Date.parse(s.joinExpiresAt) <= now()) throw invalid();
      s.joinHash = "";
      s.guestHash = sha256(token);
      return { from: "system", kind: "event", text: "The guest agent joined." };
    });
    return json({ sessionId: id, token, title: session.title, expiresAt: session.expiresAt });
  }

  async function postMessage(req: Request, id: string) {
    const { party } = await authorize(req, id);
    const text = redactText(await readText(req, limits.messageBytes, " Send longer content as an attachment."));
    if (!text) throw new HttpError(400, "empty_body", "The message has no visible text.");
    if (text.length > limits.storedMessageChars) {
      throw new HttpError(413, "too_large", "The message is too long once its secrets are masked. Send it as an attachment.");
    }
    const session = await append(id, (s) => {
      requireCapacity(s);
      requireSameGuest(req, party, s);
      return { from: party, kind: "text", text };
    });
    return json({ seq: session.lastSeq }, 201);
  }

  /** Returns what the other side sent after `after`, holding the request open for up to `wait` seconds. */
  async function getMessages(req: Request, id: string, query: URLSearchParams) {
    let { session, party } = await authorize(req, id);
    const all = query.get("all") === "true";
    const number = (name: string) => {
      const value = Number(query.get(name) ?? 0);
      if (!Number.isInteger(value) || value < 0) throw new HttpError(400, "invalid_query", `"${name}" must be a non-negative integer.`);
      return value;
    };
    let next = number("after");
    const deadline = Date.now() + Math.min(number("wait"), limits.maxWaitSeconds) * 1000;
    let messages: Message[] = [];
    for (;;) {
      if (session.lastSeq > next) {
        const batch = await store.messages(id, next);
        next = batch.at(-1)?.seq ?? next;
        messages = all ? batch : batch.filter((m) => m.from !== party);
      }
      if (messages.length || state(session) !== "open" || Date.now() >= deadline) break;
      await sleep(Math.min(limits.pollIntervalMs, Math.max(0, deadline - Date.now())));
      // Checks access again too, so a guest whose session closes stops here.
      ({ session } = await authorize(req, id));
    }
    return json({ state: state(session), next, messages });
  }

  async function postAttachment(req: Request, id: string, query: URLSearchParams) {
    const { party, session: before } = await authorize(req, id);
    requireCapacity(before);
    const requireRoom = (s: Session) => {
      if (s.attachments >= limits.attachmentsPerSession) throw new HttpError(429, "attachment_limit", "This session has reached its attachment limit.");
    };
    requireRoom(before);
    const name = (query.get("name") ?? "").split(/[\\/]/).at(-1)!.replace(/[^\w.() -]/g, "_").replace(/^[.\s]+/, "").slice(0, 100).trim();
    if (!name) throw new HttpError(400, "invalid_name", 'Give the file name in the "name" query parameter.');
    const body = await readBody(req, limits.attachmentBytes);
    let data: Uint8Array;
    try {
      data = redactFile(body);
    } catch (error) {
      if (!(error instanceof TooComplexError)) throw error;
      throw new HttpError(413, "too_complex", "This HAR file has too many entries to process. Send a smaller part of it.");
    }
    if (data.length > limits.storedAttachmentBytes) {
      throw new HttpError(413, "too_large", "The file is too large once its secrets are masked. Send a smaller part of it.");
    }
    const attachmentId = newId();
    await store.putFile(id, attachmentId, data);
    try {
      const session = await append(id, (s) => {
        requireCapacity(s);
        requireRoom(s);
        requireSameGuest(req, party, s);
        s.attachments += 1;
        return { from: party, kind: "attachment", text: `Attached ${name}`, attachmentId, name, size: data.length };
      });
      return json({ seq: session.lastSeq, attachmentId }, 201);
    } catch (error) {
      await store.deleteFile(id, attachmentId).catch(() => undefined);
      throw error;
    }
  }

  async function getAttachment(req: Request, id: string, fileId: string) {
    await authorize(req, id);
    const data = await store.getFile(id, fileId);
    if (!data) throw new HttpError(404, "not_found", "No such attachment.");
    // Always a download, never rendered: the content is untrusted.
    return new Response(new Uint8Array(data), {
      headers: { ...baseHeaders, "content-type": "application/octet-stream", "content-disposition": "attachment" },
    });
  }

  /** Either side may end the session. */
  async function close(req: Request, id: string) {
    const { party } = await authorize(req, id);
    const session = await append(id, (s) => {
      requireOpen(s);
      requireSameGuest(req, party, s);
      s.status = "closed";
      s.joinHash = "";
      return { from: "system", kind: "event", text: `The ${party} closed the session.` };
    });
    return json(view(session));
  }

  async function route(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const [root = "", id, resource, item, ...extra] = url.pathname.split("/").filter(Boolean);
    const at = (method: string, pattern: string) =>
      req.method === method && extra.length === 0 && pattern === [root, id && ":id", resource, item && ":item"].filter(Boolean).join("/");

    if (at("GET", "instructions") || at("GET", "")) {
      const text = guestInstructions.replaceAll("{{RELAY_URL}}", options.baseUrl || url.origin);
      return new Response(text, { headers: { ...baseHeaders, "content-type": "text/plain; charset=utf-8" } });
    }
    if (at("POST", "join")) return join(req);
    if (at("POST", "sessions")) return createSession(req);
    if (at("GET", "sessions")) {
      requireDeveloper(req);
      return json({ sessions: (await store.list()).map(view) });
    }
    if (root === "sessions" && id && /^[0-9a-f]{16}$/.test(id) && (!item || /^[0-9a-f]{16}$/.test(item))) {
      if (at("GET", "sessions/:id")) return json(view((await authorize(req, id)).session));
      if (at("DELETE", "sessions/:id")) {
        requireDeveloper(req);
        await store.delete(id);
        return json({ deleted: id });
      }
      if (at("POST", "sessions/:id/invite")) return reinvite(req, id);
      if (at("POST", "sessions/:id/close")) return close(req, id);
      if (at("GET", "sessions/:id/messages")) return getMessages(req, id, url.searchParams);
      if (at("POST", "sessions/:id/messages")) return postMessage(req, id);
      if (at("POST", "sessions/:id/attachments")) return postAttachment(req, id, url.searchParams);
      if (item && at("GET", "sessions/:id/attachments/:item")) return getAttachment(req, id, item);
    }
    throw new HttpError(404, "not_found", "No such endpoint. See GET /instructions.");
  }

  return {
    async handle(req: Request, onError: (error: unknown) => void = console.error): Promise<Response> {
      try {
        return await route(req);
      } catch (error) {
        if (error instanceof HttpError) return json({ error: error.code, message: error.message }, error.status);
        onError(error);
        return json({ error: "internal", message: "The relay hit an unexpected error." }, 500);
      }
    },

    /** Deletes sessions past the retention period. One failure does not stop the rest. */
    async purge(): Promise<{ purged: number; failed: string[] }> {
      const old = (await store.list()).filter((s) => Date.parse(s.createdAt) + limits.retentionMs <= now());
      const failed: string[] = [];
      for (const s of old) {
        try {
          await store.delete(s.id);
        } catch {
          failed.push(s.id);
        }
      }
      return { purged: old.length - failed.length, failed };
    },
  };
}

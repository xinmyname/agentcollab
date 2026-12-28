import { app, type HttpRequest } from "@azure/functions";
import { readFileSync } from "node:fs";
import { createApp } from "./app.ts";
import { Store } from "./store.ts";

// Without streaming, the host loads every request body into memory before the app can refuse it.
app.setup({ enableHttpStream: true });

// Set by Azure to the app's real hostname, and by Core Tools to localhost:<port>. The request's own URL
// is no substitute: with streaming it can be the worker's internal address.
const hostname = process.env.WEBSITE_HOSTNAME;

const relay = createApp({
  store: Store.fromEnv(),
  adminKeyHash: process.env.ADMIN_KEY_SHA256,
  baseUrl: hostname && `${hostname.startsWith("localhost") ? "http" : "https"}://${hostname}`,
  guestInstructions: readFileSync(new URL("./guest.md", import.meta.url), "utf8"),
});

/** Passes the body on unread, so that the app decides whether to read it. */
function toRequest(req: HttpRequest): Request {
  const body = req.method === "POST" ? (req.body as ReadableStream<Uint8Array> | null) : null;
  return new Request(req.url, { method: req.method, headers: Object.fromEntries(req.headers.entries()), body, duplex: "half" } as RequestInit);
}

/**
 * Discards whatever the app left unread. The host's proxy reports a 500 if the reply arrives while it is
 * still sending the body. FUNCTIONS_REQUEST_BODY_SIZE_LIMIT bounds how much there can be.
 */
async function drain(req: Request): Promise<void> {
  try {
    for await (const _ of req.body ?? []);
  } catch {
    // The client went away.
  }
}

app.http("relay", {
  route: "{*path}",
  methods: ["GET", "POST", "DELETE"],
  authLevel: "anonymous", // The app does its own authentication.
  handler: async (req, context) => {
    const request = toRequest(req);
    const res = await relay.handle(request, (error) => context.error(error));
    await drain(request);
    return { status: res.status, headers: Object.fromEntries(res.headers.entries()), body: new Uint8Array(await res.arrayBuffer()) };
  },
});

app.timer("purge", {
  schedule: "0 0 9 * * *",
  handler: async (_timer, context) => {
    const { purged, failed } = await relay.purge();
    context.log(`Purged ${purged} expired sessions`);
    if (failed.length) context.error(`Could not purge ${failed.length} sessions, will retry tomorrow: ${failed.join(", ")}`);
  },
});

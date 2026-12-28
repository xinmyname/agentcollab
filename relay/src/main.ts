import { app, type HttpRequest } from "@azure/functions";
import { readFileSync } from "node:fs";
import { createApp } from "./app.ts";
import { Store } from "./store.ts";

const relay = createApp({
  store: Store.fromEnv(),
  adminKeyHash: process.env.ADMIN_KEY_SHA256,
  baseUrl: process.env.PUBLIC_BASE_URL,
  guestInstructions: readFileSync(new URL("./guest.md", import.meta.url), "utf8"),
});

async function toRequest(req: HttpRequest): Promise<Request> {
  const body = req.method === "POST" ? await req.arrayBuffer() : undefined;
  return new Request(req.url, { method: req.method, headers: Object.fromEntries(req.headers.entries()), body });
}

app.http("relay", {
  route: "{*path}",
  methods: ["GET", "POST", "DELETE"],
  authLevel: "anonymous", // The app does its own authentication.
  handler: async (req, context) => {
    const res = await relay.handle(await toRequest(req), (error) => context.error(error));
    return { status: res.status, headers: Object.fromEntries(res.headers.entries()), body: new Uint8Array(await res.arrayBuffer()) };
  },
});

app.timer("purge", {
  schedule: "0 0 9 * * *",
  handler: async (_timer, context) => {
    context.log(`Purged ${await relay.purge()} expired sessions`);
  },
});

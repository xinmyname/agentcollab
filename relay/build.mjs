// Bundles the app into dist/, a self-contained deployable folder (no node_modules).
import { build } from "esbuild";
import { cp, mkdir, rm, writeFile } from "node:fs/promises";

await rm("dist", { recursive: true, force: true });
await mkdir("dist", { recursive: true });
await build({
  entryPoints: ["src/main.ts"],
  outfile: "dist/main.mjs",
  bundle: true,
  platform: "node",
  target: "node24",
  format: "esm",
  // Supplied by the Functions worker at runtime.
  external: ["@azure/functions-core"],
  // CommonJS dependencies call require() for node built-ins.
  banner: { js: 'import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' },
});
await cp("host.json", "dist/host.json");
await cp("../instructions/guest.md", "dist/guest.md");
await writeFile("dist/package.json", JSON.stringify({ name: "agentcollab-relay", type: "module", main: "main.mjs" }));

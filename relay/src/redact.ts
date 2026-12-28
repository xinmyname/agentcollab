/**
 * Best-effort removal of credentials before anything is stored. This is a safety net:
 * the guest instructions already tell the agent not to send secrets.
 *
 * Input is untrusted and can be megabytes long, and this code is synchronous, so every rule must run
 * in linear time. A rule may scan far ahead only if it then consumes what it scanned. Otherwise the
 * scan must be bounded, or anchored so that it cannot restart inside the same run of characters.
 */
const MASK = "[REDACTED]";

const SENSITIVE_HEADER = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-functions-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;
// Matches at the end of a longer name too, such as GITHUB_TOKEN or userPassword.
const KEY =
  "(?:password|passwd|pwd|passphrase|secret|(?:api|access|account|private|admin|secret)[_-]?key|(?<!unexpected )token)";
const SENSITIVE_NAME = new RegExp(`${KEY}\\]?$|^(?:sig|code)$`, "i");

type Rule = [RegExp, string | ((match: string, ...groups: string[]) => string)];
const rules: Rule[] = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, MASK],
  [/(?<![\w-])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g, MASK],
  // AgentCollab join codes
  [/\b[0-9a-f]{16}-[0-9a-f]{32}\b/gi, MASK],
  // Header lines, as printed by curl -v or copied from dev tools.
  [/((?:^|[\r\n'"<>*])[ \t]*(?:proxy-)?(?:authorization|cookie|set-cookie|x-api-key|api-key|x-functions-key|x-auth-token)[ \t]*:[ \t]*)[^\r\n'"]+/gi, `$1${MASK}`],
  [/\b(Bearer|Basic)[ \t]+[\w.~+/=-]{16,}/gi, `$1 ${MASK}`],
  // Well-known token formats.
  [/\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|xox[abposr]-[\w-]{10,}|(?:sk|rk|pk)[-_][\w-]{16,}|A(?:KIA|SIA)[A-Z0-9]{16}|AIza[\w-]{30,}|glpat-[\w-]{16,}|npm_\w{30,})/g, MASK],
  // user:password@host. The password may itself contain "/" or "@", so it runs to the last "@".
  // The lookahead skips ports, as in http://localhost:3000/@vite/client, and nested URLs.
  [
    /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,30}:\/\/[^\s:/@"']*:)(?!\/\/|\d{1,5}(?:[/?#]|$))([^\s"']+)/gi,
    (match, prefix, rest) => {
      const at = rest!.lastIndexOf("@");
      return at > 0 ? prefix + MASK + rest!.slice(at) : match;
    },
  ],
  // URL parameters
  [/([?&#;])([^=?&#;\s"']{1,100})=([^&#\s"']+)/g, (match, separator, name) => (SENSITIVE_NAME.test(decode(name!)) ? `${separator}${name}=${MASK}` : match)],
];

function decode(name: string): string {
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
}

function indexFrom(pattern: RegExp, text: string, start: number): number {
  pattern.lastIndex = start;
  return pattern.exec(text)!.index;
}

/** Finds the end of a quoted value, given how many backslashes precede its opening quote. */
function closingQuote(text: string, start: number, quote: string, depth: number): number {
  let backslashes = 0;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (c === "\\") {
      backslashes++;
      continue;
    }
    if (c === "\n" || c === "\r") return i; // Unterminated: stop at the end of the line.
    // Quotes inside the value are escaped once more than the quotes around it.
    if (c === quote && (backslashes < depth || (backslashes - depth) % (2 * (depth + 1)) === 0)) return i - Math.min(backslashes, depth);
    backslashes = 0;
  }
  return text.length;
}

/**
 * Masks the value in `password=x`, `password: x`, `"password": "x"` and similar, including JSON that is
 * itself escaped inside a string. Written as a scanner because a value's end depends on its quoting.
 */
function redactAssignments(text: string): string {
  const key = new RegExp(`${KEY}(?:\\\\*["']\\s*([:=])\\s*|[ \\t]*([:=])[ \\t]*)(?![=>])`, "gi");
  const open = /(\\*)(["'])/y;
  const bare = /[^\s"'&;,]+/y;
  const separator = /[\s"',;]|$/g;
  const digit = /\d|$/g;
  // Where the next separator and digit are. Kept between matches, so that no stretch is scanned twice.
  let separatorAt = -1;
  let digitAt = -1;
  let out = "";
  let done = 0;
  for (let found; (found = key.exec(text)); ) {
    const start = key.lastIndex;
    let from = start;
    let to = start;
    open.lastIndex = bare.lastIndex = start;
    const quoted = open.exec(text);
    if (quoted) {
      from = open.lastIndex;
      to = closingQuote(text, from, quoted[2]!, quoted[1]!.length);
    } else if ((found[1] ?? found[2]) === "=") {
      if (bare.exec(text)) to = bare.lastIndex;
    } else {
      if (separatorAt < start) separatorAt = indexFrom(separator, text, start);
      if (digitAt < start) digitAt = indexFrom(digit, text, start);
      // After a colon, require a digit, so that prose such as "password: required" survives.
      if (separatorAt - start < 6 || digitAt >= separatorAt || "{[(".includes(text[start]!)) continue;
      to = separatorAt;
    }
    if (to === from) continue; // An empty value is useful to see.
    out += text.slice(done, from) + MASK;
    done = key.lastIndex = to;
  }
  return out + text.slice(done);
}

export function redactText(text: string): string {
  return redactAssignments(rules.reduce((out, [pattern, replacement]) => out.replace(pattern, replacement as string), text));
}

/** HAR files keep names and values in separate fields, so they need a structural pass. */
function redactHar(value: unknown, parentKey = ""): unknown {
  if (typeof value === "string") return redactText(value);
  if (Array.isArray(value)) return value.map((v) => redactHar(v, parentKey));
  if (value === null || typeof value !== "object") return value;
  const entry = value as Record<string, unknown>;
  const named = typeof entry.name === "string" && "value" in entry;
  const hide = named && (parentKey === "cookies" || SENSITIVE_HEADER.test(entry.name as string) || SENSITIVE_NAME.test(entry.name as string));
  return Object.fromEntries(
    Object.entries(entry).map(([k, v]) => [k, hide && k === "value" ? MASK : redactHar(v, k)]),
  );
}

function redactDocument(text: string): string {
  const [, bom, body] = /^(\uFEFF?)([\s\S]*)$/.exec(text)!;
  if (/^\s*\{\s*"log"\s*:/.test(body!)) {
    try {
      return bom + JSON.stringify(redactHar(JSON.parse(body!)), null, 2);
    } catch {
      // Not valid JSON: fall through to the plain-text rules.
    }
  }
  return bom + redactText(body!);
}

// PNG, JPEG, GIF, RIFF (WebP), ZIP, gzip, PDF
const BINARY_SIGNATURES = ["89504e47", "ffd8ff", "47494638", "52494646", "504b0304", "1f8b", "25504446"];

type Format = "binary" | "utf16le" | "utf16be" | "utf8" | "latin1";

function detectFormat(data: Buffer): Format {
  const head = data.subarray(0, 4).toString("hex");
  if (BINARY_SIGNATURES.some((s) => head.startsWith(s))) return "binary";
  if (head.startsWith("fffe")) return "utf16le";
  if (head.startsWith("feff")) return "utf16be";
  const nuls: [number, number] = [0, 0]; // at even and odd offsets
  let controls = 0;
  for (let i = 0; i < data.length; i++) {
    const byte = data[i]!;
    if (byte === 0) nuls[(i & 1) as 0 | 1]++;
    // Backspace to carriage return, and escape, are normal in logs.
    if (byte < 8 || (byte > 13 && byte < 32 && byte !== 27)) controls++;
  }
  // Mostly-ASCII text in UTF-16 has a NUL in nearly every other byte.
  const pairs = data.length / 2;
  if (nuls[1] > pairs * 0.4 && nuls[0] < pairs * 0.05) return "utf16le";
  if (nuls[0] > pairs * 0.4 && nuls[1] < pairs * 0.05) return "utf16be";
  // Compressed or encrypted data is about 10% control bytes. Text with a few strays is far below this.
  if (controls > data.length * 0.05 && controls > 1) return "binary";
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(data);
    return "utf8";
  } catch {
    // Some other 8-bit encoding, or damaged UTF-8. Latin-1 maps every byte to itself, so it is lossless.
    return "latin1";
  }
}

/** Redacts text attachments in whatever encoding they use. Binary data is returned unchanged. */
export function redactFile(input: Uint8Array): Uint8Array {
  const data = Buffer.from(input);
  const format = detectFormat(data);
  if (format === "binary") return input;
  if (format === "utf8" || format === "latin1") return Buffer.from(redactDocument(data.toString(format)), format);
  const even = data.length & ~1;
  const units = data.subarray(0, even);
  if (format === "utf16be") units.swap16();
  const out = Buffer.from(redactDocument(units.toString("utf16le")), "utf16le");
  if (format === "utf16be") out.swap16();
  return Buffer.concat([out, data.subarray(even)]);
}

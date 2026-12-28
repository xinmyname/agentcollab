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

/**
 * Characters that a reader cannot see but a language model can, which would let one side hide text from
 * the other side's human: tags, zero-width characters and bidirectional controls. U+200C, U+200D and
 * variation selectors stay, because ordinary text needs them. The lone surrogate U+DB40 is the first
 * half of a tag, removed so that taking out what follows it cannot complete one.
 * The CLI has its own copy of this list.
 */
const INVISIBLE = /[\u00AD\u200B\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\uDB40\u{E0000}-\u{E007F}]/gu;

export const stripInvisible = (text: string) => text.replace(INVISIBLE, "");

/**
 * The same for the bytes of damaged UTF-8 or another 8-bit encoding. Checking the end of the output
 * after each byte also catches a sequence that only forms once something inside it has been removed.
 */
function stripInvisibleBytes(data: Buffer): Buffer {
  const out = Buffer.alloc(data.length);
  let n = 0;
  for (const byte of data) {
    out[n++] = byte;
    if (byte < 0x80 || byte > 0xbf) continue; // Every sequence below ends in a continuation byte.
    const [a, b, c] = [out[n - 4], out[n - 3], out[n - 2]];
    if (c === 0xc2 && byte === 0xad) n -= 2; // U+00AD
    else if (b === 0xef && c === 0xbb && byte === 0xbf && n > 3) n -= 3; // U+FEFF, except as a byte-order mark
    else if (b === 0xe2 && c === 0x80 && (byte === 0x8b || (byte >= 0xaa && byte <= 0xae))) n -= 3; // U+200B, U+202A-202E
    else if (b === 0xe2 && c === 0x81 && byte >= 0xa0 && byte <= 0xa9 && byte !== 0xa5) n -= 3; // U+2060-2064, U+2066-2069
    else if (a === 0xf3 && b === 0xa0 && (c === 0x80 || c === 0x81)) n -= 4; // U+E0000-E007F
  }
  return out.subarray(0, n);
}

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

/** Masks secrets, without first removing the invisible characters that could split one. */
function mask(text: string): string {
  return redactAssignments(rules.reduce((out, [pattern, replacement]) => out.replace(pattern, replacement as string), text));
}

export const redactText = (text: string) => mask(stripInvisible(text));

/** HAR files keep names and values in separate fields, so they need a structural pass. */
function redactHar(value: unknown, parentKey = ""): unknown {
  if (typeof value === "string") return redactText(value);
  if (Array.isArray(value)) {
    // In place, because a copy would nearly double the memory that a crafted file can use.
    for (let i = 0; i < value.length; i++) value[i] = redactHar(value[i], parentKey);
    return value;
  }
  if (value === null || typeof value !== "object") return value;
  // Clean the property names first, so that they cannot be disguised from the checks below.
  const entry: Record<string, unknown> = Object.fromEntries(Object.entries(value).map(([k, v]) => [stripInvisible(k), v]));
  const name = typeof entry.name === "string" && "value" in entry ? stripInvisible(entry.name) : undefined;
  const hide = name !== undefined && (parentKey === "cookies" || SENSITIVE_HEADER.test(name) || SENSITIVE_NAME.test(name));
  return Object.fromEntries(
    Object.entries(entry).map(([k, v]) => [k, hide && k === "value" ? MASK : redactHar(v, k)]),
  );
}

/** The file cannot be masked within the memory available, so it must not be stored. */
export class TooComplexError extends Error {}

/**
 * Parsing costs memory per JSON element, not per byte, and an instance has only about 100 MB to spare: a
 * 5 MB file of tiny arrays was enough to take the relay down. A real 5 MB HAR file is mostly long
 * strings, and has well under this many elements even if it is nothing but headers.
 */
const MAX_JSON_TOKENS = 400_000;

function requireModestJson(text: string): void {
  let tokens = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 0x5c) i++; // backslash: skip what it escapes
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) inString = true;
    // [ { : ,
    else if ((c === 0x5b || c === 0x7b || c === 0x3a || c === 0x2c) && ++tokens > MAX_JSON_TOKENS) throw new TooComplexError();
  }
}

const HAR_START = /^\s*\{\s*"log"\s*:/;

function redactDocument(text: string): string {
  const bom = text.startsWith("\uFEFF") ? "\uFEFF" : "";
  const body = stripInvisible(text);
  if (HAR_START.test(body)) {
    requireModestJson(body);
    try {
      // No indentation: on deeply nested input it would multiply the size many times over.
      return bom + JSON.stringify(redactHar(JSON.parse(body)));
    } catch {
      // Not valid JSON: fall through to the plain-text rules.
    }
  }
  return bom + mask(body);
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

/**
 * Redacts text attachments in whatever encoding they use. Binary data is returned unchanged.
 * Throws TooComplexError for a HAR file that is unreasonable to parse.
 */
export function redactFile(input: Uint8Array): Uint8Array {
  const data = Buffer.from(input);
  const format = detectFormat(data);
  if (format === "binary") return input;
  if (format === "utf8") return Buffer.from(redactDocument(data.toString()));
  if (format === "latin1") {
    const clean = stripInvisibleBytes(data);
    const text = clean.toString("latin1");
    // HAR is defined as UTF-8, so there read any bad bytes as U+FFFD instead of preserving them.
    if (HAR_START.test(text.replace(/^\xEF\xBB\xBF/, ""))) return Buffer.from(redactDocument(clean.toString()));
    return Buffer.from(mask(text), "latin1");
  }
  const even = data.length & ~1;
  const units = data.subarray(0, even);
  if (format === "utf16be") units.swap16();
  const out = Buffer.from(redactDocument(units.toString("utf16le")), "utf16le");
  if (format === "utf16be") out.swap16();
  return Buffer.concat([out, data.subarray(even)]);
}

/**
 * Best-effort removal of credentials before anything is stored. This is a safety net:
 * the guest instructions already tell the agent not to send secrets.
 */
const MASK = "[REDACTED]";

const SENSITIVE_HEADER = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-functions-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;
const KEY =
  "(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?key|account[_-]?key|private[_-]?key|(?:access|refresh|id|auth|session|bearer|csrf|xsrf)[_-]?token)";
const SENSITIVE_NAME = new RegExp(`^(?:[\\w-]*[_-])?${KEY}$|^(?:token|sig|code)$`, "i");

const rules: [RegExp, string][] = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, MASK],
  [/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g, MASK],
  // Header lines, as printed by curl -v or copied from dev tools.
  [/((?:^|[\r\n'"<>*])[ \t]*(?:proxy-)?(?:authorization|cookie|set-cookie|x-api-key|api-key|x-functions-key|x-auth-token)[ \t]*:[ \t]*)[^\r\n'"]+/gi, `$1${MASK}`],
  [/\b(Bearer|Basic)[ \t]+[\w.~+/=-]{16,}/g, `$1 ${MASK}`],
  // Well-known token formats.
  [/\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|xox[abposr]-[\w-]{10,}|(?:sk|rk|pk)[-_][\w-]{16,}|A(?:KIA|SIA)[A-Z0-9]{16}|AIza[\w-]{30,}|glpat-[\w-]{16,}|npm_\w{30,})/g, MASK],
  // user:password@host
  [/([a-z][a-z0-9+.-]*:\/\/[^\s:/@"']*:)[^\s/@"']+@/gi, `$1${MASK}@`],
  // Azure SAS signature
  [/([?&]sig=)[^&\s"']+/gi, `$1${MASK}`],
  // "password": "x", also when the JSON is itself escaped inside a string
  [new RegExp(`(${KEY}\\\\*["']\\s*:\\s*\\\\*["'])[^"'\\\\]+`, "gi"), `$1${MASK}`],
  // password=x, AccountKey=x
  [new RegExp(`(${KEY}\\s*=\\s*["']?)[^\\s"'&;,]+`, "gi"), `$1${MASK}`],
  // password: x — needs a digit in the value, so prose such as "password: required" survives
  [new RegExp(`(${KEY}[ \\t]*:[ \\t]*)(?=[^\\s"',;]*\\d)[^\\s"',;]{6,}`, "gi"), `$1${MASK}`],
];

export function redactText(text: string): string {
  return rules.reduce((out, [pattern, replacement]) => out.replace(pattern, replacement), text);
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

/** Redacts text attachments. Binary data (such as images) is returned unchanged. */
export function redactFile(data: Uint8Array): Uint8Array {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    return data;
  }
  if (text.includes("\0")) return data;
  if (/^\s*\{\s*"log"\s*:/.test(text)) {
    try {
      return Buffer.from(JSON.stringify(redactHar(JSON.parse(text)), null, 2));
    } catch {
      // Not valid JSON: fall through to the plain-text rules.
    }
  }
  return Buffer.from(redactText(text));
}

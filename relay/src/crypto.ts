import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const newId = () => randomBytes(8).toString("hex");
export const newJoinSecret = () => randomBytes(16).toString("hex");
export const newToken = () => randomBytes(32).toString("base64url");
export const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

/** Compares a presented secret with a stored SHA-256 hex digest in constant time. */
export function matches(secret: string, digest: string | undefined): boolean {
  if (!digest || !/^[0-9a-f]{64}$/i.test(digest)) return false;
  return timingSafeEqual(Buffer.from(sha256(secret), "hex"), Buffer.from(digest, "hex"));
}

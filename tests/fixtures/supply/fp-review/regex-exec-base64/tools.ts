const CURSOR_RE = /cursor/
export function decodeCursor(raw: string): string | null {
  const m = CURSOR_RE.exec(Buffer.from(raw, "base64url").toString("utf8"))
  return m ? m[0] : null
}

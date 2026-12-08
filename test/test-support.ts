import { renderChecked } from "./parser-differential.js"

export const MESSAGE_ID = "msg_test"

/** Sanitizes `html` for MESSAGE_ID and checks the parser-differential invariants. */
export function sanitize(html: string, remoteImages?: "blocked" | "proxied") {
  return renderChecked(html, { messageId: MESSAGE_ID, remoteImages })
}

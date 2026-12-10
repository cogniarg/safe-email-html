/**
 * A complete integration using only the Fetch API, so it runs unchanged on
 * Cloudflare Workers, Bun, Deno and Node.js 22+ (behind any router).
 *
 *   GET /messages/:id/body   the sanitized body, served into a sandboxed iframe
 *   GET /api/redirect        the link confirmation for a minted link
 *
 * Authorization and message storage are yours: `readerOf` and
 * `loadMessageHtml` stand in for them. Check that the reader may read the
 * message in BOTH routes; a valid token only proves this code minted the URL.
 */
import { createSafeEmail } from "../src/index.js"

export interface Options {
  secret: string
  /** The signed-in reader, or null. */
  readerOf: (request: Request) => string | null
  /** The message's HTML when `reader` may read it, else null. */
  loadMessageHtml: (messageId: string, reader: string) => Promise<string | null>
}

export function createHandler(options: Options) {
  const safeEmail = createSafeEmail({ secret: options.secret })

  async function renderBody(messageId: string, reader: string) {
    const html = await options.loadMessageHtml(messageId, reader)

    if (html === null) {
      return new Response("Not found", { status: 404 })
    }

    const body = await safeEmail.render({ html, messageId, reader })

    return new Response(`<!DOCTYPE html><meta charset="utf-8">${body.html}`, {
      headers: safeEmail.frameHeaders,
    })
  }

  async function confirmLink(request: Request, reader: string) {
    const decision = await safeEmail.openLink(request.url)

    if (decision.kind === "refused") {
      return new Response("This link cannot be opened.", { status: 403 })
    }

    if ((await options.loadMessageHtml(decision.messageId, reader)) === null) {
      return new Response("Not found", { status: 404 })
    }

    // Every link is confirmed, headed by the real host. The link text
    // includes CSS-hidden parts, so show it as information, never as what
    // the reader saw.
    const host = escapeHtml(decision.destination.host)
    const href = escapeHtml(decision.destination.href)
    const label = decision.linkText
      ? `<p>Link text in the email: <bdi>${escapeHtml(decision.linkText)}</bdi></p>`
      : ""

    return new Response(
      `<!DOCTYPE html><meta charset="utf-8"><h1>This link opens ${host}</h1>${label}<a rel="noopener noreferrer" href="${href}">Continue to ${host}</a>`,
      {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": "default-src 'none'",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
          "cache-control": "private, no-store",
        },
      }
    )
  }

  return async (request: Request): Promise<Response> => {
    const reader = options.readerOf(request)

    if (reader === null) {
      return new Response("Sign in first.", { status: 401 })
    }

    const url = new URL(request.url)
    const body = /^\/messages\/([^/]+)\/body$/.exec(url.pathname)

    if (body?.[1]) {
      return renderBody(decodeURIComponent(body[1]), reader)
    }

    if (url.pathname === "/api/redirect") {
      return confirmLink(request, reader)
    }

    return new Response("Not found", { status: 404 })
  }
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
}

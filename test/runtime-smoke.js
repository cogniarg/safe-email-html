// Smoke test for the built package on runtimes the Vitest suite doesn't run
// on. Bun and Deno call `smoke()`; workerd loads this file as a Worker.
import { createSafeEmail } from "../dist/index.js"

export async function smoke() {
  // Minting and opening a token exercise Web Crypto (HKDF, HMAC) on the
  // runtime under test.
  const safeEmail = createSafeEmail({ secret: "smoke-test-secret" })
  const { html } = await safeEmail.render({
    html: '<p onclick="x()">hi <a href="https://example.com/">link</a></p><script>bad()</script>',
    messageId: "m",
    reader: "r",
  })

  if (html.includes("<script") || html.includes("onclick")) {
    throw new Error(`script or event handler kept: ${html}`)
  }

  const href = /href="(\/api\/redirect\?t=[\w.-]+)"/.exec(html)?.[1]
  const decision = href && (await safeEmail.openLink(href))

  if (decision?.kind !== "confirm") {
    throw new Error(`link not minted or not opened: ${html}`)
  }

  return html
}

export default {
  async fetch() {
    return new Response(await smoke())
  },
}

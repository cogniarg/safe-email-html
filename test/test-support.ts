import {
  createSafeEmail,
  type ImageDecision,
  type LinkDecision,
} from "../src/index.js"
import { renderChecked } from "./parser-differential.js"

export const SECRET = "test-secret-with-enough-entropy"
export const MESSAGE_ID = "msg_test"
export const READER = "reader_1"

export const safeEmail = createSafeEmail({ secret: SECRET })

/**
 * Renders `html` for MESSAGE_ID and READER through the instance, and checks
 * the parser-differential invariants on the output.
 */
export function sanitize(html: string, remoteImages = false) {
  return renderChecked(safeEmail, html, {
    messageId: MESSAGE_ID,
    reader: READER,
    remoteImages,
  })
}

/** Renders `html` like `sanitize`, but leaves checking the output to the caller. */
export async function renderHtml(
  html: string,
  remoteImages = false
): Promise<string> {
  const input = { html, messageId: MESSAGE_ID, reader: READER, remoteImages }

  return (await safeEmail.render(input)).html
}

/** Every value of `attribute` in rendered HTML, entity-decoded. */
export function attributeValues(
  html: string,
  attribute: "href" | "src"
): Array<string> {
  return [...html.matchAll(new RegExp(` ${attribute}="([^"]*)"`, "g"))].map(
    (match) => (match[1] ?? "").replaceAll("&amp;", "&")
  )
}

/** What following each link in rendered HTML opens. */
export function openLinks(html: string): Promise<Array<LinkDecision>> {
  return Promise.all(
    attributeValues(html, "href")
      .filter((href) => href.startsWith("/api/redirect?"))
      .map((href) => safeEmail.openLink(href))
  )
}

/** What loading each minted image in rendered HTML opens. */
export function openImages(
  html: string,
  options?: { now?: number }
): Promise<Array<ImageDecision>> {
  return Promise.all(
    attributeValues(html, "src")
      .filter((src) => src !== "about:blank")
      .map((src) => safeEmail.openImage(src, options))
  )
}

/**
 * The mediated URLs in rendered HTML that this instance did not mint for
 * MESSAGE_ID. The invariant check sees only their shape.
 */
export async function forgedUrls(html: string): Promise<Array<string>> {
  const urls = [
    ...attributeValues(html, "href"),
    ...attributeValues(html, "src"),
  ].filter((url) => url.startsWith("/api/"))
  const forged = await Promise.all(
    urls.map(async (url) => {
      const decision = url.startsWith("/api/redirect?")
        ? await safeEmail.openLink(url)
        : await safeEmail.openImage(url)

      return decision.kind === "refused"
        ? decision.reason === "invalid-token"
        : decision.messageId !== MESSAGE_ID
    })
  )

  return urls.filter((_, index) => forged[index])
}

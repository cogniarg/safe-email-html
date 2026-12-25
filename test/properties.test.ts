import * as fc from "fast-check"
import { describe, expect, it } from "vitest"

import { outputViolations } from "./parser-differential.js"
import { forgedUrls, renderHtml } from "./test-support.js"
import {
  emailHtml,
  PROPERTY_RUNS,
  PROPERTY_TIMEOUT_MS,
} from "./vectors/email-arbitrary.js"

/**
 * What a second render has to leave alone. It did not mint the URLs of the
 * first, so it drops those links, blanks those images and forgets their
 * original address.
 */
function withoutMintedUrls(html: string): string {
  return html
    .replace(/ href="\/api\/redirect\?t=[^"]*"/g, "")
    .replace(/ data-original-src="[^"]*"/g, "")
    .replace(
      / src="\/api\/(?:img-proxy|inline-image)\?t=[^"]*"/g,
      ' src="about:blank"'
    )
}

/** Holds `check` to PROPERTY_RUNS generated emails, images off and on. */
function forAnyEmail(
  check: (html: string, remoteImages: boolean) => Promise<void>
): Promise<void> {
  return fc.assert(fc.asyncProperty(emailHtml, fc.boolean(), check), {
    numRuns: PROPERTY_RUNS,
  })
}

describe("any generated email", () => {
  it(
    "renders to output that keeps every invariant",
    () =>
      forAnyEmail(async (html, remoteImages) => {
        const output = await renderHtml(html, remoteImages)

        expect(outputViolations(output, remoteImages)).toEqual([])
        expect(await forgedUrls(output)).toEqual([])
      }),
    PROPERTY_TIMEOUT_MS
  )

  it(
    "renders to the same markup when rendered again",
    () =>
      forAnyEmail(async (html, remoteImages) => {
        const once = await renderHtml(html, remoteImages)
        const twice = await renderHtml(once, remoteImages)

        expect(outputViolations(twice, remoteImages)).toEqual([])
        expect(withoutMintedUrls(twice)).toBe(withoutMintedUrls(once))
      }),
    PROPERTY_TIMEOUT_MS
  )
})

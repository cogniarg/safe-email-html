import * as fc from "fast-check"
import { describe, expect, it } from "vitest"

import { outputViolations } from "./parser-differential.js"
import { MESSAGE_ID, READER, safeEmail } from "./test-support.js"
import { emailHtml, PROPERTY_RUNS } from "./vectors/email-arbitrary.js"

const TIMEOUT = 5_000 + PROPERTY_RUNS * 50

async function render(html: string, remoteImages = false): Promise<string> {
  const input = { html, messageId: MESSAGE_ID, reader: READER, remoteImages }

  return (await safeEmail.render(input)).html
}

/** A second render drops or replaces mediated URLs, since it did not mint them. */
function withoutUrls(html: string): string {
  return html.replace(/ (?:href|src|data-original-src)="[^"]*"/g, "")
}

describe("any generated email", () => {
  it(
    "renders to output that keeps every invariant",
    async () => {
      await fc.assert(
        fc.asyncProperty(
          emailHtml,
          fc.boolean(),
          async (html, remoteImages) => {
            expect(
              outputViolations(await render(html, remoteImages), remoteImages)
            ).toEqual([])
          }
        ),
        { numRuns: PROPERTY_RUNS }
      )
    },
    TIMEOUT
  )

  it(
    "renders to the same markup when rendered again",
    async () => {
      await fc.assert(
        fc.asyncProperty(emailHtml, async (html) => {
          const once = await render(html)

          expect(withoutUrls(await render(once))).toBe(withoutUrls(once))
        }),
        { numRuns: PROPERTY_RUNS }
      )
    },
    TIMEOUT
  )
})

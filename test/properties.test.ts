import * as fc from "fast-check"
import { describe, expect, it } from "vitest"

import { outputViolations } from "./parser-differential.js"
import { renderHtml } from "./test-support.js"
import {
  emailHtml,
  PROPERTY_RUNS,
  PROPERTY_TIMEOUT_MS,
} from "./vectors/email-arbitrary.js"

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
              outputViolations(
                await renderHtml(html, remoteImages),
                remoteImages
              )
            ).toEqual([])
          }
        ),
        { numRuns: PROPERTY_RUNS }
      )
    },
    PROPERTY_TIMEOUT_MS
  )

  it(
    "renders to the same markup when rendered again",
    async () => {
      await fc.assert(
        fc.asyncProperty(emailHtml, async (html) => {
          const once = await renderHtml(html)

          expect(withoutUrls(await renderHtml(once))).toBe(withoutUrls(once))
        }),
        { numRuns: PROPERTY_RUNS }
      )
    },
    PROPERTY_TIMEOUT_MS
  )
})

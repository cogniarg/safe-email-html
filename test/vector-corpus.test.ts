import { describe, expect, it } from "vitest"

import { outputViolations } from "./parser-differential.js"
import { forgedUrls, renderHtml } from "./test-support.js"
import { CORPUS } from "./vectors/corpus.js"

describe("known vectors", () => {
  it.each(CORPUS)("$name", async ({ html }) => {
    for (const input of [html, `<html><body>${html}</body></html>`]) {
      for (const remoteImages of [false, true]) {
        const output = await renderHtml(input, remoteImages)

        expect(outputViolations(output, remoteImages)).toEqual([])
        expect(await forgedUrls(output)).toEqual([])
      }
    }
  })
})

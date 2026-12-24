import { describe, expect, it } from "vitest"

import { outputViolations } from "./parser-differential.js"
import { MESSAGE_ID, READER, safeEmail } from "./test-support.js"
import { CORPUS } from "./vectors/corpus.js"

describe("known vectors", () => {
  it.each(CORPUS)("$name", async ({ html }) => {
    for (const input of [html, `<html><body>${html}</body></html>`]) {
      for (const remoteImages of [false, true]) {
        const output = await safeEmail.render({
          html: input,
          messageId: MESSAGE_ID,
          reader: READER,
          remoteImages,
        })

        expect(outputViolations(output.html, remoteImages)).toEqual([])
      }
    }
  })
})

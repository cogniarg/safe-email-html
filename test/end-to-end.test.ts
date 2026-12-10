import { describe, expect, it } from "vitest"

import {
  attributeValues,
  openLinks,
  safeEmail,
  sanitize,
} from "./test-support.js"

function firstHref(html: string): string {
  const href = attributeValues(html, "href")[0]

  if (!href) {
    throw new Error("no link in rendered html")
  }

  return href
}

describe("render, mint, click", () => {
  it("confirms an honest link", async () => {
    const { html } = await sanitize(
      '<a href="https://example.com/docs">example.com/docs</a>'
    )

    expect(await openLinks(html)).toMatchObject([{ kind: "confirm" }])
  })

  it("confirms links whose visible label hides the real host", async () => {
    // Hidden text makes the server-side label disagree with what the reader
    // sees: these used to read as harmless and skip the confirmation.
    for (const [href, label] of [
      [
        "https://bank.com.evil.example/login",
        'bank.com<span style="display:none">.evil.example</span>',
      ],
      [
        "https://evil.example/login",
        'mybank<span style="font-size:0"> </span>.com',
      ],
    ]) {
      const { html } = await sanitize(`<a href="${href}">${label}</a>`)

      expect(await openLinks(html)).toMatchObject([
        { kind: "confirm", destination: new URL(href ?? "") },
      ])
    }
  })

  it("refuses a link whose token was cut or spliced", async () => {
    const { html } = await sanitize(
      '<a href="https://evil.example/login">https://mybank.com/login</a>'
    )
    const { html: other } = await sanitize(
      '<a href="https://example.com/docs">example.com/docs</a>'
    )
    const [payload, mac] = firstHref(html).split(".")
    const [otherPayload] = firstHref(other).split(".")

    // The confirmation shows the link text, so it travels inside the MAC:
    // no part of a token can be dropped or carried over from another.
    for (const forged of [payload ?? "", `${otherPayload}.${mac}`]) {
      expect(await safeEmail.openLink(forged)).toEqual({
        kind: "refused",
        reason: "invalid-token",
      })
    }
  })
})

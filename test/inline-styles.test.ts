import { describe, expect, it } from "vitest"

import { sanitize } from "./test-support.js"

describe("inline styles", async () => {
  it("strips inline styles that carry url() values or CSS escapes", async () => {
    const { html } = await sanitize(
      '<span style="background:url(data:image/svg+xml,spoof)">x</span>' +
        '<p style="background:\\75rl(data:image/svg+xml,spoof)">y</p>' +
        '<p style="color: green">ok</p>'
    )

    expect(html).not.toContain("url(")
    expect(html).not.toContain("\\75")
    expect(html).toContain('style="color: green"')
  })

  it("strips forbidden CSS functions split by a tab, newline or other control", async () => {
    const separators = ["\t", "\n", "\r", "\f", "\u0000", "\u000b", "\u007f"]
    const functions = ["url(", "image-set(", "cross-fade(", "expression("]

    for (const separator of separators) {
      for (const name of functions) {
        const split = `${name.slice(0, 2)}${separator}${name.slice(2)}`
        const { html } = await sanitize(
          `<p style="color: red; background: ${split}https://evil.example/x.png)">x</p>`
        )

        expect(html, JSON.stringify(split)).toContain('style="color: red"')
      }
    }
  })

  it("keeps allowlisted declarations that contain tabs or newlines", async () => {
    const { html } = await sanitize(
      '<p style="margin:\t0\n10px;\tfont-family:\tArial,\nsans-serif">ok</p>'
    )

    expect(html).toContain(
      'style="margin: 0\n10px; font-family: Arial,\nsans-serif"'
    )
  })

  it("keeps presentational inline styles but drops properties off the allowlist", async () => {
    const { html } = await sanitize(
      '<div style="position:absolute;inset:0;background-color:#fff">' +
        '<a href="https://evil.example" style="color:#fff;position:fixed">click</a>' +
        "</div>" +
        '<p style="color: green; transform: translateY(-4rem); z-index: 9">ordinary content</p>'
    )

    expect(html).not.toContain("position")
    expect(html).not.toContain("inset")
    expect(html).not.toContain("transform")
    expect(html).not.toContain("z-index")
    expect(html).toContain('style="background-color: #fff"')
    expect(html).toContain('style="color: #fff"')
    expect(html).toContain('style="color: green"')
  })

  it("keeps negative margins, which every link's confirmation makes harmless", async () => {
    const { html } = await sanitize(
      '<a href="https://evil.example">click</a>' +
        '<div style="margin-top: -120px; margin-bottom: 4px">pulled up</div>'
    )

    expect(html).toContain('style="margin-top: -120px; margin-bottom: 4px"')
  })

  it("keeps the hidden-preheader idiom intact", async () => {
    const { html } = await sanitize(
      '<div style="display: none; opacity: 0; max-height: 0; overflow: hidden; visibility: hidden">preview text</div>' +
        '<a href="https://sender.example">read more</a>'
    )

    expect(html).toContain(
      'style="display: none; opacity: 0; max-height: 0; overflow: hidden; visibility: hidden"'
    )
  })
})

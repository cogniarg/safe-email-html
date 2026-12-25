import { describe, expect, it } from "vitest"

import * as entryPoint from "../src/index.js"
import { checkSanitizedHtml } from "./parser-differential.js"

const MINTED_HREF = "/api/redirect?t=abc"

describe("checkSanitizedHtml", () => {
  it("accepts a minted link, a styled block and a blanked image", () => {
    expect(() =>
      checkSanitizedHtml(
        `<p style="color: red; margin: 0">` +
          `<a href="${MINTED_HREF}" target="_blank" rel="noopener noreferrer">docs</a>` +
          '<a href="mailto:jane@acme.example">mail</a>' +
          '<img data-original-src="https://cdn.example/x.png" src="about:blank">' +
          "</p>",
        false
      )
    ).not.toThrow()
  })

  it("accepts minted remote images only when remote images are on", () => {
    const proxied = '<img src="/api/img-proxy?t=abc">'

    expect(() => checkSanitizedHtml(proxied, true)).not.toThrow()
    expect(() => checkSanitizedHtml(proxied, false)).toThrow(
      /- <img src=.*> is not allowed when remote images are off/
    )
  })

  it.each([
    [
      "a raw onclick",
      '<p onclick="alert(1)">x</p>',
      "<p onclick> is an event handler",
    ],
    [
      "an href without a token",
      '<a href="/api/redirect?to=https%3A%2F%2Fevil.example">x</a>',
      '<a href="/api/redirect?to=https%3A%2F%2Fevil.example"> is not a minted link',
    ],
    [
      "a direct remote href",
      '<a href="https://evil.example">x</a>',
      '<a href="https://evil.example"> is not a minted link',
    ],
    [
      "a forbidden element",
      "<form><p>x</p></form>",
      "<form> is not allowlisted",
    ],
    [
      "a non-allowlisted style property",
      '<p style="color: red; position: fixed">x</p>',
      "<p style> sets position",
    ],
    [
      "a CSS function that loads a URL",
      '<p style="background: url(/x.png)">x</p>',
      '<p style="background: url(/x.png)"> calls a forbidden CSS function',
    ],
    ["a comment", "<p>x</p><!-- y -->", "#comment is not allowlisted"],
    [
      "attributes a document parse merges onto <body>",
      '<p>x</p><body onload="alert(1)">',
      "<body onload> reaches the document element",
    ],
    [
      "foreign content",
      "<p><svg><a>x</a></svg></p>",
      "<svg> is in the http://www.w3.org/2000/svg namespace",
    ],
    [
      "a tree that changes when reparsed",
      "<a><table><a>x</a></table></a>",
      "the tree changes when reparsed",
    ],
  ])("rejects %s", (_, html, violation) => {
    // Match the violation line, not the output echoed after it.
    expect(() => checkSanitizedHtml(html, false)).toThrow(`- ${violation}`)
  })

  it("ignores a style declaration without a colon, as CSS does", () => {
    expect(() =>
      checkSanitizedHtml('<p style="color: red; foo">x</p>', false)
    ).not.toThrow()
  })

  it("reads allowlists the package entry point does not export", () => {
    expect(
      Object.keys(entryPoint).filter((name) => name.startsWith("ALLOWED_"))
    ).toEqual([])
  })
})

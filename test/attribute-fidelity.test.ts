/**
 * linkedom keeps attribute names in the case the sender wrote and leaves `&`
 * unescaped when it serializes a value. A browser does neither, so the
 * sanitizer has to make up for both.
 */
import { parseFragment, serialize } from "parse5"
import { describe, expect, it } from "vitest"

import { ALLOWED_ATTR } from "../src/sanitize.js"
import {
  attributeValues,
  openImages,
  openLinks,
  sanitize,
} from "./test-support.js"

describe("attribute names in capitals", () => {
  it("confirms the link", async () => {
    const { html } = await sanitize(
      '<A HREF="https://evil.example/login">https://mybank.example</A>'
    )

    expect(await openLinks(html)).toMatchObject([
      {
        kind: "confirm",
        destination: new URL("https://evil.example/login"),
        linkText: "https://mybank.example",
      },
    ])
    expect(html).not.toContain("evil.example")
  })

  it("blanks the remote image and reports it", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<IMG SRC="https://tracker.example/pixel.gif">'
    )

    expect(hasRemoteImages).toBe(true)
    expect(attributeValues(html, "src")).toEqual(["about:blank"])
  })

  it("filters the inline style", async () => {
    const { html } = await sanitize(
      '<p STYLE="position: fixed; color: red; background: url(/x)">x</p>'
    )

    expect(html).toBe('<p style="color: red">x</p>')
  })

  it("keeps the first of two attributes that differ only in case", async () => {
    const { html } = await sanitize(
      '<a HREF="https://first.example/" href="mailto:second@acme.example">x</a>' +
        '<img src="cid:first" SRC="https://second.example/x.png">' +
        '<p style="color: red" STYLE="position: fixed">x</p>'
    )

    expect(await openLinks(html)).toMatchObject([
      { kind: "confirm", destination: new URL("https://first.example/") },
    ])
    expect(await openImages(html)).toMatchObject([
      { kind: "inline", contentId: "first" },
    ])
    expect(html).not.toContain("second")
    expect(html).not.toContain("fixed")
  })

  it("carries the design of a <BODY> over to its wrapper", async () => {
    const { html } = await sanitize(
      '<HTML><BODY BGCOLOR="#ffffff" STYLE="color: red">x</BODY></HTML>'
    )

    expect(html).toBe(
      '<div style="background-color: #ffffff; color: red">x</div>'
    )
  })

  it.each([
    [
      "href",
      '<a HREF="file:///local.pdf" href="https://example.org/">manual</a>',
    ],
    ["id", '<p ID="title" id="two">hello</p>'],
  ])("drops the second %s when the first is refused", async (name, source) => {
    for (const input of [source, `<html><body>${source}</body></html>`]) {
      const { html } = await sanitize(input)

      expect(attributesInBrowser(html)).not.toHaveProperty(name)
    }
  })
})

describe("entities in attribute values", () => {
  it.each([
    ["a fragment", (body: string) => body],
    ["a document", (body: string) => `<html><body>${body}</body></html>`],
  ])("filters the style of %s as the browser reads it", async (_, wrap) => {
    for (let depth = 0; depth < 5; depth += 1) {
      const amp = `&${"amp;".repeat(depth)}`
      // `sanitize` checks the properties in the output's decoded styles.
      const { html } = await sanitize(
        wrap(
          `<p style="color: red${amp}#59position: fixed">x</p>` +
            `<p style="background: ${amp}#117rl(//evil.example/a)">x</p>`
        )
      )

      expect(serialize(parseFragment(html))).not.toContain("url(")
    }
  })
})

/** The attributes a browser reads on the first element of `html`. */
function attributesInBrowser(html: string): Record<string, string> {
  const [element] = parseFragment(html).childNodes

  return element && "attrs" in element
    ? Object.fromEntries(element.attrs.map(({ name, value }) => [name, value]))
    : {}
}

describe("every allowlisted attribute", () => {
  // The rewrite pass changes these three on purpose; the tests above cover them.
  const inert = ALLOWED_ATTR.filter(
    (name) => !["href", "src", "style"].includes(name)
  )
  const values = [
    "plain",
    "AT&T",
    "a &lt; b",
    "&amp;amp;#59x",
    "&#34 onclick=x",
    "&quot;&gt;&lt;b&gt;",
    "caf&eacute; &NotEqualTilde;",
    "&copy=1&copy;",
    "<i>\"'`",
    "\u{1f600}é",
  ]

  it.each(inert)(
    "reads the same before and after a render: %s",
    async (name) => {
      for (const written of [
        name,
        name.toUpperCase(),
        `${name[0]?.toUpperCase()}${name.slice(1)}`,
      ]) {
        for (const value of values) {
          const source = `<p ${written}="${value.replaceAll('"', "&quot;")}">x</p>`
          const inDocument = `<html><body>${source}</body></html>`

          for (const input of [source, inDocument]) {
            const { html } = await sanitize(input)

            expect(attributesInBrowser(html)).toEqual(
              attributesInBrowser(source)
            )
          }
        }
      }
    }
  )

  it("writes no attribute name in capitals", async () => {
    const source = ALLOWED_ATTR.map((name) => {
      const tag = name === "href" ? "a" : name === "src" ? "img" : "p"

      return `<${tag} ${name.toUpperCase()}="1">`
    }).join("")
    const { html } = await sanitize(source)

    expect(html.match(/\s[A-Z][\w-]*=/g)).toBeNull()
  })
})

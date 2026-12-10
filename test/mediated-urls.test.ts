import { describe, expect, it } from "vitest"

import {
  MAX_INLINE_IMAGES,
  MAX_PROXIED_REMOTE_IMAGES,
  MAX_REWRITTEN_REMOTE_LINKS,
} from "../src/mediated-urls.js"
import {
  attributeValues,
  MESSAGE_ID,
  openImages,
  openLinks,
  READER,
  sanitize,
} from "./test-support.js"

/** The destination of every minted link, in document order. */
async function linkTargets(html: string) {
  return (await openLinks(html)).map((decision) =>
    decision.kind === "confirm" ? decision.destination.href : decision
  )
}

describe("mediated URLs", async () => {
  it("binds image alt text into the minted link text", async () => {
    const { html } = await sanitize(
      '<a href="https://evil.example/login">' +
        '<img src="https://tracker.example/x.png" alt="https://mybank.com">' +
        "</a>"
    )

    expect(await openLinks(html)).toMatchObject([
      { kind: "confirm", linkText: "https://mybank.com" },
    ])
  })

  it("blanks schemeless, empty, and data: image sources", async () => {
    const { html } = await sanitize(
      '<img src="?images=remote"><img src=""><img src="data:image/gif;base64,R0lGOD">'
    )

    expect(attributeValues(html, "src")).toEqual([
      "about:blank",
      "about:blank",
      "about:blank",
    ])
  })

  it("disables remote images by default and preserves the original URL", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<img src="https://tracker.example/pixel.gif" alt="pixel">'
    )

    expect(hasRemoteImages).toBe(true)
    expect(html).toBe(
      '<img data-original-src="https://tracker.example/pixel.gif" src="about:blank" alt="pixel">'
    )
  })

  it("mints remote images for the reader when opted in", async () => {
    const { html } = await sanitize(
      '<img src="https://cdn.example/logo.png">',
      true
    )

    expect(attributeValues(html, "src")[0]).toMatch(/^\/api\/img-proxy\?t=/)
    expect(await openImages(html)).toEqual([
      {
        kind: "remote",
        messageId: MESSAGE_ID,
        reader: READER,
        target: new URL("https://cdn.example/logo.png"),
      },
    ])
  })

  it("mints a remote image inside a link like any other once opted in", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<a href="https://shop.example/sale">' +
        '<img src="https://cdn.example/banner.png" alt="Autumn sale">' +
        "</a>" +
        '<img src="https://cdn.example/logo.png">',
      true
    )
    const targets = (await openImages(html)).map((decision) =>
      decision.kind === "remote" ? decision.target.href : decision
    )

    expect(hasRemoteImages).toBe(true)
    expect(targets).toEqual([
      "https://cdn.example/banner.png",
      "https://cdn.example/logo.png",
    ])
    // The link itself still opens the link confirmation.
    expect(await linkTargets(html)).toEqual(["https://shop.example/sale"])
  })

  it("mints each distinct remote image once, up to the per-message bound", async () => {
    const images = Array.from(
      { length: MAX_PROXIED_REMOTE_IMAGES + 1 },
      (_, index) => `<img src="https://cdn.example/${index}.png">`
    ).join("")
    const { html } = await sanitize(
      `${images}<img src="https://cdn.example/0.png">`,
      true
    )
    const sources = attributeValues(html, "src")

    expect(new Set(sources.filter((src) => src !== "about:blank")).size).toBe(
      MAX_PROXIED_REMOTE_IMAGES
    )
    expect(sources.at(-1)).toBe(sources[0])
    expect(html).toContain(
      `data-original-src="https://cdn.example/${MAX_PROXIED_REMOTE_IMAGES}.png" src="about:blank"`
    )
  })

  it("upgrades protocol-relative image URLs to https", async () => {
    const { html } = await sanitize('<img src="//tracker.example/pixel.gif">')

    expect(html).toContain(
      'data-original-src="https://tracker.example/pixel.gif"'
    )
  })

  it("blanks inline data: images and reports no remote images", async () => {
    // A data: SVG could paint a spoofed link label the link token never
    // carries, so data: srcs are blanked (and the frame CSP's img-src
    // excludes data: as the backstop).
    const source = '<img src="data:image/gif;base64,R0lGOD" alt="inline">'
    const { html, hasRemoteImages } = await sanitize(source)

    expect(hasRemoteImages).toBe(false)
    expect(html).toBe('<img src="about:blank" alt="inline">')
  })

  it("mints cid: images for the reader while remote images stay blocked", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<img src="cid:logo@mail.example">' +
        '<img src="CID:logo@mail.example">' +
        '<img src=" cid:%3Cphoto%201%40mail.example%3E">' +
        '<img src="cid:100%">' +
        '<img src="cid:">' +
        '<img src="https://tracker.example/pixel.gif">'
    )
    const sources = attributeValues(html, "src")

    // Each Content-ID is minted once, percent-decoded and without brackets.
    expect(sources[1]).toBe(sources[0])
    expect(await openImages(html)).toEqual(
      [
        "logo@mail.example",
        "logo@mail.example",
        "photo 1@mail.example",
        "100%",
      ].map((contentId) => ({
        kind: "inline",
        messageId: MESSAGE_ID,
        reader: READER,
        contentId,
      }))
    )
    expect(sources.slice(4)).toEqual(["about:blank", "about:blank"])
    // Attached images are not remote: they load without the opt-in.
    expect(hasRemoteImages).toBe(true)
    expect(html).not.toContain("cid:")
  })

  it("mints each distinct cid: image once, up to the per-message bound", async () => {
    const images = Array.from(
      { length: MAX_INLINE_IMAGES + 1 },
      (_, index) => `<img src="cid:${index}">`
    ).join("")
    const { html } = await sanitize(`${images}<img src="cid:0">`)
    const sources = attributeValues(html, "src")

    expect(new Set(sources.filter((src) => src !== "about:blank")).size).toBe(
      MAX_INLINE_IMAGES
    )
    expect(sources.at(-1)).toBe(sources[0])
    expect(sources.filter((src) => src === "about:blank")).toHaveLength(1)
  })

  it("routes http(s) links through the link confirmation", async () => {
    const { html } = await sanitize(
      '<a href="https://evil.example/login">https://mybank.com</a>'
    )

    expect(attributeValues(html, "href")[0]).toMatch(/^\/api\/redirect\?t=/)
    expect(await openLinks(html)).toEqual([
      {
        kind: "confirm",
        messageId: MESSAGE_ID,
        destination: new URL("https://evil.example/login"),
        linkText: "https://mybank.com",
      },
    ])
    expect(html).toContain('target="_blank"')
    expect(html).toContain('rel="noopener noreferrer"')
  })

  it("routes scheme-relative, slashless and control-prefixed links through it", async () => {
    const { html } = await sanitize(
      '<a href="//evil.example/login">click</a>' +
        '<a href="http:evil.example/login">log in</a>' +
        '<a href="https:also.evil.example/reset">reset</a>' +
        `<a href="${String.fromCharCode(0x01)}https://evil.example/x">x</a>`
    )

    expect(await linkTargets(html)).toEqual([
      "https://evil.example/login",
      "http://evil.example/login",
      "https://also.evil.example/reset",
      "https://evil.example/x",
    ])
    expect(html).not.toContain("evil.example")
  })

  it("treats slashless https: image sources as remote", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<img src="https:tracker.example/pixel.gif">'
    )

    expect(hasRemoteImages).toBe(true)
    expect(html).toContain(
      'data-original-src="https://tracker.example/pixel.gif" src="about:blank"'
    )
  })

  it("bounds link minting per message", async () => {
    const anchors = Array.from(
      { length: MAX_REWRITTEN_REMOTE_LINKS + 2 },
      (_, index) => `<a href="https://example.com/${index}">link ${index}</a>`
    ).join("")
    const { html } = await sanitize(anchors)

    expect(attributeValues(html, "href")).toHaveLength(
      MAX_REWRITTEN_REMOTE_LINKS
    )
    expect(html).not.toContain("https://example.com/")
  })

  it("strips relative links that would re-enter the body route", async () => {
    // A relative href resolves against the body route, so opening it in a
    // new tab would re-render the message with attacker-chosen params (e.g.
    // turning remote images on) without the reader's consent.
    const { html } = await sanitize(
      '<a href="?images=remote">see the pictures</a>' +
        '<a href="steal/path">and this</a>'
    )

    expect(html).not.toContain("href=")
    expect(html).toContain("see the pictures")
    expect(html).toContain("and this")
  })

  it("strips empty and whitespace-only hrefs, which resolve to the body route", async () => {
    const { html } = await sanitize(
      '<a href="">empty</a>' +
        '<a href="   ">spaces</a>' +
        '<a href="\t\n">controls</a>' +
        '<a href="https://example.com/ok">remote</a>' +
        '<a href="mailto:jane@acme.example">mail</a>' +
        '<a href="tel:+15551234567">call</a>'
    )

    expect(attributeValues(html, "href")).toEqual([
      expect.stringMatching(/^\/api\/redirect\?t=/),
      "mailto:jane@acme.example",
      "tel:+15551234567",
    ])
    expect(html).toContain(">empty</a>")
    expect(html).toContain(">spaces</a>")
    expect(html).toContain(">controls</a>")
  })

  it("leaves mailto links unminted but still hardened", async () => {
    const { html } = await sanitize(
      '<a href="mailto:jane@acme.example">mail me</a>'
    )

    expect(html).toContain('href="mailto:jane@acme.example"')
    expect(html).toContain('rel="noopener noreferrer"')
  })

  it("strips unsupported external link schemes", async () => {
    const { html } = await sanitize(
      '<a href="ftp://evil.example/file">https://mybank.com</a>' +
        '<a href="webcal://evil.example/calendar">calendar</a>' +
        '<a href="tel:+15551234567">call</a>'
    )

    expect(attributeValues(html, "href")).toEqual(["tel:+15551234567"])
  })
})

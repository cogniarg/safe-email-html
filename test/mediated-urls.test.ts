import { describe, expect, it } from "vitest"

import {
  MAX_INLINE_IMAGES,
  MAX_PROXIED_REMOTE_IMAGES,
  MAX_REWRITTEN_REMOTE_LINKS,
  sanitizeInboundHtml,
} from "../src/index.js"
import { MESSAGE_ID, sanitize } from "./test-support.js"

describe("mediated URLs", async () => {
  it("binds image alt text into the signed link label", async () => {
    const { html } = await sanitize(
      '<a href="https://evil.example/login">' +
        '<img src="https://tracker.example/x.png" alt="https://mybank.com">' +
        "</a>"
    )

    expect(html).toContain("text=https%3A%2F%2Fmybank.com")
  })

  it("blanks schemeless, empty, and data: image sources", async () => {
    const { html } = await sanitize(
      '<img src="?images=remote"><img src=""><img src="data:image/gif;base64,R0lGOD">'
    )

    expect(html).not.toContain("?images=remote")
    expect(html).not.toContain('src=""')
    expect(html).not.toContain("data:image")
    expect(html).toContain('src="about:blank"')
  })

  it("disables remote images by default and preserves the original URL", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<img src="https://tracker.example/pixel.gif" alt="pixel">'
    )

    expect(hasRemoteImages).toBe(true)
    expect(html).toContain('src="about:blank"')
    expect(html).toContain(
      'data-original-src="https://tracker.example/pixel.gif"'
    )
    expect(html).not.toMatch(
      /(?<!data-original-)src="https:\/\/tracker\.example/
    )
  })

  it("routes remote images through the proxy when opted in", async () => {
    const { html } = await sanitize(
      '<img src="https://cdn.example/logo.png">',
      "proxied"
    )

    expect(html).toContain('src="/api/img-proxy?')
    expect(html).toContain(encodeURIComponent("https://cdn.example/logo.png"))
    expect(html).toContain(`messageId=${MESSAGE_ID}`)
  })

  it("proxies a remote image inside a link like any other once opted in", async () => {
    const proxiedUrls: string[] = []
    const source =
      '<a href="https://shop.example/sale">' +
      '<img src="https://cdn.example/banner.png" alt="Autumn sale">' +
      "</a>" +
      '<img src="https://cdn.example/logo.png">'
    await sanitize(source, "proxied")
    const { html, hasRemoteImages } = await sanitizeInboundHtml({
      html: source,
      messageId: MESSAGE_ID,
      remoteImages: "proxied",
      buildRemoteImageUrl: (url) => {
        proxiedUrls.push(url)
        return `/proxy/${proxiedUrls.length}`
      },
    })

    expect(hasRemoteImages).toBe(true)
    expect(proxiedUrls).toEqual([
      "https://cdn.example/banner.png",
      "https://cdn.example/logo.png",
    ])
    // The link itself still opens the confirmation page.
    expect(html).toMatch(
      /<a [^>]*href="\/api\/redirect\?to=https%3A%2F%2Fshop\.example%2Fsale[^"]*"[^>]*><img[^>]+src="\/proxy\/1"[^>]*><\/a>/
    )
    expect(html).toContain('src="/proxy/2"')
  })

  it("signs each distinct remote image once, up to the per-message bound", async () => {
    const signed: string[] = []
    const images = Array.from(
      { length: MAX_PROXIED_REMOTE_IMAGES + 1 },
      (_, index) => `<img src="https://cdn.example/${index}.png">`
    ).join("")
    const source = `${images}<img src="https://cdn.example/0.png">`
    await sanitize(source, "proxied")
    const { html } = await sanitizeInboundHtml({
      html: source,
      messageId: MESSAGE_ID,
      remoteImages: "proxied",
      buildRemoteImageUrl: (url) => {
        signed.push(url)
        return `/proxy/${signed.length}`
      },
    })

    expect(signed).toHaveLength(MAX_PROXIED_REMOTE_IMAGES)
    expect(html.match(/src="\/proxy\/1"/g)).toHaveLength(2)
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
    // A data: SVG could paint a spoofed link label the signed redirect
    // text never sees, so data: srcs are blanked (and the frame CSP's
    // img-src excludes data: as the backstop).
    const source = '<img src="data:image/gif;base64,R0lGOD" alt="inline">'
    const { html, hasRemoteImages } = await sanitize(source)

    expect(hasRemoteImages).toBe(false)
    expect(html).toContain('src="about:blank"')
    expect(html).not.toContain("data:image")
    expect(html).not.toContain("data-original-src")
  })

  it("blanks cid: images when the caller resolves none", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<img src="cid:logo@mail.example" alt="logo">'
    )

    expect(hasRemoteImages).toBe(false)
    expect(html).toBe('<img src="about:blank" alt="logo">')
  })

  it("resolves cid: images through the caller while remote images stay blocked", async () => {
    const resolved: string[] = []
    const { html, hasRemoteImages } = await sanitizeInboundHtml({
      html:
        '<img src="cid:logo@mail.example">' +
        '<img src="CID:logo@mail.example">' +
        '<img src=" cid:%3Cphoto%201%40mail.example%3E">' +
        '<img src="cid:100%">' +
        '<img src="cid:missing@mail.example">' +
        '<img src="cid:">' +
        '<img src="https://tracker.example/pixel.gif">',
      messageId: MESSAGE_ID,
      buildInlineImageUrl: (contentId) => {
        resolved.push(contentId)
        return contentId.startsWith("missing")
          ? null
          : `/inline/${resolved.length}`
      },
    })

    // Each Content-ID is resolved once, percent-decoded and without brackets.
    expect(resolved).toEqual([
      "logo@mail.example",
      "photo 1@mail.example",
      "100%",
      "missing@mail.example",
    ])
    expect(html.match(/src="\/inline\/1"/g)).toHaveLength(2)
    expect(html).toContain('src="/inline/2"')
    expect(html).toContain('src="/inline/3"')
    expect(html.match(/<img src="about:blank">/g)).toHaveLength(2)
    // Attached images are not remote: no opt-in banner, no proxy.
    expect(hasRemoteImages).toBe(true)
    expect(html).toContain(
      'data-original-src="https://tracker.example/pixel.gif" src="about:blank"'
    )
    expect(html).not.toContain("cid:")
  })

  it("resolves each distinct cid: image once, up to the per-message bound", async () => {
    const resolved: string[] = []
    const images = Array.from(
      { length: MAX_INLINE_IMAGES + 1 },
      (_, index) => `<img src="cid:${index}">`
    ).join("")
    const { html } = await sanitizeInboundHtml({
      html: `${images}<img src="cid:0">`,
      messageId: MESSAGE_ID,
      buildInlineImageUrl: (contentId) => {
        resolved.push(contentId)
        return `/inline/${contentId}`
      },
    })

    expect(resolved).toHaveLength(MAX_INLINE_IMAGES)
    expect(html.match(/src="\/inline\/0"/g)).toHaveLength(2)
    expect(html).not.toContain(`/inline/${MAX_INLINE_IMAGES}`)
    expect(html.match(/src="about:blank"/g)).toHaveLength(1)
  })

  it("routes http(s) links through the redirect interstitial", async () => {
    const { html } = await sanitize(
      '<a href="https://evil.example/login">https://mybank.com</a>'
    )

    expect(html).toContain('href="/api/redirect?')
    expect(html).toContain(encodeURIComponent("https://evil.example/login"))
    expect(html).toContain(`messageId=${MESSAGE_ID}`)
    expect(html).toContain(encodeURIComponent("https://mybank.com"))
    expect(html).toContain('target="_blank"')
    expect(html).toContain('rel="noopener noreferrer"')
  })

  it("routes scheme-relative links through the redirect interstitial", async () => {
    const { html } = await sanitize('<a href="//evil.example/login">click</a>')

    expect(html).not.toContain('href="//evil.example/login"')
    expect(html).toContain('href="/api/redirect?')
    expect(html).toContain(encodeURIComponent("https://evil.example/login"))
  })

  it("routes slashless http: and https: links through the interstitial", async () => {
    const { html } = await sanitize(
      '<a href="http:evil.example/login">log in</a>' +
        '<a href="https:also.evil.example/reset">reset</a>'
    )

    expect(html).not.toContain('href="http:evil.example/login"')
    expect(html).not.toContain('href="https:also.evil.example/reset"')
    expect(html).toContain(encodeURIComponent("http://evil.example/login"))
    expect(html).toContain(
      encodeURIComponent("https://also.evil.example/reset")
    )
  })

  it("routes control-prefixed links through the interstitial", async () => {
    const { html } = await sanitize(
      `<a href="${String.fromCharCode(0x01)}https://evil.example/login">click</a>`
    )

    expect(html).toContain('href="/api/redirect?')
    expect(html).toContain(encodeURIComponent("https://evil.example/login"))
  })

  it("treats slashless https: image sources as remote", async () => {
    const { html, hasRemoteImages } = await sanitize(
      '<img src="https:tracker.example/pixel.gif">'
    )

    expect(hasRemoteImages).toBe(true)
    expect(html).toContain('src="about:blank"')
    expect(html).toContain(
      'data-original-src="https://tracker.example/pixel.gif"'
    )
  })

  it("defaults to unsigned redirect and image-proxy URLs", async () => {
    const { html } = await sanitizeInboundHtml({
      html:
        '<a href="https://example.com/docs">docs</a>' +
        '<img src="https://cdn.example/logo.png">',
      messageId: MESSAGE_ID,
      remoteImages: "proxied",
    })

    expect(html).toContain(
      `href="/api/redirect?to=${encodeURIComponent("https://example.com/docs")}`
    )
    expect(html).toContain('src="/api/img-proxy?')
    expect(html).not.toContain("sig=")
  })

  it("builds rewritten link hrefs through the provided signer", async () => {
    await sanitize('<a href="https://example.com/docs">docs</a>')
    const { html } = await sanitizeInboundHtml({
      html: '<a href="https://example.com/docs">docs</a>',
      messageId: MESSAGE_ID,
      buildRedirectLinkUrl: async ({ url, displayedText }) =>
        `/api/redirect?to=${encodeURIComponent(url)}&text=${encodeURIComponent(displayedText)}&sig=test-signature`,
    })

    expect(html).toContain("sig=test-signature")
    expect(html).toContain(encodeURIComponent("https://example.com/docs"))
    expect(html).toContain(encodeURIComponent("docs"))
  })

  it("bounds redirect signing work per Message", async () => {
    let signedLinks = 0
    const anchors = Array.from(
      { length: MAX_REWRITTEN_REMOTE_LINKS + 2 },
      (_, index) => `<a href="https://example.com/${index}">link ${index}</a>`
    ).join("")
    await sanitize(anchors)
    const { html } = await sanitizeInboundHtml({
      html: anchors,
      messageId: MESSAGE_ID,
      buildRedirectLinkUrl: () => {
        signedLinks += 1
        return `/signed/${signedLinks}`
      },
    })

    expect(signedLinks).toBe(MAX_REWRITTEN_REMOTE_LINKS)
    expect(html.match(/href="\/signed\//g)).toHaveLength(
      MAX_REWRITTEN_REMOTE_LINKS
    )
    expect(html).not.toContain("https://example.com/")
  })

  it("strips relative links that would re-enter the body route", async () => {
    // A relative href resolves against /api/messages/{id}/body, so opening it
    // in a new tab would re-render the message with attacker-chosen params
    // (e.g. turning remote images on) without the reader's consent.
    const { html } = await sanitize(
      '<a href="?images=remote">see the pictures</a>' +
        '<a href="steal/path">and this</a>'
    )

    expect(html).not.toContain("images=remote")
    expect(html).not.toContain("steal/path")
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

    expect(html.match(/href=/g)).toHaveLength(3)
    expect(html).toContain("/api/redirect?to=")
    expect(html).toContain('href="mailto:jane@acme.example"')
    expect(html).toContain('href="tel:+15551234567"')
    expect(html).not.toContain('href=""')
    expect(html).toContain(">empty</a>")
    expect(html).toContain(">spaces</a>")
    expect(html).toContain(">controls</a>")
  })

  it("leaves mailto links unrewritten but still hardened", async () => {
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

    expect(html).not.toContain("ftp://")
    expect(html).not.toContain("webcal://")
    expect(html).toContain('href="tel:+15551234567"')
  })
})

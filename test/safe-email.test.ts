import { describe, expect, it } from "vitest"

import { createSafeEmail } from "../src/index.js"
import { createTokenCodec } from "../src/mediated-url-token.js"
import {
  attributeValues,
  MESSAGE_ID,
  openLinks,
  READER,
  SECRET,
  safeEmail,
  sanitize,
} from "./test-support.js"

const LINK = '<a href="https://example.com/docs">docs</a>'
const IMAGE = '<img src="https://cdn.example/logo.png">'

async function firstSrc(html: string, remoteImages = true) {
  const rendered = await sanitize(html, remoteImages)

  return attributeValues(rendered.html, "src")[0] ?? ""
}

async function firstHref(html: string) {
  return attributeValues((await sanitize(html)).html, "href")[0] ?? ""
}

/** Flips one character in the token's payload, keeping it base64url. */
function tamper(url: string): string {
  const index = url.indexOf("?t=") + 6

  return `${url.slice(0, index)}${url[index] === "A" ? "B" : "A"}${url.slice(index + 1)}`
}

describe("createSafeEmail", () => {
  it("refuses an empty secret", () => {
    expect(() => createSafeEmail({ secret: "" })).toThrow(TypeError)
  })

  it.each([0, -60, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses a grant window of %s seconds",
    (grantWindowSeconds) => {
      expect(() =>
        createSafeEmail({ secret: SECRET, images: { grantWindowSeconds } })
      ).toThrow(TypeError)
    }
  )

  it("keeps the default path for a path given as undefined", async () => {
    const { html } = await createSafeEmail({
      secret: SECRET,
      paths: { link: undefined },
    }).render({
      html: '<a href="https://example.com/">x</a>',
      messageId: MESSAGE_ID,
      reader: READER,
    })
    expect(html).toContain('href="/api/redirect?t=')
  })

  it("mints identical URLs for repeat renders within a grant window", async () => {
    const source = `${LINK}${IMAGE}`

    expect((await sanitize(source, true)).html).toBe(
      (await sanitize(source, true)).html
    )
  })

  it("mints URLs at the configured paths", async () => {
    const custom = createSafeEmail({
      secret: SECRET,
      paths: { link: "/r", image: "/i", inlineImage: "/c" },
    })
    const { html } = await custom.render({
      html: `${LINK}${IMAGE}<img src="cid:logo">`,
      messageId: MESSAGE_ID,
      reader: READER,
      remoteImages: true,
    })

    expect(attributeValues(html, "href")[0]).toMatch(/^\/r\?t=[\w-]+\.[\w-]+$/)
    expect(attributeValues(html, "src")).toEqual([
      expect.stringMatching(/^\/i\?t=/),
      expect.stringMatching(/^\/c\?t=/),
    ])
  })
})

describe("openLink", () => {
  it("opens the links its own render minted", async () => {
    const { html } = await sanitize(LINK)

    expect(await openLinks(html)).toEqual([
      {
        kind: "confirm",
        messageId: MESSAGE_ID,
        destination: new URL("https://example.com/docs"),
        linkText: "docs",
      },
    ])
  })

  it("confirms every http(s) destination with its canonical URL", async () => {
    const hosts = []

    for (const href of [
      "http://EXAMPLE.com:8080/x",
      "https://bank.com@evil.example/login",
      "https://раураl.com/login",
    ]) {
      const decision = await safeEmail.openLink(
        await firstHref(`<a href="${href}">x</a>`)
      )

      hosts.push(decision.kind === "confirm" ? decision.destination.host : null)
    }

    expect(hosts).toEqual([
      "example.com:8080",
      "evil.example",
      "xn--l-7sba6dbr.com",
    ])
  })

  it("refuses a token whose destination is not an http(s) URL", async () => {
    // `render` mints only parsed http(s) URLs, so seal these by hand.
    for (const target of ["https://[", "ftp://evil.example/"]) {
      const token = await createTokenCodec(SECRET).seal({
        kind: "link",
        messageId: MESSAGE_ID,
        target,
        linkText: "x",
      })

      expect(await safeEmail.openLink(`/api/redirect?t=${token}`)).toEqual({
        kind: "refused",
        reason: "unsafe-destination",
      })
    }
  })

  it("bounds the link text without splitting a surrogate pair", async () => {
    // 199 ASCII characters then an emoji: its high surrogate lands on the
    // last kept index, so a naive slice would leave a lone half.
    const label = `${"a".repeat(199)}\u{1f600}${"b".repeat(500)}`
    const [decision] = await openLinks(
      (await sanitize(`<a href="https://example.com">${label}</a>`)).html
    )

    expect(decision).toMatchObject({ linkText: "a".repeat(199) })
  })

  it.each([
    ["a tampered token", async () => tamper(await firstHref(LINK))],
    ["a missing token", async () => "/api/redirect"],
    ["a token with extra parts", async () => `${await firstHref(LINK)}.x`],
    ["an image grant", async () => firstSrc(IMAGE)],
    [
      "a 0.2.x signed URL",
      async () =>
        "/api/redirect?to=https%3A%2F%2Fevil.example&messageId=m&sig=00",
    ],
    [
      "a token minted with another secret",
      async () => {
        const other = createSafeEmail({ secret: "another-secret" })
        const { html } = await other.render({
          html: LINK,
          messageId: MESSAGE_ID,
          reader: READER,
        })

        return attributeValues(html, "href")[0] ?? ""
      },
    ],
  ])("refuses %s", async (_, url) => {
    expect(await safeEmail.openLink(await url())).toEqual({
      kind: "refused",
      reason: "invalid-token",
    })
  })
})

describe("openImage", () => {
  it("refuses an image grant once it expires", async () => {
    const src = await firstSrc(IMAGE)
    const hour = 60 * 60 * 1000

    expect(await safeEmail.openImage(src)).toMatchObject({ kind: "remote" })
    expect(await safeEmail.openImage(src, { now: Date.now() + hour })).toEqual({
      kind: "refused",
      reason: "expired",
    })
  })

  it("refuses inline image grants once they expire", async () => {
    const src = await firstSrc('<img src="cid:logo">', false)
    const hour = 60 * 60 * 1000

    expect(await safeEmail.openImage(src, { now: Date.now() + hour })).toEqual({
      kind: "refused",
      reason: "expired",
    })
  })

  it.each([
    ["a tampered token", async () => tamper(await firstSrc(IMAGE))],
    ["a link token", async () => firstHref(LINK)],
    ["a URL that does not parse", async () => "http://["],
  ])("refuses %s", async (_, url) => {
    expect(await safeEmail.openImage(await url())).toEqual({
      kind: "refused",
      reason: "invalid-token",
    })
  })

  it.each([
    ["a comma-separated list", " Example.COM , *.cdn.example ,, .bank.io "],
    ["entries", ["example.com", "cdn.example"]],
    [
      "entries with a trailing dot or in Unicode",
      ["cdn.example.", "bücher.de"],
    ],
  ])("refuses blocked hosts given as %s", async (_, blockedDomains) => {
    const blocking = createSafeEmail({
      secret: SECRET,
      images: { blockedDomains },
    })
    const { html } = await blocking.render({
      html:
        '<img src="https://img.cdn.example./x.png">' +
        '<img src="https://cdn.example.evil.test/y.png">',
      messageId: MESSAGE_ID,
      reader: READER,
      remoteImages: true,
    })
    const [blocked, allowed] = await Promise.all(
      attributeValues(html, "src").map((src) => blocking.openImage(src))
    )

    expect(blocked).toEqual({ kind: "refused", reason: "blocked-host" })
    expect(allowed).toMatchObject({ kind: "remote" })
  })
})

describe("hasRemoteImages", () => {
  it("reads a body without minting anything", async () => {
    expect(await safeEmail.hasRemoteImages(IMAGE)).toBe(true)
    expect(await safeEmail.hasRemoteImages('<img src="cid:logo">')).toBe(false)
  })
})

describe("frameHeaders", () => {
  it("forbids scripts and network access", () => {
    const csp = safeEmail.frameHeaders["content-security-policy"] ?? ""

    expect(csp).toContain("script-src 'none'")
    expect(csp).toContain("connect-src 'none'")
    expect(csp).toContain("default-src 'none'")
    // No data: — a sender-supplied data: SVG could paint a spoofed link
    // label that never entered the link token.
    expect(csp).toContain("img-src 'self';")
    expect(csp).toContain("style-src 'unsafe-inline'")
    expect(csp).toContain("base-uri 'none'")
    expect(safeEmail.frameHeaders).toMatchObject({
      "content-type": "text/html; charset=utf-8",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    })
  })

  it("sandboxes every load of the body with the iframe's own flags", () => {
    // Without the directive, opening the body route as a top-level page
    // runs it on the app's origin with no sandbox. The keywords match the
    // documented iframe attribute, and an embedded frame gets the union of
    // both flag sets, so a correctly embedded frame is unchanged.
    expect(
      safeEmail.frameHeaders["content-security-policy"]?.split("; ")
    ).toContain("sandbox allow-popups allow-popups-to-escape-sandbox")
  })

  it("adds a report-only policy, without sandbox, when given a report URI", () => {
    // CSP3 ignores `sandbox` in a Report-Only header. Every other directive
    // stays identical to the enforced policy.
    const headers = createSafeEmail({
      secret: SECRET,
      cspReportUri: "/csp",
    }).frameHeaders
    const enforced = headers["content-security-policy"]?.split("; ") ?? []

    expect(headers["content-security-policy-report-only"]?.split("; ")).toEqual(
      [
        ...enforced.filter((directive) => !directive.startsWith("sandbox")),
        "report-uri /csp",
      ]
    )
    expect(safeEmail.frameHeaders).not.toHaveProperty(
      "content-security-policy-report-only"
    )
  })
})

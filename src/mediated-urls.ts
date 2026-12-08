/**
 * Rewrites a sanitized document so every remote image and link becomes a
 * mediated URL: remote images are blanked or proxied, `cid:` images resolve
 * through the caller, and remote links go through the redirect.
 */

import type { SanitizerDocument, SanitizerElement } from "./sanitizer-dom.js"
import { isRemoteUrl, stripUrlControlCharacters } from "./url-policy.js"

/**
 * Upper bound on signed external links emitted by one message render. Links
 * beyond the limit remain visible but inert, keeping attacker-controlled
 * HTML from turning one render into unbounded cryptographic work.
 */
export const MAX_REWRITTEN_REMOTE_LINKS = 512

/**
 * Upper bound on distinct remote images one opted-in render proxies; each
 * costs a signature here and an upstream fetch in the proxy. Repeats of an
 * image reuse its URL, and images past the limit stay blank.
 */
export const MAX_PROXIED_REMOTE_IMAGES = 20

/**
 * Upper bound on distinct `cid:` images one render resolves; each costs a
 * `buildInlineImageUrl` call, usually a signature. Repeats of a Content-ID
 * reuse its URL, and images past the limit stay blank.
 */
export const MAX_INLINE_IMAGES = 50

/** Whether remote images render via the proxy or stay disabled. */
export type RemoteImageMode = "blocked" | "proxied"

/** Builds the src of an opted-in remote image from its absolute URL. */
export type RemoteImageUrlBuilder = (url: string) => Promise<string> | string

/** Builds the src of a `cid:` image, or null when the message has none. */
export type InlineImageUrlBuilder = (
  contentId: string
) => Promise<string | null> | string | null

/** Builds the href of a rewritten remote link. */
export type RedirectLinkUrlBuilder = (input: {
  url: string
  displayedText: string
}) => Promise<string> | string

/**
 * Rewrites every image and link in the document in place. Returns true when
 * the document referenced at least one remote image.
 */
export async function rewriteMediatedUrls(
  document: SanitizerDocument,
  {
    remoteImages,
    buildRemoteImageUrl,
    buildInlineImageUrl,
    buildRedirectLinkUrl,
  }: {
    remoteImages: RemoteImageMode
    buildRemoteImageUrl: RemoteImageUrlBuilder
    buildInlineImageUrl: InlineImageUrlBuilder
    buildRedirectLinkUrl: RedirectLinkUrlBuilder
  }
): Promise<boolean> {
  const hasRemoteImages = await rewriteImages(
    document,
    remoteImages,
    buildRemoteImageUrl,
    buildInlineImageUrl
  )
  await rewriteLinks(document, buildRedirectLinkUrl)

  return hasRemoteImages
}

async function rewriteImages(
  document: SanitizerDocument,
  remoteImages: RemoteImageMode,
  buildRemoteImageUrl: RemoteImageUrlBuilder,
  buildInlineImageUrl: InlineImageUrlBuilder
): Promise<boolean> {
  let hasRemoteImages = false
  const proxiedUrls = new Map<string, string>()
  const inlineUrls = new Map<string, string | null>()

  for (const image of document.querySelectorAll("img")) {
    const source = image.getAttribute("src")

    if (!source || !isRemoteUrl(source)) {
      const contentId = source ? inlineImageContentId(source) : null
      let inlineUrl = contentId === null ? null : inlineUrls.get(contentId)

      if (
        contentId !== null &&
        inlineUrl === undefined &&
        inlineUrls.size < MAX_INLINE_IMAGES
      ) {
        inlineUrl = await buildInlineImageUrl(contentId)
        inlineUrls.set(contentId, inlineUrl)
      }

      // Every other non-remote src is blanked. Schemeless srcs (including
      // the empty string) resolve against the body route itself, so a
      // message could fan out authenticated same-origin requests on every
      // open. The frame CSP's img-src excludes data:, so data: URIs could
      // not load anyway.
      if (source !== null) {
        image.setAttribute("src", inlineUrl ?? "about:blank")
      }

      continue
    }

    hasRemoteImages = true
    const absoluteSource = absolutizeRemoteUrl(source)

    image.setAttribute("data-original-src", absoluteSource)
    let proxiedUrl = proxiedUrls.get(absoluteSource)

    if (
      remoteImages === "proxied" &&
      proxiedUrl === undefined &&
      proxiedUrls.size < MAX_PROXIED_REMOTE_IMAGES
    ) {
      proxiedUrl = await buildRemoteImageUrl(absoluteSource)
      proxiedUrls.set(absoluteSource, proxiedUrl)
    }

    image.setAttribute("src", proxiedUrl ?? "about:blank")
  }

  return hasRemoteImages
}

/**
 * The Content-ID a `cid:` URL names (RFC 2392), or null for any other src.
 * The URL form percent-encodes the Content-ID and drops its angle brackets;
 * a sender that kept the brackets still names the same attachment.
 */
function inlineImageContentId(source: string): string | null {
  const match = /^cid:(.+)$/is.exec(stripUrlControlCharacters(source))

  if (!match?.[1]) {
    return null
  }

  let contentId = match[1]

  try {
    contentId = decodeURIComponent(contentId)
  } catch {
    // A stray "%" is not an escape: keep the Content-ID as written.
  }

  return contentId.replace(/^<(.+)>$/s, "$1")
}

async function rewriteLinks(
  document: SanitizerDocument,
  buildRedirectLinkUrl: RedirectLinkUrlBuilder
): Promise<void> {
  let rewrittenRemoteLinks = 0

  for (const anchor of document.querySelectorAll("a")) {
    const href = anchor.getAttribute("href")

    if (href && isRemoteUrl(href)) {
      // Everything navigable to a remote authority — including scheme-relative
      // `//host/...` URLs, which the browser resolves to https — goes through
      // the interstitial.
      if (rewrittenRemoteLinks >= MAX_REWRITTEN_REMOTE_LINKS) {
        anchor.removeAttribute("href")
      } else {
        anchor.setAttribute(
          "href",
          await buildRedirectLinkUrl({
            url: absolutizeRemoteUrl(href),
            displayedText: displayedLinkLabel(anchor),
          })
        )
        rewrittenRemoteLinks += 1
      }
    } else if (href !== null && !isAllowedDirectLink(href)) {
      // Only the explicitly non-web mail and telephone schemes may navigate
      // directly. Relative references could re-enter this route, while other
      // external schemes such as ftp: would bypass the signed interstitial.
      // That includes an empty href (DOMPurify trims whitespace-only ones to
      // empty), which resolves to the body document itself.
      anchor.removeAttribute("href")
    }

    // Sandboxed frames cannot navigate the top-level page; links must open
    // as popups that escape the sandbox into a normal browsing context.
    anchor.setAttribute("target", "_blank")
    anchor.setAttribute("rel", "noopener noreferrer")
  }
}

/**
 * The link text shown on the confirmation page: the anchor's textContent
 * plus its image alt text, which an image-only anchor renders while remote
 * images are blocked. textContent includes CSS-hidden text, so this is not
 * the label the browser displays, and nothing decides on it.
 */
function displayedLinkLabel(anchor: SanitizerElement): string {
  const parts = [anchor.textContent ?? ""]

  for (const image of anchor.querySelectorAll("img")) {
    parts.push(image.getAttribute("alt") ?? "")
  }

  return parts.filter((part) => part.trim().length > 0).join(" ")
}

function isAllowedDirectLink(href: string): boolean {
  return /^(?:mailto|tel):/i.test(stripUrlControlCharacters(href))
}

function absolutizeRemoteUrl(url: string): string {
  // Strip the same characters a browser's URL parser would, so the URL we
  // rewrite (and sign) is the one the browser would have navigated.
  const trimmed = stripUrlControlCharacters(url)

  if (trimmed.startsWith("//")) {
    return `https:${trimmed}`
  }

  // Slashless `http:host/path` is still an absolute remote URL to a spec
  // URL parser; normalize to the canonical `http://host/path` form so
  // policy checks and signatures see what the browser would fetch.
  if (/^https?:(?!\/\/)/i.test(trimmed)) {
    try {
      return new URL(trimmed).href
    } catch {
      return trimmed
    }
  }

  return trimmed
}

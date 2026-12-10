/**
 * Which URLs a message body may reach: how a URL is normalized the way a
 * browser's parser would, which link destinations a link confirmation may
 * offer, and which image hosts are blocked.
 */

/** Bound on the link text a link token carries to the link confirmation. */
const MAX_LINK_TEXT_CHARS = 200

// Anything the browser can resolve to a remote authority: full http(s)
// URLs, scheme-relative `//host` URLs, and slashless `http:host/path`
// forms, which a spec URL parser still treats as absolute remote URLs.
const REMOTE_URL_PATTERN = /^(?:https?:|\/\/)/i

/**
 * Removes the characters a WHATWG URL parser strips before parsing:
 * leading/trailing C0 controls and spaces, plus every internal tab and
 * newline. Policy decisions must see the same URL the browser would
 * navigate, or a control-prefixed href bypasses the remote-URL checks.
 */
export function stripUrlControlCharacters(value: string): string {
  return (
    value
      // biome-ignore lint/suspicious/noControlCharactersInRegex: stripping controls is the point
      .replace(/^[\u0000-\u0020]+/, "")
      // biome-ignore lint/suspicious/noControlCharactersInRegex: stripping controls is the point
      .replace(/[\u0000-\u0020]+$/, "")
      // biome-ignore lint/suspicious/noControlCharactersInRegex: stripping controls is the point
      .replace(/[\u0009\u000a\u000d]/g, "")
  )
}

export function isRemoteUrl(value: string): boolean {
  return REMOTE_URL_PATTERN.test(stripUrlControlCharacters(value))
}

/**
 * Normalizes the link text a link token carries, plainly truncated: the
 * link confirmation only shows it, and no decision reads it.
 */
export function boundLinkText(linkText: string): string {
  const sliced = linkText
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_LINK_TEXT_CHARS)

  // slice() cuts by UTF-16 code unit, so the bound can fall between the two
  // halves of a surrogate pair. Drop the dangling half, which no display can
  // render.
  return /[\uD800-\uDBFF]$/.test(sliced) ? sliced.slice(0, -1) : sliced
}

/**
 * Normalizes a domain list, given comma-separated (for example from an
 * environment variable) or as entries, such as the image host blocklist.
 */
export function parseDomainList(
  value: string | Iterable<string> = []
): ReadonlySet<string> {
  const entries = typeof value === "string" ? value.split(",") : [...value]

  return new Set(
    entries
      .map((domain) => canonicalDomain(domain.trim().replace(/^\*?\.?/, "")))
      .filter((domain) => domain.length > 0)
  )
}

// The form `URL.hostname` gives a host, so a listed domain matches the URLs it
// names: lowercase, IDNA (punycode) and without trailing dots.
function canonicalDomain(domain: string): string {
  let host = domain.toLowerCase()
  try {
    host = new URL(`http://${domain}`).hostname
  } catch {
    // Not a valid host: keep it lowercased; it can match nothing anyway.
  }
  return host.replace(/\.+$/, "")
}

/**
 * Whether a host is a listed domain or any-depth subdomain of one. The host is
 * lowercased and trailing dots stripped first: DNS and browsers treat
 * `example.com.` as `example.com`, so a trailing dot must not bypass the list.
 */
export function isBlockedHost(
  host: string,
  domains: ReadonlySet<string>
): boolean {
  const canonical = host.toLowerCase().replace(/\.+$/, "")

  for (const domain of domains) {
    if (canonical === domain || canonical.endsWith(`.${domain}`)) {
      return true
    }
  }

  return false
}

/**
 * The destination a link confirmation may offer, or null. Only http(s)
 * destinations are navigable, and every one is confirmed first. Nothing about
 * the link text is consulted: hidden spans and CSS make the visible label
 * unknowable on the server, so no reading of it may skip the confirmation.
 */
export function evaluateDestination(target: string): URL | null {
  let destination: URL

  try {
    destination = new URL(target)
  } catch {
    return null
  }

  return destination.protocol === "http:" || destination.protocol === "https:"
    ? destination
    : null
}

/**
 * Which URLs a message body may reach: which references name a remote host,
 * which link destinations a link confirmation may offer, and which image hosts
 * are blocked. Every URL is read by the platform's own parser, so no decision
 * sees a different URL than the browser would.
 */

/** Bound on the link text a link token carries to the link confirmation. */
const MAX_LINK_TEXT_CHARS = 200

/** Stands for the page a relative reference resolves against. */
const PAGE = new URL("https://page.invalid")

/** Parses an absolute URL as a browser would, or a reference against `base`. */
export function parseUrl(value: string, base?: URL): URL | null {
  try {
    return new URL(value, base)
  } catch {
    return null
  }
}

/**
 * The http(s) URL a reference reaches on a host it names itself, in the
 * parser's canonical form, or null: a relative reference stays on the app's own origin, and any other scheme is
 * not the web. A slashless `http:host` counts as naming its host. A browser
 * would read it as relative on a page with the same scheme, but the sender
 * meant a remote page, and the link confirmation shows which.
 */
export function remoteUrl(reference: string): string | null {
  const url = parseUrl(reference) ?? parseUrl(reference, PAGE)

  return url !== null && isWebUrl(url) && url.origin !== PAGE.origin
    ? url.href
    : null
}

function isWebUrl({ protocol }: URL): boolean {
  return protocol === "http:" || protocol === "https:"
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
  // An invalid host is kept lowercased; it can match nothing anyway.
  const host = parseUrl(`http://${domain}`)?.hostname ?? domain.toLowerCase()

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
  const destination = parseUrl(target)

  return destination !== null && isWebUrl(destination) ? destination : null
}

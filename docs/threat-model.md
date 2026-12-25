# Threat model

`safe-email-html` assumes the **sender controls every byte of the email body**
and wants one of three things from the person reading it:

1. **Run code** in the reader's session: steal cookies or tokens, act as them.
2. **Learn about them**: confirm the address is read, learn their IP, track
   when and where they open the message.
3. **Trick them**: make a link look like it goes somewhere it doesn't, or get
   them to type credentials into a fake form.

It defends with three independent layers, so a gap in one is caught by the
next. Two of those layers live in your app, and the library gives you the
pieces to build them.

| Layer | What it does | Provided by |
|---|---|---|
| 1. Sanitize | Allowlist DOM filtering, then rewriting of every image, link and inline style | `safeEmail.render` |
| 2. Mediate | Link confirmation and image proxy behind opaque tokens, so no remote request leaves without passing your server | `safeEmail.openLink`, `safeEmail.openImage` + your endpoints |
| 3. Contain | Sandboxed iframe plus a strict CSP on the rendered document | `safeEmail.frameHeaders` + your frame |

## Layer 1: sanitize

**Allowlist, not blocklist.** DOMPurify runs with an explicit list of ~60
tags and ~25 attributes that legitimate email markup uses. Scripts, event
handlers, `javascript:` URIs, `<iframe>`, `<object>`, `<embed>`, `<base>`,
forms and inputs, SVG and MathML never survive. Disallowed containers are
dropped **with their content** (`KEEP_CONTENT: false`), so a phishing form
doesn't leak through as bare text.

**`<style>` blocks are dropped; inline styles are filtered.** Selectors and
`::before { content: "…" }` are far harder to filter than inline `style=""`
declarations, and inline styles are how senders style email for client
compatibility anyway. Each inline declaration is checked against an
allowlist of presentational properties:

- **Allowed:** colors, backgrounds, fonts, borders, margins, padding, sizing,
  table layout, and `display`/`opacity`/`visibility`, which the
  hidden-preheader idiom depends on.
- **Rejected by property:** `position`, `transform`, `z-index`, `inset`,
  `float` and anything else off the list.
- **Rejected by value:** `url()`, `image-set()`, `cross-fade()`,
  `expression()`, and CSS comments and backslash escapes, which could smuggle
  the others past the check. Control characters are ignored when matching, so
  a name split by a tab or newline is still rejected.

The filter does not try to stop sender CSS from making a link look like
something else. Hidden text, negative margins, `letter-spacing` and
`line-height` can all make the visible label differ from the anchor's text,
and no server-side filter can know what the browser will paint. That is why
every link is confirmed (Layer 2) instead of judged by its label.

**Images are blanked by default.** Remote `src` values become `about:blank`,
with the original kept in `data-original-src`, so opening a message makes no
network request. Schemeless sources are blanked too, because they resolve
against your own body route and would fire authenticated same-origin
requests. `data:` images are blanked too, and the frame CSP would refuse
them anyway. When the reader opts in, remote images go through your image
proxy instead, including images inside links: every link is confirmed, so an
image's pixels can't decide where a click goes.

**Attached images load only through your route.** A `cid:` source names an
image sent inside the message. It is blanked unless you pass
`buildInlineImageUrl`, which maps the Content-ID to a URL you serve. These
load while remote images are blocked: the bytes arrived with the message, so
serving them tells the sender nothing about the reader. The Content-ID is
sender-controlled text, so the library passes it to your hook and never
writes it into the body.

**Every remote link goes through the confirmation page.** That includes
scheme-relative `//host` and slashless `http:host` forms. The platform's own
URL parser reads each `href` and `src`, so control characters, tabs and
backslashes mean what they mean to a browser, and the token carries the parsed
URL. The library doesn't know your page's address, so it settles two cases by
rule: `//host` becomes `https:`, and `http:host` names a host, although a
browser would read it as a relative path on a page with the same scheme. Links
that are relative or don't parse lose their `href`: a relative one would
re-enter your body route with attacker-chosen query parameters.
Only `mailto:` and `tel:` navigate directly.
Every link gets `target="_blank" rel="noopener noreferrer"`.

**Work is bounded.** Input is capped at 1M characters. At most 512 links
are minted per render, and the rest stay visible but inert, so one message
can't turn a render into unbounded crypto work. When images are on, at most
20 distinct images are minted; repeats reuse their URL and the rest stay
blank, which also bounds the upstream fetches one open can make your proxy
do. At most 50 distinct attached images are minted, in either mode.

## Layer 2: mediate

**Each mediated URL carries one opaque token.** The token is a JSON payload
(kind, message ID, target, and the link text or the reader and expiry) plus
an HMAC-SHA256 over it, keyed through HKDF from your secret. `openLink` and
`openImage` take the whole request URL and return the claims only when the
MAC holds and the kind matches, so your endpoints can't be used as an open
redirector or an authenticated fetcher with a caller-chosen URL, and no route
can check one field and act on another. The payload is signed, not
encrypted: it holds nothing the reader can't already see.

**The link text travels inside the link token.** The link confirmation shows
it, so it can't be stripped or swapped. It is capped at 200 characters.

**`openLink` decides what a click does:**

- `refused`: a token this instance didn't mint, or a destination that
  doesn't parse or isn't `http(s)`.
- `confirm`: everything else. Show a page headed by
  `decision.destination.host` and let the reader continue or go back.

Nothing about the label is consulted. Earlier versions let a link through
without confirmation when its label didn't name a different host, but the
server can't know what the browser shows: a hidden span turns a visible
`bank.com` into the text `bank.com.evil.example`, which matches a link to
`bank.com.evil.example`. The host scan was also quadratic in the label's
length. Both are gone. The page can still show the link text, as
information, never as what the reader saw: it includes CSS-hidden parts.

The URL parser lowercases and IDNA-encodes the host, so a Cyrillic
`раураl.com` is shown as `xn--l-7sba6dbr.com`, and userinfo
(`bank.com@evil.example`) doesn't appear in `host` at all.

**Image URLs need their own authorization.** The frame's sandbox gives it an
opaque origin, so the browser treats its image requests as cross-site and
withholds a `SameSite=Lax` session cookie. A proxy that authorizes by session
returns 401 for every image. Don't fix it with `SameSite=None` or
`allow-same-origin`, which weaken your whole app. Each minted image URL is an
image grant instead: it names the reader `render` was called for and an
expiry, `openImage` refuses it once expired, and your route then checks that
this reader may read the message. The expiry is rounded to a window
(`images.grantWindowSeconds`, 15 minutes by default), which keeps a
message's image URLs stable, and cacheable, within it. A leaked URL loads
that one image as that reader until it lapses.

## Layer 3: contain

`safeEmail.frameHeaders` carries the policy for the document you serve
inside the iframe:

```
default-src 'none'; img-src 'self'; style-src 'unsafe-inline';
connect-src 'none'; script-src 'none'; form-action 'none';
base-uri 'none'; frame-ancestors 'self';
sandbox allow-popups allow-popups-to-escape-sandbox
```

There are no scripts, and the only subresource the frame can fetch is a
same-origin image. `img-src` deliberately excludes `data:`, so an image Layer 1
misses can't load without passing your server. Serve the frame with
`sandbox="allow-popups allow-popups-to-escape-sandbox"` (no `allow-scripts`, no
`allow-same-origin`). The CSP's `sandbox` directive carries the same flags, so
the body is sandboxed even when it is loaded outside the frame. Inside the
frame the two combine, and the stricter of them wins for each flag.

Together they block scripts, `javascript:` URLs, form submission,
`<meta http-equiv="refresh">`, `<base href>`, nested frames and objects, and
every subresource fetch except same-origin images. They don't contain
everything. If the browser parses the body into a link Layer 1 never rewrote:

- With `target="_blank"`, a click opens the raw destination in a normal tab,
  with no confirmation page.
- Without a target, a click navigates the frame itself. The new page keeps the
  sandbox but loads remote content under its own server's CSP. The frame's CSP
  can't stop this; only a `frame-src` policy on your app page can.

Some other markup works without any link:

- `<link rel="preconnect">` and `<link rel="dns-prefetch">` contact any host
  without a click, which reveals the reader's IP or open time. No CSP directive
  covers them.
- `img-src 'self'` admits every path on your origin, not only the image proxy.
- If the body route is opened as a top-level page, the CSP's `sandbox`
  directive still gives it an opaque origin and the same flags as the frame.
  Browsers ignore that directive in a `Content-Security-Policy-Report-Only`
  header, so the report-only policy leaves it out; serve the
  enforced policy as well.

[What the message frame's sandbox and CSP contain](research/frame-sandbox-csp.md#gaps-in-layer-3)
lists all eight gaps, with spec and browser-source citations.

## What your app still has to do

The library makes no requests and keeps no state, and it can't enforce what
happens around it:

- **Serve the sanitized HTML only inside the sandboxed iframe, with the CSP
  header.** Don't inject it into your app's DOM.
- **Open every token first.** Each endpoint calls `openLink` or
  `openImage` before doing anything else, and acts only on the decision.
- **Authorize the reader** in every endpoint. A valid token proves the
  library minted the URL, not that this user may read this message. For the
  image routes, authorize the reader the image grant names, since the
  frame's requests carry no session cookie.
- **Confirm every link** on your redirect page, headed by the destination's
  host, and HTML-escape everything you put on it.
- **Harden the image proxy:**
  - Fetch without cookies, and never forward the reader's IP or headers.
  - Follow redirects manually and check every hop against your domain
    blocklist and private, loopback and link-local addresses, so the proxy
    can't be pointed at your internal network.
  - Serve only PNG, JPEG, GIF and WebP, identified by their leading bytes
    rather than the upstream `Content-Type`. Never serve SVG.
  - Cap the body size, put one deadline (say 10 seconds) over every redirect
    hop and the body read, and cancel every upstream body you discard.
  - Respond with `X-Content-Type-Options: nosniff` and
    `Content-Security-Policy: default-src 'none'`.
- **Harden the attached-image route** (`paths.inlineImage`): authorize from
  the image grant like the proxy, find the attachment by Content-ID within
  the message the token names only, and serve it under the same
  format and header rules as the proxy. A sender can label any file with a
  Content-ID, so the stored `Content-Type` proves nothing.
- **Serve attachments** with `Content-Disposition: attachment` and
  `nosniff`, and use `isExecutableAttachment` to require confirmation for
  executables (it checks both the MIME type and the extension, since senders
  mislabel executables as `application/octet-stream`).
- **Keep the secret secret.** Anyone who has it can mint arbitrary tokens.

## Known limitations

- **No `<style>` support.** Media queries and dark-mode variants are lost.
  Senders inline their visual design for client compatibility, so most mail
  renders as intended. Adding it safely would need a real CSS parser with
  selector and pseudo-element allowlists.
- **One extra click per external link.** That is the cost of not trusting
  the label.
- **No confusable-character detection.** IDNA encoding shows `раураl.com`
  as punycode on the confirmation page, but the library doesn't flag
  look-alike domains such as `paypa1.com` by themselves.
- **linkedom is not a spec HTML parser.** It is fast and needs no DOM, but it
  differs from browsers in places. The library compensates where it matters:
  it unwraps full documents itself, refuses to run if DOMPurify reports the
  environment as unsupported (DOMPurify would otherwise silently return the
  input unchanged), and restores the prototype accessors DOMPurify needs for
  its DOM-clobbering protection. Layer 3 exists because parser differentials
  are a real class of bug.

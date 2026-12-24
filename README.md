# safe-email-html

Render untrusted inbound email HTML without letting the sender run code, track
the reader, or disguise where a link goes.

```ts
import { createSafeEmail } from "safe-email-html"

const safeEmail = createSafeEmail({ secret: env.SAFE_EMAIL_SECRET })
const { html, hasRemoteImages } = await safeEmail.render({
  html: inboundBody,
  messageId: "msg_123",
  reader: session.userId,
})
```

Extracted from [Cogniar](https://cogni.ar)'s internal email workspace, where
it renders every inbound message on Cloudflare Workers. It needs no DOM, uses
only Web Crypto, and runs on Node.js 22+, Bun, Deno and Workers.

## What it does

An email body is HTML written by whoever sent it. Rendering it as-is lets the
sender run scripts in your app, learn when and where it was opened through
remote images, and phish with links whose text says `https://mybank.com` but
which point somewhere else. This library handles all three, in layers:

- **Sanitizes** with a strict DOMPurify allowlist. Scripts, event handlers,
  forms, iframes, SVG and `<style>` blocks are dropped, and inline styles are
  filtered down to presentational properties, so sender CSS can't load
  anything from a URL.
- **Blocks remote images** by default (no tracking pixels on open), with an
  opt-in mode that routes them through your image proxy. Images attached to
  the message (`cid:`) load from a route of yours.
- **Confirms every link on your server.** Each link points to a link
  confirmation headed by the real destination host. Every rewritten URL
  carries one opaque token that binds it to the message, the exact
  destination and the link text, so none of them can be swapped. The label never decides anything: hidden text and
  CSS make what the reader sees unknowable on the server.
- **Gives you a strict CSP** for the sandboxed iframe the body renders in, so
  anything that slips past sanitizing still can't run or phone home.

[docs/threat-model.md](docs/threat-model.md) explains each defense, why it
exists, what your app still has to do, and the known limitations.

## Install

```sh
npm install safe-email-html
```

## Usage

A full integration has three parts:

1. **A body route** that renders the message and serves it with
   `frameHeaders`.
2. **A link route** that opens the link token and shows a link confirmation
   headed by the destination host.
3. **A sandboxed iframe** in your UI that loads the body route.

[examples/fetch-handler.ts](examples/fetch-handler.ts) is a complete, tested
version using only the Fetch API. The core of it:

```ts
import { createSafeEmail } from "safe-email-html"

// Cheap and synchronous: build it per request if the secret arrives with env.
const safeEmail = createSafeEmail({ secret: env.SAFE_EMAIL_SECRET })

// 1. Body route: GET /messages/:id/body
const body = await safeEmail.render({
  html: message.html,
  messageId: message.id,
  reader: session.userId,
})

return new Response(`<!DOCTYPE html><meta charset="utf-8">${body.html}`, {
  headers: safeEmail.frameHeaders,
})

// 2. Link route: GET /api/redirect?t=…
const decision = await safeEmail.openLink(request.url)
// decision.kind is "confirm" (check the reader may read decision.messageId,
// then show a page headed by decision.destination.host with a link to
// continue) or "refused" (403). HTML-escape what you show.
```

```html
<!-- 3. In your UI. No allow-scripts, no allow-same-origin. -->
<iframe
  src="/messages/msg_123/body"
  sandbox="allow-popups allow-popups-to-escape-sandbox"
></iframe>
```

`render` returns the body fragment, so the frame document around it (title,
base styles) is yours. The frame CSP repeats the iframe's flags as a
`sandbox` directive, so the body is sandboxed even if it is opened outside
the iframe. Keep the iframe's flags as shown: the browser applies the stricter
of the two for each flag.

Always check that the reader may read the message, in every route. A valid
token only proves your server minted the URL.

Every mediated URL is `<path>?t=<token>`. The defaults are `/api/redirect`
for links, `/api/img-proxy` for remote images and `/api/inline-image` for
attached images; change them with `paths` in the config.

### Remote images

Images are blocked by default. The original URL is kept in
`data-original-src`, and `hasRemoteImages` tells you whether to offer a
"load images" button; `safeEmail.hasRemoteImages(html)` answers that without
rendering for a reader. To load them, pass `remoteImages: true` to `render`.
At most 20 distinct images are minted per render.

The sandboxed frame has an opaque origin, so its image requests carry no
`SameSite=Lax` session cookie. Each minted image URL is therefore an image grant
for the `reader` you rendered for, and expires between one and two
`images.grantWindowSeconds` (default 15 minutes) after the render. Your
image route calls `openImage(request.url)`: a `remote` decision names the
reader and the target, and you check that this reader may read the message
before fetching. Hosts in `images.blockedDomains` come back `refused`.

The fetch itself is yours: follow redirects manually and check every hop's
host against the same blocklist (`openImage` checks only the signed target),
refuse private addresses, serve only PNG, JPEG, GIF and WebP identified by their bytes, and
put a deadline on the fetch. [The threat model](docs/threat-model.md) has the
full list.

### Images attached to the message

A message can carry its own images and reference them as
`<img src="cid:<Content-ID>">`. `render` mints each one for the reader, at
most 50 distinct Content-IDs per render. These images load even while remote
images are blocked, because serving them makes no request to the sender.

The same `openImage` call returns an `inline` decision with the Content-ID,
percent-decoded and without angle brackets. Check that the reader may read
the message, then look the attachment up within that one message, serve only
PNG, JPEG, GIF and WebP identified by their bytes, and send
`X-Content-Type-Options: nosniff`. The route must be same-origin with the
body route, or the frame CSP's `img-src 'self'` blocks it.

### Attachments

`isExecutableAttachment({ contentType, filename })` flags files that deserve
a confirmation step before download. It checks both the MIME type and the
extension, because senders often label executables as
`application/octet-stream`.

## API

| Export | Purpose |
|---|---|
| `createSafeEmail(config)` | Build an instance from `{ secret, paths?, images?, cspReportUri? }`. |
| `safeEmail.render(input)` | Sanitize a body and mint its links and images for a reader. Returns `{ html, hasRemoteImages }`. |
| `safeEmail.openLink(url)` | `confirm` with the message, destination and link text, or `refused`. |
| `safeEmail.openImage(url, { now? })` | `remote` or `inline` with the message and reader, or `refused`. |
| `safeEmail.hasRemoteImages(html)` | Whether a body references remote images, without minting anything. |
| `safeEmail.frameHeaders` | CSP, report-only CSP when `cspReportUri` is set, and the other headers for the frame document. |
| `isExecutableAttachment(input)` | Whether an attachment needs a download confirmation. |

Every export has TSDoc comments with the reasoning behind its rules.

## Development

```sh
pnpm install
pnpm run typecheck
pnpm run lint
pnpm run test
pnpm run test:browser
pnpm run build
```

`test:browser` parses and loads rendered output in Chromium. It uses the
installed Chrome, or the Chromium at `BROWSER_PATH`.

Two suites look for bypasses. `test/vectors/corpus.ts` holds known vectors,
each run as a test with its name. The property tests render generated email,
200 inputs per property by default. Raise that for a long local run:

```sh
PROPERTY_RUNS=20000 pnpm run test
```

A failing property prints its seed, path and smallest counterexample. Pass
the seed and path to `fc.assert` to replay it, and add the counterexample to
the corpus once it is fixed. If it is a bypass, report it privately first
(see [Security](#security)).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). Copyright 2026 Cogniar.

/**
 * Generates email HTML that mixes allowlisted and forbidden markup, with
 * obfuscated URLs, entities and malformed nesting.
 */
import * as fc from "fast-check"

import { ALLOWED_ATTR, ALLOWED_TAGS } from "../../src/sanitize.js"

const FORBIDDEN_TAGS = (
  "script style iframe object embed form input button textarea select option " +
  "svg math mtext mglyph malignmark annotation-xml foreignObject desc title " +
  "noscript template base link meta video audio source picture noembed " +
  "noframes xmp plaintext listing frameset marquee details image x-custom " +
  "html head body"
).split(" ")

const FORBIDDEN_ATTRIBUTES = (
  "onclick onerror onload srcset background action formaction ping target rel " +
  "xlink:href srcdoc data-x aria-label is name http-equiv content"
).split(" ")

const URL_ATTRIBUTES = new Set(
  "href src srcset background action formaction ping xlink:href".split(" ")
)

/** Writes some characters of a value as entities, which a parser decodes. */
const withEntities = (value: string) =>
  fc
    .array(fc.constantFrom("raw", "raw", "decimal", "hex"), {
      minLength: value.length,
      maxLength: value.length,
    })
    .map((forms) =>
      [...value]
        .map((char, index) => {
          const code = char.charCodeAt(0)

          return forms[index] === "decimal"
            ? `&#${code};`
            : forms[index] === "hex"
              ? `&#x${code.toString(16)};`
              : char
        })
        .join("")
    )

const url = fc
  .tuple(
    fc.constantFrom("", " ", "\u0001", "\n"),
    fc.constantFrom(
      "https://",
      "http:",
      "//",
      "/",
      "",
      "javascript:",
      "java\tscript:",
      "vbscript:",
      "data:text/html,",
      "mailto:",
      "tel:",
      "cid:",
      "ftp://"
    ),
    fc.constantFrom("evil.example/x", "alert(1)", "a@b.example", "", "?q=1")
  )
  .map((parts) => parts.join(""))

const style = fc
  .array(
    fc.constantFrom(
      "color: red",
      "position: fixed",
      "background: url(//evil.example/x)",
      "background: u/**/rl(//evil.example/x)",
      "background: image-set('//evil.example/x' 1x)",
      "width: expression(alert(1))",
      "font-size: 0",
      "z-index: 9",
      "margin: -10px",
      "}",
      "color"
    ),
    { maxLength: 4 }
  )
  .map((declarations) => declarations.join(";"))

const text = fc.constantFrom(
  "text",
  "&lt;img src=x onerror=alert(1)&gt;",
  "<",
  ">",
  '"',
  "'",
  "\n",
  "\u00a0",
  "\u0000",
  "-->",
  "]]>"
)

const attribute = fc
  .constantFrom(...ALLOWED_ATTR, ...FORBIDDEN_ATTRIBUTES)
  .chain((name) =>
    fc
      .tuple(
        (URL_ATTRIBUTES.has(name)
          ? url
          : name === "style"
            ? style
            : fc.constantFrom("", "1", "x y", "</p>", "--><b>", "alert(1)")
        ).chain(withEntities),
        fc.constantFrom('"', "'", "")
      )
      .map(([value, quote]) => ` ${name}=${quote}${value}${quote}`)
  )

const tag = fc.oneof(
  fc.constantFrom(...ALLOWED_TAGS.filter((name) => name !== "#text")),
  fc.constantFrom(...FORBIDDEN_TAGS)
)

const token = fc.oneof(
  {
    weight: 4,
    arbitrary: fc
      .tuple(tag, fc.array(attribute, { maxLength: 3 }))
      .map(([name, attributes]) => `<${name}${attributes.join("")}>`),
  },
  { weight: 3, arbitrary: tag.map((name) => `</${name}>`) },
  { weight: 2, arbitrary: text },
  {
    weight: 1,
    arbitrary: fc.constantFrom(
      "<!--",
      "<!-->",
      "--!>",
      "<![CDATA[",
      "<!DOCTYPE html>",
      "<?xml ?>",
      "</",
      "<a"
    ),
  }
)

export const emailHtml = fc
  .array(token, { maxLength: 25 })
  .map((tokens) => tokens.join(""))

/** Generated inputs per property. Raise PROPERTY_RUNS for a long local run. */
export const PROPERTY_RUNS = Number(process.env.PROPERTY_RUNS ?? 200)

export const PROPERTY_TIMEOUT_MS = 5_000 + PROPERTY_RUNS * 50

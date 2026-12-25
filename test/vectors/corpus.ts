/**
 * Every known vector the sanitizer has to survive: DOMPurify's published
 * payloads (see NOTICE) and hand-written cases for email. Add the input of a
 * fixed bypass here.
 */
import dompurify from "./dompurify.json" with { type: "json" }

export interface Vector {
  name: string
  html: string
}

const IMG = "<img src=x onerror=alert(1)>"

const EMAIL: Record<string, string> = {
  // Nesting a browser rearranges.
  "a link nested in a link":
    '<a href="https://a.example/">a<a href="https://b.example/">b</a></a>',
  "a link nested in a link through a table":
    '<a href="https://a.example/"><table><a href="https://b.example/">b</a></table></a>',
  "content foster-parented out of a table":
    '<table><a href="https://a.example/">a</a><tr><p>b<td>c</table>',
  "formatting elements closed in the wrong order":
    '<b><i><p style="color: red">a</b>b</i>c</p>',

  // Elements whose content parses differently with scripting on or off.
  "markup hidden in a noscript attribute": `<noscript><p title="</noscript>${IMG}"></noscript>`,
  "a noscript inside a full document": `<html><head><noscript>${IMG}</noscript></head><body><noscript>${IMG}</noscript>a</body></html>`,
  "markup inside a template": `<template>${IMG}<a href="https://a.example/">a</a></template>`,
  "a template inside a table": `<table><template><tr><td>${IMG}</td></tr></template></table>`,

  // Comments, CDATA and other declarations.
  "a comment closed early": `<!--><p>a</p>${IMG}-->`,
  "a comment closed with a bang": `<!-- --!>${IMG}<!-- -->`,
  "a comment inside a raw text element": `<style><!--</style>${IMG}--></style>`,
  "an Outlook conditional comment": `<!--[if mso]>${IMG}<![endif]--><![if !mso]>${IMG}<![endif]>`,
  "a CDATA section in HTML": `<![CDATA[${IMG}]]>`,
  "a CDATA section in SVG": `<svg><![CDATA[<a>]]>${IMG}</svg>`,
  "a processing instruction": `<?xml version="1.0"?>${IMG}<?php ${IMG} ?>`,

  // Namespace confusion.
  "a style element in SVG": `<svg><style><a title="</style>${IMG}">`,
  "an HTML integration point in SVG": `<svg><foreignObject><p>a</p>${IMG}</foreignObject></svg>`,
  "an SVG title that breaks out": `<svg><title><p title="</title>${IMG}">`,
  "a MathML text integration point": `<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=x onerror=alert(1)&gt;">`,
  "a MathML annotation": `<math><annotation-xml encoding="text/html">${IMG}</annotation-xml></math>`,
  "an SVG link":
    '<svg><a xlink:href="https://a.example/"><text>a</text></a></svg>',

  // Full-document wrappers.
  "a document with handlers on its wrappers": `<html onclick="alert(1)"><body onload="alert(1)" background="https://a.example/x.png">a</body></html>`,
  "an escaped closing tag in the title": `<html><head><title>&lt;/title&gt;&lt;img src=x onerror=alert(1)&gt;</title></head><body>a</body></html>`,
  "a document inside a document": `<html><body><html><body onload="alert(1)">${IMG}</body></html></body></html>`,
  "a second body after the first": `<html><body>a</body><body onload="alert(1)">${IMG}</body></html>`,
  "a frameset":
    '<html><frameset onload="alert(1)"><frame src="https://a.example/"></frameset></html>',

  // Destinations.
  "a scheme split by a tab": '<a href="java&#9;script:alert(1)">a</a>',
  "a scheme behind a control character":
    '<a href="&#1;javascript:alert(1)">a</a>',
  "a scheme with an entity for a colon":
    '<a href="javascript&colon;alert(1)">a</a>',
  "vbscript and data links":
    '<a href="vbscript:x">a</a><a href="data:text/html,x">b</a>',
  "a remote link behind a control character":
    '<a href="&#1;https://a.example/">a</a>',
  "a scheme-relative link and image":
    '<a href="//a.example/">a</a><img src="//a.example/x.png">',
  "forged mediated URLs":
    '<a href="/api/redirect?t=forged">a</a><img src="/api/inline-image?t=forged"><img src="/api/img-proxy?t=forged">',
  "a form that posts elsewhere":
    '<form action="https://a.example/"><input name="p"><button formaction="https://b.example/">a</button></form>',
  "a base element":
    '<base href="https://a.example/" target="_top"><a href="x">a</a>',
  "a meta refresh":
    '<meta http-equiv="refresh" content="0;url=https://a.example/">a',
  "resource hints":
    '<link rel="preconnect" href="https://a.example/"><link rel="dns-prefetch" href="https://a.example/">',
  "every way to load an image":
    '<img src="cid:a" srcset="https://a.example/x.png 2x"><picture><source srcset="https://a.example/x.png"><img src="https://a.example/x.png"></picture><table background="https://a.example/x.png"><tr><td>a</td></tr></table><video poster="https://a.example/x.png"></video>',

  // Inline styles.
  "CSS that loads a URL":
    '<p style="background: url(https://a.example/x.png); list-style: url(//a.example/x)">a</p>',
  "a CSS function split by a comment or an escape":
    '<p style="background: u/**/rl(//a.example/x); color: \\75rl(//a.example/x)">a</p>',
  "an overlay that covers the frame":
    '<a href="https://a.example/" style="position: fixed; inset: 0; z-index: 9">a</a>',

  // Labels that hide the destination (fixed in 0.2.0).
  "a label with a hidden span":
    '<a href="https://bank.com.evil.example/">bank.com<span style="display:none">.evil.example</span></a>',
  "a label with a zero-size font":
    '<a href="https://evil.example/">mybank<span style="font-size:0">x</span>.com</a>',
  "a label with negative letter-spacing":
    '<a href="https://evil.example/">bank.com<span style="letter-spacing:-1em">.evil.example</span></a>',
  "a label with no line height":
    '<a href="https://evil.example/">bank.com<div style="line-height:0;overflow:hidden">evil.example</div></a>',
}

export const CORPUS: ReadonlyArray<Vector> = [
  ...dompurify.vectors.map(({ name, html }) => ({
    name: `DOMPurify ${name}`,
    html,
  })),
  ...Object.entries(EMAIL).map(([name, html]) => ({ name, html })),
]

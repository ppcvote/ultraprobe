export const ownerStyle = `
* { box-sizing: border-box }
body {
  margin: 0; background: #edf2f4; color: #172f43;
  font: 17px/1.6 system-ui, "PingFang TC", "Microsoft JhengHei", sans-serif;
  overflow-wrap: anywhere;
}
main { max-width: 56rem; margin: 2rem auto }
section { padding: clamp(1.2rem, 5vw, 3.4rem); background: white; margin-bottom: 1.5rem }
header, .brand, .meta { display: flex; align-items: center; gap: .75rem }
header { justify-content: space-between; padding-bottom: 1rem; border-bottom: 3px solid #096860 }
.brand { min-width: 0; font-weight: 700; font-size: 1.2em }
.brand span { min-width: 0 }
img { width: auto; max-width: 6rem; max-height: 3rem; object-fit: contain }
time, .number, .meta { color: #08645e; font-weight: 650; font-variant-numeric: tabular-nums }
time { flex-shrink: 0 }
h1, h2, h3, p { margin: 0 }
h1, h2, h3 { line-height: 1.35 }
h1 { font-size: 1em; margin: 1.65rem 0 .6rem; color: #43586a; letter-spacing: .05em }
.lead { font-size: clamp(1.45rem, 4vw, 2.05rem); font-weight: 700; line-height: 1.4; text-wrap: pretty }
.change { margin-top: 1rem; padding: .65rem 1rem; background: #edf7f5; border-left: 4px solid #096860 }
h2 { margin: 1.8rem 0 .8rem; font-size: 1.3em }
ol { list-style: none; padding: 0; margin: 0 }
li { display: grid; grid-template-columns: 2.5rem 1fr; padding: 1rem 0; border-top: 1px solid #bdcdd4 }
.number { font-size: 1.2em }
h3 { font-size: 1.12em }
li p { margin: .35rem 0 }
.meta { flex-wrap: wrap; gap: .2rem 1.5rem; font-size: .95em }
.small, footer { font-size: .94em; color: #43586a }
footer { margin-top: 1.6rem; padding-top: 1rem; border-top: 1px solid #bdcdd4 }
.appendix h2 { margin-top: 0 }
.appendix p { margin: .45rem 0 }
.appendix h3 { margin: 1.25rem 0 .6rem }
article { border-top: 1px solid #bdcdd4; padding: .75rem 0 }
article strong { display: block }
code { font-size: .95em; color: #43586a }
@media screen and (max-width: 600px) {
  main { margin: 0 }
  header, .meta { align-items: flex-start; flex-direction: column }
  .brand { max-width: 100% }
  li { grid-template-columns: 2rem minmax(0, 1fr) }
  .meta { margin-top: .6rem }
}
@page { size: A4; margin: 15mm }
@media print {
  body { background: white; font-size: 11.5pt; line-height: 1.4 }
  main, section { margin: 0; padding: 0; max-width: none }
  header { padding-bottom: 8pt }
  img { max-height: 24pt }
  h1, h2 { margin: 12pt 0 6pt }
  .lead { font-size: 17pt }
  .change, footer { margin-top: 9pt; padding: 6pt 0 6pt 9pt }
  li { padding: 8pt 0 }
  li p { margin: 3pt 0 }
  .appendix { break-before: page; page-break-before: always }
  li, article, footer { break-inside: avoid; page-break-inside: avoid }
  h2, h3 { break-after: avoid }
}
`

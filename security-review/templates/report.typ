#import "@preview/codly:2.0.0" as codly
#import "data.typ": meta, findings, sections, roadmap-groups, glossary, issue-id-pattern, summary-note

#let severities = ("Critical", "High", "Medium", "Low", "Informational")
#let sev-color = (
  Critical: rgb("#9c1b3a"),
  High: rgb("#b4400f"),
  Medium: rgb("#96600a"),
  Low: rgb("#2450b8"),
  Informational: rgb("#5f636b"),
)
#let ink = rgb("#17191e")
#let status-color = (Reproduced: rgb("#0f6e68"), Refuted: rgb("#5a5f6b"), Unverified: rgb("#5a5f6b"))
#let muted = rgb("#5a5f6b")
#let faint = rgb("#8a8f99")
#let rule = rgb("#dcddd9")
#let soft = rgb("#f5f5f3")
#let navy = rgb("#13233a")
#let accent = rgb("#0f6e68")
#let sans = ("Instrument Sans",)
#let mono = ("JetBrains Mono",)
#let body-size = 9.6pt

#let sev-rank(s) = 5 - severities.position(x => x == s)
#let fmt-cvss(x) = { let s = str(calc.round(x, digits: 1)); if s.contains(".") { s } else { s + ".0" } }
#let fmt-date(iso) = {
  let p = iso.split("-").map(int)
  datetime(year: p.at(0), month: p.at(1), day: p.at(2)).display("[day padding:none] [month repr:long] [year]")
}
#let dep-short = (:)
#for d in meta.at("deployments", default: ()) { dep-short.insert(d.key, d.short) }
#let dep-legend = meta.at("deployments", default: ()).filter(d => d.at("label", default: none) != none and d.short != d.label)
#let deps-text(f) = if f.deployments.len() > 0 { f.deployments.map(d => dep-short.at(d, default: d)).join(", ") } else { "None today" }
#let bands-text(f) = if f.scores.len() > 0 { f.scores.map(sc => sc.short + " " + sc.band).join(", ") } else { deps-text(f) }
#let status-text(st, base: ink) = text(fill: status-color.at(st, default: base), weight: if st == "Reproduced" { "semibold" } else { "regular" }, st)
#let short-vector(v) = v.replace("CVSS:3.1/", "")
#let sorted-findings = findings.sorted(key: f => (-sev-rank(f.severity), f.id))
#let count(s) = findings.filter(f => f.severity == s).len()

#let horizontalrule = line(length: 100%, stroke: 0.5pt + rule)
#let sev-mark(s, size: body-size) = box(baseline: 0.1em, {
  box(width: 0.62em, height: 0.62em, fill: sev-color.at(s), radius: 0.5pt)
  h(0.4em)
  text(size: size, weight: "semibold", fill: sev-color.at(s), s)
})

#set document(title: meta.title)
#let locale = meta.at("locale", default: "en").split("-")
#set text(font: sans, size: body-size, fill: ink, lang: lower(locale.at(0)), region: if locale.len() > 1 { lower(locale.at(1)) } else { none }, hyphenate: false)
#set par(leading: 0.64em, spacing: 1.25em, justify: false)
#set list(indent: 0.2em, body-indent: 0.55em, spacing: 0.9em, marker: text(fill: faint, sym.bullet))
#set enum(indent: 0.2em, body-indent: 0.55em, spacing: 0.9em)
#show raw: set text(font: mono, size: 1em)
#let plain-code(it) = block(width: 100%, fill: soft, stroke: 0.5pt + rule, radius: 3pt, inset: (x: 10pt, y: 8pt), above: 1em, below: 1.1em, text(size: 8.2pt, it))
#show link: set text(fill: accent)
#show: body => if issue-id-pattern == none { body } else {
  show regex(issue-id-pattern): it => link(label("issue-" + it.text), it)
  body
}
#set table(stroke: none, inset: (left: 0pt, right: 10pt, y: 5pt))
#show table: set par(leading: 0.5em)
#show table: set text(size: 8.8pt)
#show table.cell.where(y: 0): set text(weight: "semibold", fill: muted, size: 8.3pt)
#show figure.where(kind: table): it => { set align(left); set block(breakable: true); it.body }
#show raw.where(block: true): plain-code
#show: codly.theme("clean")
#show: codly.set_(padding: 7pt, radius: 3pt)
#show: codly.line-set_(fill: soft, stroke: 0.5pt + rule)
#show: codly.header-set_(fill: none)

#set heading(numbering: none)
#show heading: set text(weight: "semibold")
#show heading.where(level: 1): it => {
  pagebreak(weak: true)
  block(above: 0pt, below: 1.6em, {
    box(width: 22pt, height: 2.5pt, fill: accent)
    v(8pt)
    text(size: 17pt, it)
  })
}
#show heading.where(level: 2): it => block(above: 2.1em, below: 1.2em, text(size: 12pt, it))
#show heading.where(level: 3): it => block(above: 1.8em, below: 1em, text(size: 10.6pt, it))
#show heading.where(level: 4): it => block(above: 1.6em, below: 0.9em, text(size: body-size, fill: accent, it))

#set page(
  paper: "a4",
  margin: (left: 1.8cm, right: 1.8cm, top: 2.3cm, bottom: 2.3cm),
  header: context {
    if counter(page).get().first() > 1 {
      set text(size: 7.8pt, fill: faint)
      grid(columns: (1fr, auto), meta.title, meta.organisation)
      v(-4pt)
      line(length: 100%, stroke: 0.4pt + rule)
    }
  },
  footer: context {
    if counter(page).get().first() > 1 {
      set text(size: 7.8pt, fill: faint)
      grid(columns: (1fr, auto), fmt-date(meta.date), counter(page).display())
    }
  },
)

#let stat-strip(width: 100%) = {
  let cell(s) = {
    block(width: 100%, inset: (top: 9pt, bottom: 8pt, left: 10pt), stroke: (top: 2.5pt + sev-color.at(s), left: 0.5pt + rule), {
      text(size: 19pt, weight: "semibold", str(count(s)))
      linebreak()
      text(size: 8pt, fill: muted, s)
    })
  }
  block(width: width, stroke: (bottom: 0.5pt + rule),
    grid(columns: (1.25fr,) + (1fr,) * 5,
      block(width: 100%, inset: (top: 9pt, bottom: 8pt), stroke: (top: 2.5pt + ink), {
        text(size: 8pt, fill: muted)[Overall risk]
        linebreak()
        text(size: 15pt, weight: "semibold", fill: sev-color.at(meta.overallRisk, default: ink), meta.overallRisk)
      }),
      ..severities.map(cell),
    ))
}

#let summary-table() = {
  block(below: if dep-legend.len() > 0 { 0.6em } else { 1.1em }, text(size: 8.6pt, fill: muted)[#summary-note A dash in the Base column means the issue has no vector.])
  if dep-legend.len() > 0 {
    block(below: 1.1em, text(size: 8.6pt, fill: muted)[Deployments: #dep-legend.map(d => [#text(fill: ink, d.short): #d.label]).join("; ").])
  }
  table(
    columns: (auto, 1fr, auto, auto, auto, auto),
    align: (left, left, left, right, right, left),
    table.header([ID], [Issue], [Severity], [CVSS], [Base], [Status]),
    table.hline(stroke: 0.6pt + ink),
    ..sorted-findings.map(f => (
      text(font: mono, size: 8pt, fill: muted, f.id),
      [#f.title \ #text(size: 7.8pt, fill: muted, bands-text(f) + " · " + f.component)],
      sev-mark(f.severity, size: 8.3pt),
      fmt-cvss(f.cvss),
      text(fill: muted, if f.vector != "" { fmt-cvss(f.baseCvss) } else { "–" }),
      status-text(f.status),
      table.hline(stroke: 0.4pt + rule),
    )).flatten(),
  )
}

#let facts(f) = {
  let kv(k, v) = {
    text(size: 7.8pt, fill: muted, k)
    linebreak()
    text(size: 8.6pt, v)
  }
  let c = sev-color.at(f.severity)
  let group = roadmap-groups.find(g => g.id == f.roadmap)
  let road = if group == none { [None] } else if f.effort != none and f.effort != "" [#group.title, effort #f.effort] else [#group.title]
  block(width: 100%, stroke: 0.5pt + rule, above: 0.9em, below: 1.3em, breakable: false,
    grid(columns: (3.6cm, 1fr),
      block(width: 100%, height: auto, fill: c.lighten(92%), inset: (x: 12pt, y: 11pt), stroke: (left: 3pt + c, right: 0.5pt + rule), {
        text(size: 10pt, weight: "semibold", fill: c, f.severity)
        v(4pt)
        text(size: 21pt, weight: "semibold", fmt-cvss(f.cvss))
        linebreak()
        text(size: 7.6pt, fill: muted, if f.vector != "" [Highest CVSS 3.1 Environmental score] else [Not scored])
      }),
      block(width: 100%, inset: (x: 12pt, y: 11pt),
        grid(columns: (1fr, 1fr, 1fr), column-gutter: 12pt, row-gutter: 10pt,
          kv("Status", [#status-text(f.status)#if f.originalSeverity != none and f.originalSeverity != f.severity [ (was #f.originalSeverity)]]),
          kv("CWE", if f.cwe.len() > 0 { f.cwe.map(x => link("https://cwe.mitre.org/data/definitions/" + str(x.id) + ".html", "CWE-" + str(x.id))).join(", ") } else [None]),
          kv("Component", f.component),
          kv("Roadmap", road),
          kv("Base score", if f.vector != "" [#fmt-cvss(f.baseCvss) #text(fill: muted)[(CVSS 3.1 Base)]] else [Not scored]),
          kv("Base vector", if f.vector != "" { text(font: mono, size: 7.4pt, short-vector(f.vector)) } else [Not applicable]),
        )),
      grid.cell(colspan: 2, block(width: 100%, inset: (x: 12pt, y: 10pt), stroke: (top: 0.5pt + rule), {
        if f.scores.len() == 0 {
          kv("Deployments", deps-text(f))
        } else {
          text(size: 7.8pt, fill: muted)[Per deployment: CVSS 3.1 Environmental score, from the Base vector, the deployment's security requirements and its modified metrics]
          v(2pt)
          table(
            columns: (auto, auto, auto, 1fr),
            inset: (left: 0pt, right: 10pt, y: 4pt),
            align: (left, left, right, left),
            table.header([Deployment], [Severity], [Score], [Environmental vector and note]),
            table.hline(stroke: 0.5pt + rule),
            ..f.scores.map(sc => (
              text(size: 8.4pt, sc.short),
              sev-mark(sc.band, size: 8pt),
              text(size: 8.4pt, fmt-cvss(sc.score)),
              {
                text(font: mono, size: 7.2pt, short-vector(sc.vector))
                if sc.note != none { block(above: 0.45em, text(size: 8pt, fill: muted, sc.note)) }
              },
            )).flatten(),
          )
        }
      })),
    ))
}

#let field(name, body) = if body != none {
  heading(level: 4, outlined: false, name)
  body
}

#let snippet(s) = {
  let where = if s.ref != "" { s.file + "  ·  " + s.ref } else { s.file }
  block(above: 0.7em, below: 0.9em, breakable: true, {
    set text(size: 8.2pt)
    codly.new(raw(s.code, lang: s.lang, block: true), file: where, offset: s.startLine - 1)
  })
}

#let evidence(f) = if f.evidence != none {
  heading(level: 4, outlined: false)[Evidence from code]
  for s in f.evidence.snippets { snippet(s) }
  if f.evidence-notes != none { f.evidence-notes }
}

#let verification(f) = {
  heading(level: 4, outlined: false)[Verification]
  if f.verification == none and f.reproducedText != "" [Not checked by an independent refuter.]
  else if f.verification == none [Not independently verified.]
  else [*#f.verification.verdict* by an independent refuter. #f.verification-summary]
  if f.reproducedText != "" { block(above: 0.6em, text(weight: "semibold", fill: status-color.Reproduced, f.reproducedText)) }
  if f.verification-corrections != none { block(above: 0.6em, text(size: 8.6pt, fill: muted)[Corrections: #f.verification-corrections]) }
}

#let references(f) = if f.references.len() > 0 {
  heading(level: 4, outlined: false)[References]
  list(..f.references.map(r => link(r.url, r.title)))
}

#let finding-head(f) = {
  block(below: 0.35em, text(font: mono, size: 8pt, fill: muted, f.id))
  [#heading(level: 3, outlined: false, f.title) #label("issue-" + f.id)]
}

#let finding-full(f, first) = {
  if not first { pagebreak(weak: true) }
  finding-head(f)
  facts(f)
  field("Summary", f.summary)
  field("Impact", f.impact)
  field("Preconditions", f.preconditions)
  field("Attack narrative", f.attack)
  evidence(f)
  field("Affected code", f.affected-code)
  field("Remediation", f.remediation)
  block(breakable: false, { verification(f); references(f) })
}

#let finding-compact(f) = {
  block(above: 2.2em, breakable: true, {
    finding-head(f)
    facts(f)
    field("Summary", f.summary)
    field("Impact", f.impact)
    evidence(f)
    field("Affected code", f.affected-code)
    field("Remediation", f.remediation)
    block(breakable: false, { verification(f); references(f) })
  })
}

#let finding-info(f) = {
  block(above: 1.6em, breakable: true, {
    [#grid(columns: (auto, 1fr), column-gutter: 9pt,
      text(font: mono, size: 7.8pt, fill: muted, f.id),
      text(weight: "semibold", size: 10pt, f.title)) #label("issue-" + f.id)]
    block(above: 0.45em, below: 0.6em, text(size: 7.9pt, fill: muted)[#if f.vector != "" [CVSS #fmt-cvss(f.cvss) (highest Environmental) · Base #fmt-cvss(f.baseCvss)] else [Not scored] · #status-text(f.status, base: muted) · #bands-text(f) · #f.component])
    if f.reproducedText != "" { block(below: 0.6em, text(size: 8.4pt, weight: "semibold", fill: status-color.Reproduced, f.reproducedText)) }
    f.summary
    if f.affected-code != none { block(above: 0.55em)[#text(weight: "semibold")[Affected code.] #text(size: 8.8pt, f.affected-code)] }
    if f.remediation != none { block(above: 0.55em)[#text(weight: "semibold")[Remediation.] #f.remediation] }
  })
}

#let details() = {
  heading(level: 1)[Issues in detail]
  let groups = severities.map(s => (s, sorted-findings.filter(f => f.severity == s))).filter(((s, l)) => l.len() > 0)
  for (i, (s, list)) in groups.enumerate() {
    if i > 0 { pagebreak(weak: true) }
    heading(level: 2, s + " issues")
    for (j, f) in list.enumerate() {
      if sev-rank(s) >= sev-rank("Medium") { finding-full(f, j == 0) }
      else if s == "Low" { finding-compact(f) }
      else { finding-info(f) }
    }
  }
}

#let glossary-table() = table(
  columns: (3.4cm, 1fr),
  table.header([Term], [Meaning]),
  table.hline(stroke: 0.6pt + ink),
  ..glossary.sorted(key: g => lower(g.term)).map(g => (text(weight: "semibold", g.term), g.definition, table.hline(stroke: 0.4pt + rule))).flatten(),
)

#let section(s) = {
  heading(level: 1, s.title)
  if s.id == "executive-summary" { stat-strip(); v(1.2em) }
  s.body
}

// Cover
#page(margin: 0pt, header: none, footer: none, {
  set text(fill: white)
  block(width: 100%, height: 11.5cm, fill: navy, inset: (x: 1.8cm, top: 2.4cm, bottom: 1.6cm), {
    text(size: 10pt, weight: "semibold", fill: rgb("#8fd1c9"))[Security review]
    v(1fr)
    text(size: 30pt, weight: "semibold", meta.title)
    v(0.5em)
    text(size: 12pt, fill: rgb("#c5ccd6"), meta.system)
    linebreak()
    text(size: 12pt, fill: rgb("#c5ccd6"), meta.organisation)
  })
  block(width: 100%, height: 4pt, fill: accent)
  set text(fill: ink)
  block(inset: (x: 1.8cm, top: 1.4cm), width: 100%, {
    stat-strip()
    v(1.4cm)
    set text(size: 9pt)
    let k(t) = text(fill: muted, t)
    grid(columns: (3.4cm, 1fr), row-gutter: 10pt,
      k[Date], fmt-date(meta.date),
      k[Branches], meta.branches.map(b => [#raw(b.name) #raw(b.commit) #text(fill: muted, b.role)]).join(linebreak()),
    )
  })
  place(bottom, block(width: 100%, fill: navy, inset: (x: 1.8cm, y: 0.75cm), {
    set text(size: 8.5pt, fill: rgb("#c5ccd6"))
    grid(columns: (1fr, auto),
      [Generated by the #text(fill: white)[#meta.at("generatedBy", default: "security-review skill")]],
      fmt-date(meta.date))
  }))
})

#let title-block(body) = block(above: 0pt, below: 1.6em, {
  box(width: 22pt, height: 2.5pt, fill: accent)
  v(8pt)
  text(size: 17pt, weight: "semibold", body)
})

#page({
  title-block[Contents]
  set outline.entry(fill: none)
  show outline.entry: it => block(above: 0.85em, link(it.element.location(), text(fill: ink, grid(columns: (1fr, auto), it.body(), it.page()))))
  outline(title: none, depth: 1)
})

#let main-sections = sections.filter(s => not s.appendix)
#let appendix-sections = sections.filter(s => s.appendix)
#for s in main-sections {
  section(s)
  if s.id == "scope-and-method" {
    heading(level: 1)[Issues summary]
    summary-table()
    details()
  }
}
#if main-sections.find(s => s.id == "scope-and-method") == none { heading(level: 1)[Issues summary]; summary-table(); details() }

#counter(heading).update(0)
#set heading(numbering: (..n) => if n.pos().len() == 1 { "Appendix " + numbering("A", n.pos().first()) })
#show heading.where(level: 1): it => {
  pagebreak(weak: true)
  block(above: 0pt, below: 1.6em, {
    box(width: 22pt, height: 2.5pt, fill: accent)
    v(8pt)
    text(size: 9pt, fill: muted, counter(heading).display(it.numbering))
    linebreak()
    text(size: 17pt, it.body)
  })
}
#for s in appendix-sections { section(s) }
#if glossary.len() > 0 { heading(level: 1)[Glossary]; glossary-table() }

#!/usr/bin/env python3
"""Build the security review PDF (Typst) and the static HTML viewer from report data.

Usage:
  build_report.py --config <review>/review.json [--name REPORT]
  build_report.py --data <dir> --assets <dir> --out <dir> [--name REPORT]

With --config: data = <review>/report/data, assets = <review>/report/assets, out = <review>/report/out.
Outputs REPORT.pdf, REPORT.html and REPORT.md (plain Markdown, used for cold reads).
Run `check.py data` first: it merges report/data/parts/*.json into findings.json and validates the data.

<data> holds meta.json, findings.json, glossary.json and sections/*.md (see references/report-data.md).
The build computes each deployment's full Environmental vector, score and band from the finding's Base
vector, the deployment requirements in meta.json and the finding's modified metrics.
<assets> is the directory filled by fetch_assets.sh (fonts/ and vendor/).
Requires pandoc and typst on PATH. Typst downloads the codly package on first use.
"""
import argparse
import base64
import html as htmllib
import json
import pathlib
import re
import subprocess
import sys
from html.parser import HTMLParser

sys.dont_write_bytecode = True

SKILL = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL / "scripts"))
from common import SEVERITIES, STATUSES, deployment_requirements, natural  # noqa: E402
from cvss31 import headline, scores_by_deployment  # noqa: E402

PROSE = ["summary", "preconditions", "impact", "attack", "affectedCode", "remediation"]
EXTRA = ["evidenceNotes", "verificationSummary", "verificationCorrections"]
REQUIRED = ["id", "title", "severity", "cvss", "status", "component", "summary"]
MARK = "QQSPLIT{}QQ"
PANDOC_READER = ("markdown-citations-auto_identifiers-raw_html-raw_attribute-raw_tex-bracketed_spans-native_spans-native_divs-fenced_divs"
                 "-link_attributes-inline_code_attributes-header_attributes-fenced_code_attributes-implicit_figures+pipe_tables")
ALLOWED_TAGS = {"p", "ul", "ol", "li", "a", "code", "pre", "em", "strong", "table", "thead", "tbody", "tr", "th", "td", "h2", "h3", "h4", "h5", "h6",
                "blockquote", "br", "hr", "span", "div", "del", "sup", "sub", "dl", "dt", "dd"}
ALLOWED_ATTRS = {"a": {"href"}, "th": {"colspan", "rowspan"}, "td": {"colspan", "rowspan"}, "ol": {"start", "type"}}
DROP_WITH_CONTENT = {"script", "style", "iframe", "object", "svg", "math", "template", "noscript", "textarea", "select"}
SKIP_TAGS = {"a", "code", "pre", "kbd", "button", "h1", "h2", "h3", "h4", "h5", "h6", "th"}
VOID_TAGS = {"br", "hr", "img", "input", "meta", "link", "col", "wbr", "source"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config")
    ap.add_argument("--data")
    ap.add_argument("--assets")
    ap.add_argument("--out")
    ap.add_argument("--name", default="REPORT")
    args = ap.parse_args()
    if args.config:
        review = pathlib.Path(json.loads(pathlib.Path(args.config).read_text())["reviewDir"])
        args.data = args.data or str(review / "report" / "data")
        args.assets = args.assets or str(review / "report" / "assets")
        args.out = args.out or str(review / "report" / "out")
    if not (args.data and args.assets and args.out):
        ap.error("give --config, or --data, --assets and --out")

    data_dir, assets, out = pathlib.Path(args.data), pathlib.Path(args.assets), pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    report = load(data_dir)

    md = collect_markdown(report)
    as_html = convert(md, "html")
    as_typst = convert(md, "typst")

    write_viewer(report, as_html, assets, out / f"{args.name}.html")
    (out / f"{args.name}.md").write_text(markdown_report(report))
    build_pdf(report, as_typst, assets, out, args.name)
    print(f"wrote {args.name}.pdf, {args.name}.html and {args.name}.md in {out}")


def load(data_dir):
    meta = read_json(data_dir / "meta.json")
    findings = read_json(data_dir / "findings.json")
    glossary_path = data_dir / "glossary.json"
    glossary = read_json(glossary_path) if glossary_path.exists() else []
    for f in findings:
        f["component"] = (f.get("component") or "").replace("`", "")
        f["cvss"] = float(f.get("cvss") or 0)
        f["baseCvss"] = float(f.get("baseCvss") or 0)
        f["vector"] = f.get("vector") or ""
        f["cwe"] = f.get("cwe") or []
        f["deployments"] = f.get("deployments") or []
        f["environments"] = f.get("environments") if isinstance(f.get("environments"), dict) else {}
        f["reproducedOn"] = f.get("reproducedOn") or ""
    validate(meta, findings, glossary)
    labels = {d["key"]: d.get("label") or d["key"] for d in meta.get("deployments", [])}
    for d in meta.get("deployments", []):
        d["short"] = d.get("short") or d.get("label") or d["key"]
    shorts = {d["key"]: d["short"] for d in meta.get("deployments", [])}
    requirements = deployment_requirements(meta.get("deployments", []))
    for f in findings:
        envs = {k: str((f["environments"].get(k) or {}).get("modified") or "").strip() for k in f["deployments"]}
        f["scores"] = [{**sc, "label": labels.get(sc["key"], sc["key"]), "short": shorts.get(sc["key"], sc["key"]), "note": str((f["environments"].get(sc["key"]) or {}).get("note") or "").strip()}
                       for sc in scores_by_deployment(f["vector"], envs, requirements)]
        on = f["reproducedOn"]
        f["reproducedText"] = "" if not on else "Reproduced on a local instance." if on == "local" else f"Reproduced on {labels.get(on, on)}."
    order = meta.get("sectionOrder") or sorted(p.stem for p in (data_dir / "sections").glob("*.md"))
    appendices = set(meta.get("appendices", []))
    titles = meta.get("sectionTitles", {})
    sections = []
    for stem in order:
        path = data_dir / "sections" / f"{stem}.md"
        if path.exists():
            sections.append({"id": stem, "title": titles.get(stem) or stem.replace("-", " ").capitalize(), "md": path.read_text(), "appendix": stem in appendices})
    roadmap = []
    for s in sections:
        if s["id"] == "roadmap":
            roadmap = [{"id": m.group(2), "title": m.group(1)} for m in re.finditer(r"^##\s+(.+?)\s*\{#([\w-]+)\}\s*$", s["md"], re.M)]
    return {"meta": meta, "findings": findings, "glossary": glossary, "sections": sections, "roadmap": roadmap}


def validate(meta, findings, glossary):
    problems = []
    for key in ["title", "system", "organisation", "date", "overallRisk", "branches"]:
        if not meta.get(key):
            problems.append(f"meta.json: missing {key}")
    seen = set()
    for f in findings:
        fid = f.get("id", "?")
        for key in REQUIRED:
            if f.get(key) in (None, ""):
                problems.append(f"{fid}: missing {key}")
        if f.get("severity") not in SEVERITIES:
            problems.append(f"{fid}: severity {f.get('severity')!r} not in {SEVERITIES}")
        if f.get("status") not in STATUSES:
            problems.append(f"{fid}: status {f.get('status')!r} not in {STATUSES}")
        if fid in seen:
            problems.append(f"{fid}: duplicate id")
        seen.add(fid)
        ev = f.get("evidence")
        if ev is not None:
            if not isinstance(ev, dict) or not ev.get("snippets"):
                problems.append(f"{fid}: evidence must be null or an object with snippets")
            else:
                for s in ev["snippets"]:
                    for key in ["file", "startLine", "code"]:
                        if s.get(key) in (None, ""):
                            problems.append(f"{fid}: evidence snippet missing {key}")
    try:
        requirements = deployment_requirements(meta.get("deployments", []))
    except ValueError as e:
        problems.append(f"meta.json deployments: {e}")
        requirements = {}
    for f in findings:
        envs = {k: str((f["environments"].get(k) or {}).get("modified") or "").strip() for k in f["deployments"]}
        if f["vector"] and list(f["environments"]) != f["deployments"]:
            problems.append(f"{f.get('id', '?')}: environments keys must equal deployments")
        try:
            sev, top = headline(f["vector"], envs, requirements)
        except ValueError as e:
            problems.append(f"{f.get('id', '?')}: {e}")
            continue
        if f.get("severity") != sev or abs(f["cvss"] - top) > 0.001:
            problems.append(f"{f.get('id', '?')}: severity and cvss must be the highest Environmental score ({sev}, {top}); run check.py data")
    for g in meta.get("navGroups", []):
        if not isinstance(g, dict) or not g.get("title") or not isinstance(g.get("sections"), list):
            problems.append(f"meta.json: navGroups entry needs title and sections: {g}")
    for g in glossary:
        if not g.get("term") or not g.get("definition"):
            problems.append(f"glossary entry without term or definition: {g}")
    if problems:
        sys.exit("invalid report data:\n  " + "\n  ".join(problems))


def collect_markdown(report):
    items = {}
    for f in report["findings"]:
        for field in PROSE:
            items[f"f:{f['id']}:{field}"] = f.get(field) or ""
        items[f"f:{f['id']}:evidenceNotes"] = (f.get("evidence") or {}).get("notes") or ""
        v = f.get("verification") or {}
        items[f"f:{f['id']}:verificationSummary"] = v.get("summary") or ""
        items[f"f:{f['id']}:verificationCorrections"] = v.get("corrections") or ""
        for sc in f["scores"]:
            items[f"f:{f['id']}:env:{sc['key']}"] = sc["note"]
    for s in report["sections"]:
        items[f"s:{s['id']}"] = s["md"]
    return items


ADVISORY = r"(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|CVE-\d{4}-\d{4,}|(?:PYSEC|RUSTSEC|GO|OSV)-\d{4}-\d+)"
PROTECTED = re.compile(r"(```.*?```|\[[^\]]*\]\([^)]*\)|<[^>]+>)", re.S)


def advisory_url(aid):
    if aid.startswith("GHSA-"):
        return f"https://github.com/advisories/{aid}"
    if aid.startswith("CVE-"):
        return f"https://www.cve.org/CVERecord?id={aid}"
    return f"https://osv.dev/vulnerability/{aid}"


def link_advisories(md):
    md = re.sub(r"`" + ADVISORY + r"`", lambda m: f"[`{m.group(1)}`]({advisory_url(m.group(1))})", md)
    parts = PROTECTED.split(md)
    for i in range(0, len(parts), 2):
        pieces = re.split(r"(`[^`]*`)", parts[i])
        for j in range(0, len(pieces), 2):
            pieces[j] = re.sub(r"(?<![\w/-])" + ADVISORY + r"(?![\w-])", lambda m: f"[{m.group(1)}]({advisory_url(m.group(1))})", pieces[j])
        parts[i] = "".join(pieces)
    return "".join(parts)


def convert(items, fmt):
    items = {k: link_advisories(v) for k, v in items.items()}
    keys = [k for k, v in items.items() if v.strip()]
    source = "\n\n".join(f"{MARK.format(i)}\n\n{items[k].strip()}" for i, k in enumerate(keys)) + "\n"
    rendered = run(["pandoc", "--from", PANDOC_READER, "--to", fmt, "--wrap=none", "--syntax-highlighting=none"], source)
    if fmt == "html":
        rendered = sanitize_html(rendered)
    else:
        rendered = re.sub(r'#link\((?:"(?!https?://|mailto:)[^"]*"|<[^>]*>|label\("[^"]*"\))\)(\[)', r"#box\1", rendered)
    if fmt == "typst":
        rendered = rendered.replace("align(center)[#table(", "[#table(")
    pattern = r"<p>QQSPLIT(\d+)QQ</p>" if fmt == "html" else r"^QQSPLIT(\d+)QQ\s*$"
    chunks = re.split(pattern, rendered, flags=re.M)
    result = {k: "" for k in items}
    for j in range(1, len(chunks), 2):
        result[keys[int(chunks[j])]] = chunks[j + 1].strip()
    return result


def sanitize_html(fragment):
    """Keep a fixed set of tags and attributes from pandoc output; neutralise non-http links."""
    cleaner = _Sanitizer()
    cleaner.feed(fragment)
    cleaner.close()
    return "".join(cleaner.out)


class _Sanitizer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.out, self.dropping, self.links = [], 0, []

    def handle_starttag(self, tag, attrs):
        if tag in DROP_WITH_CONTENT:
            self.dropping += 1
            return
        if self.dropping or tag not in ALLOWED_TAGS:
            return
        if tag == "a":
            keep = bool(re.match(r"^(https?://|mailto:)", dict(attrs).get("href") or "", re.I))
            self.links.append(keep)
            if not keep:
                return
        kept = [f' {name}="{htmllib.escape(value or "", quote=True)}"' for name, value in attrs if name in ALLOWED_ATTRS.get(tag, set())]
        self.out.append(f"<{tag}{''.join(kept)}>")

    def handle_startendtag(self, tag, attrs):
        if tag in ("br", "hr") and not self.dropping:
            self.out.append(f"<{tag}>")

    def handle_endtag(self, tag):
        if tag in DROP_WITH_CONTENT:
            self.dropping = max(0, self.dropping - 1)
            return
        if tag == "a" and not self.dropping:
            if not (self.links.pop() if self.links else False):
                return
        if not self.dropping and tag in ALLOWED_TAGS and tag not in ("br", "hr"):
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.dropping:
            self.out.append(htmllib.escape(data, quote=False))

    def handle_entityref(self, name):
        if not self.dropping:
            self.out.append(f"&{name};")

    def handle_charref(self, name):
        if not self.dropping:
            self.out.append(f"&#{name};")


def write_viewer(report, as_html, assets, target):
    meta, findings = report["meta"], report["findings"]
    linker = TermLinker(report["glossary"])
    ids = IdLinker([f["id"] for f in findings])
    dep_labels = {d["key"]: d["label"] for d in meta.get("deployments", [])}
    out = []
    for f in findings:
        fid = f["id"]
        seen = set()
        rendered = {}
        for field in PROSE + EXTRA:
            value = as_html.get(f"f:{fid}:{field}", "")
            rendered[field] = wrap_tables(ids.link(linker.link(value, seen), fid))
        for sc in f["scores"]:
            rendered["env:" + sc["key"]] = ids.link(as_html.get(f"f:{fid}:env:{sc['key']}", ""), fid)
        entry = {k: f.get(k) for k in ["id", "title", "severity", "cvss", "baseCvss", "vector", "status", "originalSeverity", "component", "area", "roadmap", "effort", "raisedBy", "references", "verification", "cwe", "deployments", "reproducedText"]}
        entry.update({
            "scores": [{k: sc[k] for k in ["key", "label", "short", "modified", "vector", "score", "band"]} for sc in f["scores"]],
            "evidence": f.get("evidence"),
            "html": rendered,
            "searchText": " ".join([fid, f["title"], f.get("summary") or ""]).lower(),
            "globalText": " ".join([fid, f["title"], f["component"], f["status"], f["severity"], f.get("summary") or "", f.get("affectedCode") or "",
                                    " ".join(f"cwe-{c['id']}" for c in f["cwe"]), " ".join(dep_labels.get(d, d) for d in f["deployments"])]).lower(),
        })
        out.append(entry)
    sections = []
    for s in report["sections"]:
        sections.append({"id": s["id"], "title": s["title"], "html": wrap_tables(ids.link(linker.link(as_html[f"s:{s['id']}"], set())))})
    payload = {
        "meta": {k: v for k, v in meta.items() if k not in ("sectionOrder", "appendices", "sectionTitles")},
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
        "findings": out,
        "sections": sections,
        "roadmapGroups": report["roadmap"],
        "glossary": linker.entries,
    }
    page = (SKILL / "templates" / "viewer.html").read_text()
    page = page.replace("__TITLE__", htmllib.escape(meta["title"]))
    page = page.replace("__FONTS__", font_faces(assets / "fonts"))
    page = page.replace("__VENDOR__", (assets / "vendor" / "htm-preact-standalone.umd.js").read_text().replace("</script", "<\\/script"))
    page = page.replace("__DATA__", json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026"))
    target.write_text(page)


def font_faces(font_dir):
    rules = []
    for path in sorted(font_dir.glob("*.woff2")):
        m = re.match(r"(instrument-sans|jetbrains-mono)-latin-(\d+)-(normal|italic)\.woff2", path.name)
        if not m:
            continue
        family = {"instrument-sans": "Instrument Sans", "jetbrains-mono": "JetBrains Mono"}[m.group(1)]
        data = base64.b64encode(path.read_bytes()).decode()
        rules.append(f'@font-face {{ font-family: "{family}"; font-style: {m.group(3)}; font-weight: {m.group(2)}; font-display: swap; src: url(data:font/woff2;base64,{data}) format("woff2"); }}')
    return "\n".join(rules)


class TermLinker:
    def __init__(self, glossary):
        self.entries = {}
        variants = []
        for i, g in enumerate(glossary):
            key = f"t{i}"
            self.entries[key] = {"term": g["term"], "definition": g["definition"]}
            for v in [g["term"], *g.get("aliases", [])]:
                if v:
                    variants.append((v, key))
        variants.sort(key=lambda x: -len(x[0]))
        self.lookup = dict(variants)
        self.pattern = re.compile(r"(?<![\w/.-])(" + "|".join(re.escape(v) for v, _ in variants) + r")(?![\w/-])") if variants else None

    def link(self, fragment, seen):
        if not self.pattern or not fragment:
            return fragment
        rewriter = _TermRewriter(self, seen)
        rewriter.feed(fragment)
        rewriter.close()
        return "".join(rewriter.out)

    def replace(self, text, seen):
        def sub(m):
            key = self.lookup[m.group(1)]
            if key in seen:
                return m.group(0)
            seen.add(key)
            return f'<button type="button" class="term" data-term="{key}" aria-expanded="false">{m.group(1)}</button>'
        return self.pattern.sub(sub, text)


class IdLinker:
    skip = {"a", "button", "code", "pre"}

    def __init__(self, ids):
        self.pattern = re.compile(r"(?<![\w-])(" + "|".join(re.escape(i) for i in sorted(ids, key=len, reverse=True)) + r")(?![\w-])") if ids else None

    def link(self, fragment, current=None):
        if not self.pattern or not fragment:
            return fragment
        def replace(text, _seen):
            return self.pattern.sub(lambda m: m.group(1) if m.group(1) == current else f'<a class="issue-ref" href="#/issues/{m.group(1)}">{m.group(1)}</a>', text)
        rewriter = _TermRewriter(self, set(), skip=self.skip, replace=replace)
        rewriter.feed(fragment)
        rewriter.close()
        return "".join(rewriter.out)


class _TermRewriter(HTMLParser):
    def __init__(self, linker, seen, skip=None, replace=None):
        super().__init__(convert_charrefs=False)
        self.linker, self.seen, self.out, self.stack = linker, seen, [], []
        self.skip = skip or SKIP_TAGS
        self.replace = replace or linker.replace

    def handle_starttag(self, tag, attrs):
        self.out.append(self.get_starttag_text())
        if tag not in VOID_TAGS:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.out.append(self.get_starttag_text())

    def handle_endtag(self, tag):
        if tag in self.stack:
            while self.stack and self.stack.pop() != tag:
                pass
        self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if any(t in self.skip for t in self.stack):
            self.out.append(data)
        else:
            self.out.append(self.replace(data, self.seen))

    def handle_entityref(self, name):
        self.out.append(f"&{name};")

    def handle_charref(self, name):
        self.out.append(f"&#{name};")

    def handle_comment(self, data):
        self.out.append(f"<!--{data}-->")


def wrap_tables(fragment):
    fragment = re.sub(r"<colgroup>.*?</colgroup>", "", fragment, flags=re.S)
    return re.sub(r"<table(.*?)</table>", lambda m: f'<div class="table-wrap" role="region" aria-label="Table" tabindex="0"><table{m.group(1)}</table></div>', fragment, flags=re.S)


SUMMARY_NOTE = ("Severity is the headline: the band (Critical, High, Medium, Low or Informational) of the highest CVSS 3.1 Environmental score "
                "across the deployments an issue affects, and CVSS is that score. Base is the CVSS 3.1 Base score of the issue itself. "
                "Issues are grouped by severity and listed in ID order within each group.")


def strip_anchors(md):
    return re.sub(r"^(#{1,6}[ \t].*?)[ \t]*\{#[\w-]+\}[ \t]*$", r"\1", md, flags=re.M)


def deployment_legend(meta):
    """(short, label) pairs for deployments whose short name differs from the label."""
    return [(d["short"], d["label"]) for d in meta.get("deployments", []) if d.get("label") and d["short"] != d["label"]]


def status_text(f):
    was = f.get("originalSeverity")
    return f"{f['status']} (was {was})" if was and was != f["severity"] else f["status"]


def markdown_report(report):
    meta, findings = report["meta"], report["findings"]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    ranked = sorted(findings, key=lambda f: (order[f["severity"]], natural(f["id"])))
    deps = {d["key"]: d["short"] for d in meta.get("deployments", [])}
    out = [f"# {meta['title']}", "", f"{meta['system']}. {meta['organisation']}. {meta['date']}. Overall risk: {meta['overallRisk']}.", ""]
    out += ["| Severity | Count |", "|---|---|"] + [f"| {s} | {sum(1 for f in findings if f['severity'] == s)} |" for s in SEVERITIES] + [""]
    main = [s for s in report["sections"] if not s["appendix"]]
    appendix = [s for s in report["sections"] if s["appendix"]]
    for s in main:
        out += [f"# {s['title']}", "", strip_anchors(s["md"]).strip(), ""]
        if s["id"] == "scope-and-method":
            out += ["# Issues summary", "", SUMMARY_NOTE + " A dash in the Base column means the issue has no vector.", ""]
            legend = deployment_legend(meta)
            if legend:
                out += ["Deployments: " + "; ".join(f"{short}: {label}" for short, label in legend) + ".", ""]
            out += ["| ID | Issue | Severity | CVSS | Base | Per deployment | Status |", "|---|---|---|---|---|---|---|"]
            for f in ranked:
                bands = ", ".join(sc["short"] + " " + sc["band"] for sc in f["scores"]) or "Not scored"
                base = f"{f['baseCvss']:.1f}" if f["vector"] else "–"
                out.append(f"| {f['id']} | {f['title']} | {f['severity']} | {f['cvss']:.1f} | {base} | {bands} | {status_text(f)} |")
            out.append("")
            out += ["# Issues in detail", ""]
            for f in ranked:
                base = f"Base score {f['baseCvss']:.1f}, `{f['vector']}`" if f["vector"] else "Not scored: refuted" if f["status"] == "Refuted" else "Not scored: no security impact on its own"
                out += [f"## {f['id']}: {f['title']}", "",
                        f"Severity {f['severity']} (highest Environmental score {f['cvss']:.1f}). {base}. Status {status_text(f)}. "
                        f"Deployments {', '.join(deps.get(d, d) for d in f['deployments']) or 'none today'}. Component {f['component']}.", ""]
                if f["scores"]:
                    out += ["| Deployment | Severity | Environmental score | Vector | Note |", "|---|---|---|---|---|"]
                    out += [f"| {sc['short']} | {sc['band']} | {sc['score']:.1f} | `{sc['vector']}` | {' '.join(sc['note'].split())} |" for sc in f["scores"]] + [""]
                for label, key in [("Summary", "summary"), ("Impact", "impact"), ("Preconditions", "preconditions"), ("Attack narrative", "attack"), ("Affected code", "affectedCode"), ("Remediation", "remediation")]:
                    if f.get(key):
                        out += [f"### {label}", "", f[key].strip(), ""]
                ev = f.get("evidence")
                if ev:
                    out += ["### Evidence from code", ""]
                    for sn in ev["snippets"]:
                        out += [f"`{sn['file']}`{' at ' + sn['ref'] if sn.get('ref') else ''}, from line {sn['startLine']}:", "", f"```{sn.get('lang', '')}", sn["code"], "```", ""]
                v = f.get("verification")
                text = f"{v['verdict']} by an independent refuter. {v.get('summary', '')}" if v else "Not checked by an independent refuter." if f["reproducedText"] else "Not independently verified."
                out += ["### Verification", "", (text + " " + f["reproducedText"]).strip(), ""]
    for i, s in enumerate(appendix):
        out += [f"# Appendix {chr(65 + i)}: {s['title']}", "", s["md"].strip(), ""]
    if report["glossary"]:
        out += ["# Glossary", ""] + [f"- **{g['term']}**: {g['definition']}" for g in sorted(report["glossary"], key=lambda g: g["term"].lower())]
    return "\n".join(out) + "\n"


def build_pdf(report, as_typst, assets, out, name):
    work = out / "typst"
    work.mkdir(exist_ok=True)
    (work / "report.typ").write_text((SKILL / "templates" / "report.typ").read_text())
    (work / "data.typ").write_text(typst_data(report, as_typst))
    run(["typst", "compile", "--font-path", str(assets / "fonts"), str(work / "report.typ"), str(out / f"{name}.pdf")])


def typst_data(report, as_typst):
    lines = ["// generated by build_report.py", ""]
    meta = {k: v for k, v in report["meta"].items() if k not in ("sectionOrder", "appendices", "sectionTitles")}
    lines.append(f"#let meta = {tval(meta)}")
    lines.append(f"#let roadmap-groups = {tval(report['roadmap'])}")
    lines.append(f"#let summary-note = {tstr(SUMMARY_NOTE)}")
    ids = [re.escape(f["id"]) for f in report["findings"]]
    lines.append(f"#let issue-id-pattern = {tstr('(' + '|'.join(ids) + ')') if ids else 'none'}")
    lines.append(f"#let glossary = {tval([{'term': g['term'], 'definition': g['definition']} for g in report['glossary']])}")
    lines.append("#let findings = (")
    for f in report["findings"]:
        fid = f["id"]
        plain = {k: f.get(k) for k in ["id", "title", "severity", "cvss", "baseCvss", "vector", "status", "originalSeverity", "component", "roadmap", "effort", "cwe", "deployments", "reproducedText"]}
        plain["references"] = [{"title": r.get("title", r.get("url", "")), "url": r["url"]} for r in (f.get("references") or []) if isinstance(r, dict) and re.match(r"https?://", r.get("url", ""))]
        v = f.get("verification")
        plain["verification"] = {"verdict": v.get("verdict") or ""} if v else None
        ev = f.get("evidence")
        plain["evidence"] = {"snippets": [{"file": s["file"], "ref": s.get("ref") or "", "startLine": int(s["startLine"]), "lang": s.get("lang") or "", "code": s["code"]} for s in ev["snippets"]]} if ev else None
        body = [f"{tstr(k)}: {tval(val)}" for k, val in plain.items()]
        scores = [f"({', '.join(f'{tstr(k)}: {tval(sc[k])}' for k in ['key', 'label', 'short', 'modified', 'vector', 'score', 'band'])}, note: {tcontent(as_typst.get(f'f:{fid}:env:' + sc['key'], ''))})" for sc in f["scores"]]
        body.append(f"scores: ({', '.join(scores)}{',' if len(scores) == 1 else ''})")
        for field in PROSE + EXTRA:
            body.append(f"{tkey(field)}: {tcontent(as_typst.get(f'f:{fid}:{field}', ''))}")
        lines.append("  (" + ", ".join(body) + "),")
    lines.append(")")
    lines.append("#let sections = (")
    for s in report["sections"]:
        lines.append(f"  (id: {tstr(s['id'])}, title: {tstr(s['title'])}, appendix: {tval(s['appendix'])}, body: {tcontent(as_typst['s:' + s['id']])}),")
    lines.append(")")
    return "\n".join(lines) + "\n"


def tkey(k):
    return re.sub(r"(?<!^)([A-Z])", lambda m: "-" + m.group(1).lower(), k)


def tval(v):
    if v is None:
        return "none"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return tstr(v)
    if isinstance(v, list):
        inner = ", ".join(tval(x) for x in v)
        return f"({inner},)" if len(v) == 1 else f"({inner})"
    if isinstance(v, dict):
        return "(" + ", ".join(f"{tstr(str(k))}: {tval(x)}" for k, x in v.items()) + ")" if v else "(:)"
    raise TypeError(type(v))


def tstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "").replace("\t", "\\t") + '"'


def tcontent(markup):
    return "[" + markup + "\n]" if markup.strip() else "none"


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        sys.exit(f"cannot read {path}: {e}")


def run(cmd, stdin=None):
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"{cmd[0]} failed:\n{p.stderr}")
    return p.stdout


if __name__ == "__main__":
    main()

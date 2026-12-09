#!/usr/bin/env python3
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "security-review" / "scripts"))
from common import deployment_requirements  # noqa: E402
from cvss31 import headline, score  # noqa: E402

DATA = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("data")
(DATA / "sections").mkdir(parents=True, exist_ok=True)

meta = {
    "title": "ACME Orders security review",
    "system": "ACME Orders, the customer ordering and invoicing portal",
    "organisation": "ACME Platform team",
    "date": "2026-03-12",
    "overallRisk": "High",
    "locale": "en",
    "generatedBy": "security-review skill, AI agents",
    "branches": [
        {"name": "main", "commit": "4f2c9e1", "role": "Main branch, deployed to staging"},
        {"name": "release/2026.03", "commit": "b81d07a", "role": "Production release branch"},
    ],
    "alsoReviewed": [{"name": "acme-auth", "version": "3.4.1", "role": "Shared session and SSO library, read in full"}],
    "deployments": [
        {"key": "prod", "label": "Production (orders.acme.example)", "short": "Production", "requirements": "CR:H/IR:H/AR:M"},
        {"key": "staging", "label": "Staging (staging.orders.acme.example)", "short": "Staging", "requirements": "CR:M/IR:M/AR:L"},
        {"key": "dev", "label": "Developer machines", "short": "Developer", "requirements": "CR:L/IR:M/AR:L"},
    ],
    "sectionOrder": ["executive-summary", "scope-and-method", "roadmap", "static-results", "dependencies", "no-findings", "access-matrix", "severity-method"],
    "appendices": ["access-matrix", "severity-method"],
    "sectionTitles": {"roadmap": "Remediation roadmap", "static-results": "Static analysis", "no-findings": "Areas with no issues"},
    "navGroups": [
        {"title": "Action", "sections": ["roadmap"]},
        {"title": "Supporting detail", "sections": ["scope-and-method", "static-results", "dependencies", "no-findings"]},
        {"title": "Reference", "sections": ["access-matrix", "severity-method"]},
    ],
}

ALL = ["prod", "staging", "dev"]


def env(**notes):
    out = {}
    for k in ALL:
        mod, note = notes.get(k, ("", ""))
        out[k] = {"modified": mod, "note": note}
    return out


F = []


def add(**f):
    f.setdefault("deployments", ALL)
    f.setdefault("environments", env())
    f.setdefault("reproducedOn", "")
    f.setdefault("originalSeverity", None)
    f.setdefault("raisedBy", 1)
    f.setdefault("references", [])
    f.setdefault("evidence", None)
    f.setdefault("preconditions", "")
    F.append(f)


add(
    id="ACME-SEC-001",
    title="Any customer can read another customer's invoices by changing the ID",
    vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    status="Reproduced", reproducedOn="local",
    cwe=[{"id": 639, "name": "Authorization Bypass Through User-Controlled Key"}],
    component="Invoice API", area="authz", raisedBy=3, roadmap="now", effort="S",
    summary="The invoice download route loads an invoice by its numeric ID and does not check that it belongs to the signed-in customer. Invoice IDs are sequential, so a customer can download every invoice in the system by counting upwards.",
    preconditions="- A customer account. Self-registration is open on production.",
    impact="- Full names, postal addresses, order lines and the last four card digits of every ACME customer.\n- Business customers' negotiated prices, which ACME treats as commercially confidential.",
    attack="1. Register a customer account and place one order.\n2. Open the invoice link `GET /api/invoices/18342/pdf` from the order page.\n3. Replace `18342` with `1`, `2`, `3` and so on.\n4. The server returns the PDF for each ID, whoever owns it.",
    affectedCode="- `src/routes/invoices.ts:41` loads the invoice by ID only\n- `src/services/invoice-service.ts:88` `findById` has no owner filter",
    evidence={"snippets": [{"file": "src/routes/invoices.ts", "ref": "", "startLine": 38, "lang": "ts",
                            "code": "router.get(\"/:id/pdf\", requireLogin, async (req, res) => {\n  const id = Number(req.params.id);\n  const invoice = await invoices.findById(id);\n  if (!invoice) return res.sendStatus(404);\n  const pdf = await renderInvoicePdf(invoice);\n  res.type(\"application/pdf\").send(pdf);\n});"}],
              "notes": "- `requireLogin` checks only that a session exists. No later step compares `invoice.customerId` with `req.user.customerId`."},
    remediation="- Load invoices with `findByIdForCustomer(id, req.user.customerId)` and return 404 when no row matches.\n- Add a route test that requests another customer's invoice and expects 404.\n- Check the order and shipment routes for the same pattern (see ACME-SEC-006).",
    verification={"by": "ref-authz", "verdict": "Confirmed", "summary": "Traced the route from the router to the database query. No owner check exists on any path.", "corrections": ""},
    references=[{"title": "OWASP Insecure Direct Object Reference Prevention Cheat Sheet", "url": "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html"}],
)
add(
    id="ACME-SEC-002",
    title="Unauthenticated callers can run SQL through the order search sort field",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    status="Confirmed",
    cwe=[{"id": 89, "name": "Improper Neutralization of Special Elements used in an SQL Command"}],
    component="Public catalogue search", area="injection", raisedBy=2, roadmap="now", effort="S",
    summary="The public catalogue search puts the `sort` query parameter straight into an `ORDER BY` clause. The route needs no sign-in. An attacker can read or change any table that the application database user can reach.",
    impact="- Read access to customer, order and staff tables.\n- Write access to prices and stock levels.",
    attack="1. Send `GET /api/catalogue/search?q=x&sort=` with a crafted expression.\n2. Use a time-based or boolean condition in the expression to read data one bit at a time.\n3. Use stacked statements, which the driver allows, to change prices.",
    affectedCode="- `src/routes/catalogue.ts:22` reads `sort` from the query\n- `src/db/catalogue-repo.ts:57` builds the SQL string",
    evidence={"snippets": [{"file": "src/db/catalogue-repo.ts", "ref": "", "startLine": 54, "lang": "ts",
                            "code": "export async function search(q: string, sort = \"name\") {\n  return db.query(\n    `SELECT id, name, price FROM products\n     WHERE name ILIKE $1\n     ORDER BY ${sort} LIMIT 50`,\n    [`%${q}%`],\n  );\n}"}], "notes": "- `q` is a bound parameter. `sort` is not."},
    remediation="- Map `sort` to a fixed list of column names and reject other values.\n- Turn off multiple statements in the database driver configuration.",
    verification={"by": "ref-injection", "verdict": "Confirmed", "summary": "No middleware between the route and the query validates `sort`.", "corrections": ""},
)
add(
    id="ACME-SEC-003",
    title="Payment callbacks are accepted without a signature check",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
    environments=env(dev=("MI:N", "Developer machines use the payment sandbox, so a forged callback changes no real order.")),
    status="Confirmed",
    cwe=[{"id": 345, "name": "Insufficient Verification of Data Authenticity"}],
    component="Payment webhook", area="integrations", raisedBy=2, roadmap="now", effort="S",
    summary="The payment provider webhook marks orders as paid from the request body alone. The provider signs every callback, but the handler never checks the signature. Anyone can mark any order as paid.",
    impact="- Goods ship for orders that nobody paid for.",
    attack="1. Place an order and stop at the payment page.\n2. Send `POST /webhooks/payments` with `{\"orderId\": <id>, \"status\": \"paid\"}`.\n3. The order moves to Paid and enters the warehouse queue.",
    affectedCode="- `src/routes/webhooks.ts:15` parses the body and updates the order",
    remediation="- Verify the `Payment-Signature` header with the provider SDK before reading the body.\n- Confirm the amount against the order total.",
    verification={"by": "ref-integrations", "verdict": "Confirmed", "summary": "The signing secret is loaded at start-up but no code reads it.", "corrections": ""},
)
add(
    id="ACME-SEC-004",
    title="Order notes run script in the staff dashboard",
    vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    status="Upgraded", originalSeverity="Low",
    cwe=[{"id": 79, "name": "Improper Neutralization of Input During Web Page Generation"}],
    component="Staff dashboard", area="client", raisedBy=2, roadmap="before-release", effort="S",
    summary="Customers can add a free-text note to an order. The staff dashboard renders the note as HTML. A note with a script runs in the browser of the staff member who opens the order.",
    impact="- Actions as a staff member, such as refunds and address changes.",
    attack="1. Place an order with a note that holds a script.\n2. Wait for a staff member to open the order.\n3. The script calls staff APIs with the staff session.",
    affectedCode="- `web/staff/src/OrderNotes.tsx:19` uses `dangerouslySetInnerHTML`",
    remediation="- Render notes as text.\n- Add a Content Security Policy that blocks inline script.",
    verification={"by": "ref-client", "verdict": "Upgraded", "summary": "The staff dashboard shares the API origin, so the script can call refund endpoints.", "corrections": "Scope changed to S:C."},
)
add(
    id="ACME-SEC-005",
    title="Password reset links never expire and work more than once",
    vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
    status="Downgraded", originalSeverity="Critical",
    cwe=[{"id": 640, "name": "Weak Password Recovery Mechanism for Forgotten Password"}],
    component="Account recovery", area="authn", raisedBy=1, roadmap="before-release", effort="S",
    summary="Reset tokens have no expiry and stay valid after use. A reset link from an old email, a shared inbox or a browser history entry gives full access to the account.",
    impact="- Account takeover for any customer whose old reset email an attacker can read.",
    attack="1. Get access to an old password reset email.\n2. Open the link and set a new password.",
    affectedCode="- `src/services/reset-service.ts:31` creates tokens without `expiresAt`\n- `src/services/reset-service.ts:52` does not delete the token after use",
    remediation="- Expire tokens after 30 minutes.\n- Delete the token when the password changes.",
    verification={"by": "ref-authn", "verdict": "Downgraded", "summary": "The attacker needs an old reset email, so attack complexity is High.", "corrections": "AC:L changed to AC:H."},
)
add(
    id="ACME-SEC-006",
    title="Customers can see shipment tracking for other customers' orders",
    vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    status="Confirmed",
    cwe=[{"id": 639, "name": "Authorization Bypass Through User-Controlled Key"}],
    component="Shipment API", area="authz", raisedBy=1, roadmap="before-release", effort="S",
    summary="The shipment tracking route has the same missing owner check as ACME-SEC-001. It returns carrier, tracking number and delivery suburb.",
    impact="- Delivery suburbs and dates for any order.",
    attack="1. Request `GET /api/shipments/<id>` with sequential IDs.",
    affectedCode="- `src/routes/shipments.ts:27`",
    remediation="- Apply the owner filter from ACME-SEC-001.",
    verification={"by": "ref-authz", "verdict": "Confirmed", "summary": "Same pattern as ACME-SEC-001.", "corrections": ""},
)
add(
    id="ACME-SEC-007",
    title="Order CSV exports can carry spreadsheet formulas",
    vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
    status="Confirmed",
    cwe=[{"id": 1236, "name": "Improper Neutralization of Formula Elements in a CSV File"}],
    component="Reporting exports", area="injection", raisedBy=1, roadmap="next", effort="S",
    summary="Staff export orders to CSV and open them in a spreadsheet. Customer names and notes that start with `=` run as formulas.",
    impact="- Data from the spreadsheet can go to an attacker URL when the staff member accepts the prompt.",
    attack="1. Set the account name to a formula.\n2. Wait for a staff export.",
    affectedCode="- `src/reports/export-csv.ts:12`",
    remediation="- Prefix cells that start with `=`, `+`, `-` or `@` with a single quote.",
    verification={"by": "ref-injection", "verdict": "Confirmed", "summary": "No escaping on any exported column.", "corrections": ""},
)
add(
    id="ACME-SEC-008",
    title="The sign-in endpoint has no rate limit",
    vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    status="Confirmed",
    cwe=[{"id": 307, "name": "Improper Restriction of Excessive Authentication Attempts"}],
    component="Sign-in", area="authn", raisedBy=2, roadmap="next", effort="M",
    summary="`POST /api/login` accepts unlimited attempts per account and per address. Password guessing against weak customer passwords is practical.",
    impact="- Takeover of customer accounts with weak passwords.",
    attack="1. Send many sign-in requests with common passwords.",
    affectedCode="- `src/routes/auth.ts:44`",
    remediation="- Limit attempts per account and per address.",
    verification={"by": "ref-authn", "verdict": "Confirmed", "summary": "No limiter in the middleware chain or at the proxy.", "corrections": ""},
)
add(
    id="ACME-SEC-009",
    title="Error responses include stack traces with file paths",
    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    environments=env(prod=("MC:N", "Production sets NODE_ENV=production, which hides stack traces.")),
    status="Confirmed",
    cwe=[{"id": 209, "name": "Generation of Error Message Containing Sensitive Information"}],
    component="Error handling", area="config", raisedBy=1, roadmap="later", effort="S",
    summary="The error handler returns `err.stack` when `NODE_ENV` is not `production`. Staging leaks file paths and library versions.",
    impact="- Information that helps an attacker plan other attacks.",
    attack="1. Send a malformed JSON body to any route on staging.",
    affectedCode="- `src/middleware/errors.ts:9`",
    remediation="- Return a fixed message and log the stack on the server.",
    verification={"by": "ref-config", "verdict": "Confirmed", "summary": "Staging runs with NODE_ENV=staging.", "corrections": ""},
)
add(
    id="ACME-SEC-010",
    title="Audit log does not record staff role changes",
    vector="",
    deployments=ALL, environments=env(),
    status="Confirmed",
    cwe=[{"id": 778, "name": "Insufficient Logging"}],
    component="Audit log", area="logging", raisedBy=1, roadmap="later", effort="S",
    summary="Granting or removing the staff role writes no audit entry. This breaks the ACME logging policy but has no security impact on its own.",
    affectedCode="- `src/services/staff-service.ts:73`",
    remediation="- Write an audit entry with actor, target and old and new role.",
    verification=None,
)

requirements = deployment_requirements(meta["deployments"])
for f in F:
    envs = {k: f["environments"][k]["modified"] for k in f["deployments"]}
    f["severity"], f["cvss"] = headline(f["vector"], envs, requirements)
    f["baseCvss"] = score(f["vector"]) if f["vector"] else 0.0
    if not f["originalSeverity"]:
        f["originalSeverity"] = f["severity"]
    f["sources"] = []

(DATA / "meta.json").write_text(json.dumps(meta, indent=1))
(DATA / "findings.json").write_text(json.dumps(F, indent=1))
(DATA / "glossary.json").write_text(json.dumps([
    {"term": "CVSS", "aliases": [], "definition": "Common Vulnerability Scoring System, a standard 0 to 10 score for how severe a flaw is."},
    {"term": "Base score", "aliases": [], "definition": "The CVSS score of the flaw itself, before any deployment is taken into account."},
    {"term": "Environmental score", "aliases": [], "definition": "The CVSS score for one deployment, from the Base vector, the deployment's security requirements and its modified metrics. The severity of an issue is the band of its highest Environmental score."},
    {"term": "IDOR", "aliases": ["insecure direct object reference"], "definition": "A flaw where changing an ID in a request gives access to a record that belongs to someone else."},
    {"term": "webhook", "aliases": [], "definition": "A request that an outside service sends to the application when something happens, such as a payment."},
]))

S = {}
S["executive-summary"] = """This is a sample report for a fictional system. It shows the output of the security-review skill.

## Key points

- ACME Orders has **two Critical issues** that an attacker can use today without an account: SQL injection in the public catalogue search (ACME-SEC-002) and unsigned payment callbacks (ACME-SEC-003).
- Any customer can download every invoice in the system (ACME-SEC-001). This was reproduced on a local instance.
- Sign-in, sessions and the shared `acme-auth` library are sound apart from the reset and rate-limit issues below.
- All Critical and High issues have small, local fixes. Each takes under a day.

## Deployments

| Deployment | Highest severity | Notes |
|---|---|---|
| Production | Critical | Open self-registration makes ACME-SEC-001 reachable by anyone. |
| Staging | Critical | Also leaks stack traces (ACME-SEC-009). |
| Developer | High | Payment callbacks go to the sandbox, so ACME-SEC-003 has no impact here. |

## Issues that matter most

1. **Database access without signing in (ACME-SEC-002).** The search sort field goes straight into SQL. An attacker can read customer data and change prices.
2. **Free goods (ACME-SEC-003).** Anyone can tell the system that an order is paid.
3. **Every invoice is public to customers (ACME-SEC-001).** Changing one number in the invoice link shows another customer's name, address and order.
4. **Staff session takeover through order notes (ACME-SEC-004).** A customer note can act as the staff member who reads it, including refunds.

## What to do first

1. Fix ACME-SEC-002, ACME-SEC-003 and ACME-SEC-001 this week and deploy to production.
2. Check the access logs for sequential invoice downloads and unsigned webhook calls since the routes went live.
3. Fix the remaining High and Medium issues before the 2026.04 release.
"""
S["scope-and-method"] = """## Branches reviewed

| Branch | Commit | Role |
|---|---|---|
| main | 4f2c9e1 | Main branch, deployed to staging |
| release/2026.03 | b81d07a | Production release branch |

## Also reviewed

| Item | Version or commit | Why |
|---|---|---|
| acme-auth | 3.4.1 | Shared session and SSO library |

## Method

1. Split 41,200 lines of code into 9 reviewer scopes.
2. Ran static tools and read every line of every scope.
3. Analysed 10 cross-cutting concerns.
4. Merged and refuted every finding with independent agents.

## Agents, models and tools

- 9 reviewers, 10 analysts, 6 refuters: strong model.
- 2 triage and data agents: balanced model.

| Tool | Version | Scanned | Configuration |
|---|---|---|---|
| semgrep | 1.112.0 | All branches | Default rules |
| gitleaks | 8.24.0 | Full history | Default |
| osv-scanner | 2.0.1 | Lock files | Default |

## Coverage

Reviewers read all 41,200 lines. Analysts covered all 10 built-in concerns.

## Limitations

- No live testing of production or staging.
- Infrastructure code in `ops/` was out of scope.
"""
S["roadmap"] = """Total effort: about 6 days.

## Now {#now}

1. Parameterise the search sort field. ACME-SEC-002. S.
2. Verify payment callback signatures. ACME-SEC-003. S.
3. Add the owner check to invoice routes. ACME-SEC-001. S.

## Before release {#before-release}

1. Render order notes as text. ACME-SEC-004. S.
2. Expire reset tokens. ACME-SEC-005. S.
3. Add the owner check to shipment routes. ACME-SEC-006. S.

## Next {#next}

1. Escape CSV exports. ACME-SEC-007. S.
2. Rate-limit sign-in. ACME-SEC-008. M.

## Later {#later}

1. Hide stack traces on staging. ACME-SEC-009. S.
2. Log staff role changes. ACME-SEC-010. S.
"""
S["static-results"] = """| Tool | Raw | True positive | False positive | Test only |
|---|---|---|---|---|
| semgrep | 84 | 3 | 71 | 10 |
| gitleaks | 6 | 0 | 2 | 4 |
| osv-scanner | 5 | 2 | 3 | 0 |

- semgrep found ACME-SEC-002 and ACME-SEC-004.
"""
S["dependencies"] = """No advisory is reachable from a public route.

| Package | Version | Advisory | Upstream severity | Fixed in | Runs in | Branches |
|---|---|---|---|---|---|---|
| multer | 1.4.5 | CVE-2025-47935 | High | 2.0.0 | Server | main, release |
"""
S["no-findings"] = """## Sessions

- Cookies are `HttpOnly`, `Secure` and `SameSite=Lax` in `acme-auth`.

## File uploads

- Uploads go to object storage with random names and fixed content types.
"""
S["access-matrix"] = """Legend: Y allowed, N denied, O own records only.

| Route | Anonymous | Customer | Staff | Admin |
|---|---|---|---|---|
| `GET /api/catalogue/search` | Y | Y | Y | Y |
| `GET /api/invoices/:id/pdf` | N | Y (should be O) | Y | Y |
| `POST /api/refunds` | N | N | Y | Y |
"""
S["severity-method"] = """Each issue has one CVSS 3.1 Base score and one Environmental score per deployment.

| Short name | Deployment | Requirements |
|---|---|---|
| Production | Production (orders.acme.example) | CR:H/IR:H/AR:M |
| Staging | Staging (staging.orders.acme.example) | CR:M/IR:M/AR:L |
| Developer | Developer machines | CR:L/IR:M/AR:L |
"""
for k, v in S.items():
    (DATA / "sections" / f"{k}.md").write_text(v)

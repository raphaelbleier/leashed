---
name: hunt-injection
description: Server-side injection with harmless discriminating probes - SQL, NoSQL, template and code evaluation (including error-based), OS command, XXE, path traversal and unsafe deserialization. Each class has a precondition, a minimal request, a proof bar, a negative control and a stop rule. Use when input of our own reaches a query, template, shell, XML parser, file path or serialized object on an in-scope server.
---

# Hunt injection

The goal is to show that the server interprets our input, then stop. Status of this skill: **not lab-tested**; the probes are standard techniques that have not been run against `eval/`.

## Rules for every class

- Own accounts and own objects. Prefer read endpoints. Never put a condition into a write, update or delete request that could match rows other than our own.
- At most about 10 requests per parameter, one variant each, at the normal rate limit. No scanners, no payload lists.
- No data extraction, no time delays, no resource-exhaustion payloads, no file writes, no reverse shells.
- A WAF or bot block page ends that payload class for the target (hunt-high §5b). No encodings to get past it.
- A difference counts only if it repeats: send the pair twice.
- A blind result (no in-band signal) stays a lead. A callback proof needs the engagement's `oob` capability (docs/operating-rules.md).

## 1. SQL

- **Precondition:** a parameter that plausibly reaches a query (id, filter, sort, search).
- **Test:** numeric field: our own ID (say 42) versus `43-1`. String field: `<value>'` versus `<value>''`, then concatenation `<val>'||'<ue>` (MySQL: `<val>' '<ue>`, because `||` is a logical OR there). Split so that the second part starts with a letter: a leading non-zero digit would make the MySQL condition true for every row. Read endpoints only: `<value>' AND '1'='1` versus `' AND '1'='2`. Sort parameters: `(CASE WHEN 1=1 THEN <col_a> ELSE <col_b> END)`.
- **Proof:** the evaluated form returns the same object as the plain value, the false form returns nothing, both repeatably.
- **Negative control:** the same characters inside an inert value (a free-text field that is only stored) change nothing; a random string gives the "not found" answer, not the evaluated one.
- **Stop:** at the boolean pair. No `UNION`, no schema names, no `sqlmap`.
- **Rule fit:** OK.

## 2. NoSQL operators

The request shapes, the login proof and the `$regex` limit are in hunt-advanced T9. Precondition: JSON or bracket-style query input. Control: the same body with the operator as a literal string is rejected or matches nothing. Stop at one request that shows the operator was applied, on our own data. Rule fit: OK.

## 3. Template and code evaluation

- **Precondition:** a field that is rendered or evaluated server-side (templates, formulas, rules, exports).
- **Test, visible output:** arithmetic in each wrapper, `{{7919*6133}}` `${7919*6133}` `<%= 7919*6133 %>` `#{7919*6133}`; look for `48567227`.
- **Test, only errors visible:** one request with `(1/0).zxy.zxy` inside each wrapper. If the error changes to a division or attribute error, send one per-language expression whose error repeats our computed marker, for example Python `getattr("", "bbx"+str(7919*6133))`.
- **Proof:** the computed number appears in the output or in the error text.
- **Negative control:** plain text in the same field, and the same expression without a wrapper, produce neither number nor that error.
- **Stop:** at the arithmetic. A command only where the program asks for code-execution proof in writing.
- **Rule fit:** OK.
- **Source:** V. Korchagin, "Successful Errors", https://github.com/vladko312/Research_Successful_Errors (idea only).

## 4. OS command

- **Precondition:** a feature that hands input to a tool (converter, network check, archive, media processing, git import).
- **Test:** append one separator form at a time to an otherwise valid value: `;echo bb$((7919*6133))`, `|echo ...`, `$(echo ...)`, backticks.
- **Proof:** `bb48567227` in the response or in our own output file. The literal text means no execution.
- **Negative control:** the same value single-quoted, or with the separator replaced by a space, returns no number.
- **Stop:** at the marker. No `id`, no file reads, no `sleep` or `ping`.
- **Rule fit:** OK in band; blind needs oob.

## 5. XXE

- **Precondition:** we control XML the server parses (API body, SAML, SVG, office document, feed import). Try a JSON route with `Content-Type: application/xml` once.
- **Test:** an internal entity first: `<!DOCTYPE r [<!ENTITY a "bbx7919">]><r>&a;</r>`. Only if it expands, one external entity for a harmless local file (`file:///etc/hostname`), where the program accepts a file-read proof.
- **Proof:** expanded entity, then the file content, in a response or in our own object.
- **Negative control:** an undeclared entity errors or stays literal; the same document without DOCTYPE works as before.
- **Stop:** at one file. No entity expansion chains (denial of service), no internal hosts (that is hunt-ssrf).
- **Rule fit:** OK in band; external DTD or blind needs oob.

## 6. Path traversal

- **Precondition:** a file name or path in a parameter, upload, archive entry or template name.
- **Test:** on our own file, `./<name>` and `x/../<name>` (does the server normalise?). Then read a second own file that sits outside the requested folder. Only if that works and a system file is needed for the report: `/etc/hostname` once.
- **Proof:** the content of the file outside the folder, marker included.
- **Negative control:** the same depth with a non-existent name errors; the path without `..` for that second file is refused.
- **Stop:** at one file. Never write outside our own namespace, never read other users' files or application secrets.
- **Rule fit:** OK.

## 7. Unsafe deserialization

- **Precondition:** the client sends a serialized object or type name (`rO0AB` Java, `O:` PHP, `gASV` Python pickle, `__VIEWSTATE`, JSON with `$type` or `@class`).
- **Test:** change only the class or type name of our own object to a random non-existent one.
- **Proof:** the error or behaviour shows the server tried to resolve our name.
- **Negative control:** the untouched object works; truncated bytes give a generic parse error without our name.
- **Stop:** there. No gadget chains, no third-party payload generators against the target. Report as "client-controlled type resolution" and let the program ask for more.
- **Rule fit:** OK.

## Related

hunt-ssrf (XML and PDF fetches), hunt-advanced T9 and T16, hunt-jwt-crypto (`kid` injection), triage-validation before any write-up.

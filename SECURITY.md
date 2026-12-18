# Security policy

## Reporting a vulnerability in Leashed

Leashed is a set of guardrails. A bypass of a guard is a security bug.

Report it privately through GitHub security advisories on this repository (the "Report a vulnerability" button
under the Security tab). Do not open a public issue for a bypass. Include the guard, the input that gets past it,
and the version or commit. You will get an answer within 14 days.

Useful reports:

- a command or request that the scope guard, target guard or budget guard should refuse and does not
- a host form the scope matcher normalises wrongly
- a way to get a request past the enforcer or the TCP gate
- a credential pattern that evidence-pin leaves in a pinned copy

Known soft spots are listed in docs/threat-model.md. A report that only restates one of them is welcome as a
suggestion but is not a vulnerability.

## Using Leashed responsibly

Leashed does not grant any permission to test anything. Test only assets that a program lists as in scope and
only within its rules. See the responsible use section of the README.

## What this repository must never contain

No credentials, session data, researcher handles, personal e-mail addresses, report IDs or unresolved findings.
If you find any, report it as above.

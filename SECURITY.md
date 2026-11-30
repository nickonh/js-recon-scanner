# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | Yes       |

Only the latest release on the default branch receives fixes.

## Reporting a vulnerability in this extension

**Do not open a public issue for a security problem in JS Recon Scanner.**

Report it privately through GitHub Security Advisories:

https://github.com/nickonh/js-recon-scanner/security/advisories/new

Please include:

- the affected file and version or commit;
- a description of the impact (what an attacker gains, and under what conditions);
- reproduction steps, ideally a minimal page or fixture;
- any suggested fix, if you have one.

You can expect an initial acknowledgement on a best-effort basis, usually within 7 days. This is
a volunteer project: there is no SLA, no bug bounty and no monetary reward. If the report is
valid, you will be credited in the advisory unless you ask not to be.

Please give the maintainer a reasonable window to ship a fix before publishing details.

## Scope

In scope: the code in this repository (`chrome/`, `firefox/`) — for example unsafe HTML
rendering of AI or page-controlled data, secret leakage, permission abuse, prompt-injection
paths that change the tool's verdicts, or a crash caused by hostile input.

Out of scope:

- vulnerabilities in the websites you choose to scan (report those to their owners);
- the behavior, pricing or data handling of third-party AI providers;
- findings that require modifying the extension or the browser;
- missing hardening with no demonstrated impact;
- social engineering of the maintainer.

## Testing rules

Test only against your own browser profile and your own local fixtures. Do not test against
third-party systems, do not exfiltrate real data, and do not include live credentials, personal
data or client information in a report. Redact tokens as `AKIA…(20)`.

## Safe harbor

Good-faith research that follows this policy will not be pursued or reported. That safe harbor
does not cover testing of systems you do not own or lack permission to test.

# Contributing

Thanks for taking the time to report a bug, suggest a detection, or send a patch.

## Before you open an issue

- Search existing issues and discussions first.
- Use the issue templates. For a security problem **in this extension**, follow
  [SECURITY.md](SECURITY.md) instead of opening a public issue.
- Never paste live credentials, tokens, personal data or client information. Redact secrets as
  `AKIA…(20)` and replace hostnames you cannot share with `target.example`.
- Reports about false positives are welcome: include the matched string (redacted), the context
  around it, and why it is not a real finding. A small local fixture is the most useful artifact.

## Pull requests

1. Keep the change focused; one problem per pull request.
2. No build step and no new runtime dependencies: the extension is plain JavaScript loaded
   directly by the browser.
3. `chrome/` is the reference implementation. Files shared with Firefox (`shared/*.js`, popup,
   options, debug) must stay in sync; `background.js` differs by design (MV3 callbacks vs MV2
   promises), so logic changes must be applied to both files by hand.
4. Do not add telemetry, analytics, remote code loading or new host permissions without
   discussing it first in an issue.
5. Describe how you tested the change: browser and version, fixture or site, expected vs actual.
6. If your change affects detection patterns, say which pattern and include a true positive and a
   false positive case.

## Contributor License Grant

By submitting a contribution (code, documentation, tests, detection patterns or any other
material) you confirm that:

- you wrote it, or you have the right to submit it;
- it does not knowingly infringe anyone else's rights;
- you grant the project maintainer a perpetual, worldwide, non-exclusive, royalty-free,
  irrevocable license to use, reproduce, modify, distribute, sublicense and **relicense** your
  contribution as part of this project or a successor project;
- you keep your own copyright in your contribution.

Add a sign-off line to your commits:

```
Signed-off-by: Your Name <you@example.com>
```

This is a lightweight contributor license grant, not a copyright assignment. It keeps the
project able to change license or offer a commercial license later. It is not legal advice; if
you are contributing on behalf of an employer, make sure you are allowed to.

## Code style

Match the surrounding code: classic `var`/`function` globals in the extension runtime, no
`export` in files loaded by `importScripts`, small functions, Spanish UI strings, English code
comments where the file already does so. Avoid reformatting unrelated lines.

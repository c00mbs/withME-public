# Contributing to withME

Thanks for helping make user-owned memory real. Contributions of code, tests,
documentation, and honest issue reports are welcome.

## Development setup

Prerequisites: Node.js 22 or newer (withME uses the built-in `node:sqlite`).

```bash
npm install
npm run build
npm run check:release
npm test
```

## Pull requests

- Keep changes focused; one concern per pull request.
- Add or update tests for behaviour changes. The full suite must pass.
- Never weaken a security assertion to make a test green — fix the code, or
  document the honest limit in `docs/SECURITY.md`.
- No real personal data in fixtures, examples, or docs. Demo data is fictional.
- Update `CHANGELOG.md`, `SPEC.md`, and the README when behaviour or the API
  surface changes, and keep versions consistent (`npm run check:release`).

## Security reports

Please do not open a public issue for a vulnerability. See `SECURITY.md`.

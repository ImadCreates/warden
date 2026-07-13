# Emulator integration test

End-to-end proof that firewarden's `--write-tests` output is real: for each
vulnerability flavor, the generated spec must **fail (red)** against the
vulnerable rule — proving the hole exists and the spec detects it — and
**pass (green)** against the hardened rule that applying firewarden's
suggestion produces.

This lives in its own package so the main firewarden package keeps its lean
dependency set (`commander`, `picocolors`). The heavy test-only deps
(`firebase`, `@firebase/rules-unit-testing`, `firebase-tools`, `vitest`) are
installed only here.

## Run it

From the repo root (builds firewarden, installs these deps, runs the emulator):

```bash
npm run test:emulator
```

Or directly (requires the repo already built via `npm run build`):

```bash
cd test/emulator
npm install
npm test          # firebase emulators:exec --project demo-firewarden "node run.mjs"
```

Requires a JVM on PATH (the Firestore emulator is a Java process); the emulator
jar itself downloads automatically on first run.

## What it does

`run.mjs`, for each flavor in `fixtures/` (owner, tenant, unvalidated-write,
lockdown):

1. generates the spec with the built firewarden CLI,
2. deploys the **vulnerable** fixture and asserts the spec suite exits non-zero
   (red), having actually run,
3. deploys the matching **hardened** rules from `hardened/` and asserts the
   suite exits zero (green).

The hardened variants in `hardened/` are firewarden's own suggestions with the
`hasOnly([...])` field list filled in, as a developer would before shipping.

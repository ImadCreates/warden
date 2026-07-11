# Warden

Catch the open database rules that leak data in Firebase and Supabase apps. Warden finds the insecure rule, writes the hardened version, and generates the test that proves the fix.

> Most data leaks in fast-built apps are not exotic. They are `allow read, write: if true`, one tenant reading another tenant's rows, and treating "logged in" as "allowed." Warden finds those before your users do.

## Why

Row-level access misconfiguration is the single biggest source of data exposure in AI-built and fast-shipped apps. The existing scanners lean Supabase and stop at telling you something is wrong. Warden is Firestore-first, and it does the two things that actually save you time: it writes the corrected rule, and it writes the emulator test that fails on the old rule and passes on the new one. So you ship the fix with proof, not vibes.

Built after finding these exact holes in a live dispatch product. The fix work became the tool.

## Install

```bash
npm install -g warden
```

## Use

```bash
warden scan ./firestore.rules
```

Example output:

```
Warden  ./firestore.rules

CRITICAL  OPEN_ACCESS  /users/{userId}  line 5
  Any client, signed in or not, can read and write every document under /users.
  `if true` disables all access control.
  Suggested fix:
    allow read, write: if request.auth != null && request.auth.uid == userId;

HIGH  MISSING_TENANCY  /orders/{orderId}  line 11
  Any signed-in user can read any order. No owner or org check.
  Suggested fix:
    allow read: if request.auth != null
      && resource.data.orgId == request.auth.token.orgId;

2 issues  (1 critical, 1 high)  exit 1
```

In CI:

```yaml
# .github/workflows/warden.yml
- uses: your-org/warden@v0
  with:
    path: ./firestore.rules
    min-severity: high
```

## What it checks (v0)

Open read/write, public read, public write, blanket wildcard rules, authentication-mistaken-for-authorization, missing tenant isolation, and unvalidated writes. Precision over noise: if Warden is unsure, it stays quiet.

## Roadmap

- Supabase RLS scanning (tables without RLS, `USING (true)`, service-role exposure)
- Live probe mode (confirm exposure with the anon key)
- Auto-fix PRs

## License

MIT. Contributions welcome.

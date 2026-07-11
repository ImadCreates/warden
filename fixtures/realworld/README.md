# Real-world regression fixtures

Byte-identical captures of public `firestore.rules` files from real applications,
taken 2026-07-11 during the spec section-12 validation pass. The `.expected.json`
files are hand-verified ground truth for the calibrated detector set; they must
never be regenerated blindly from scanner output.

| Fixture | Source repo | Path in repo | App |
|---|---|---|---|
| excalidraw.rules | github.com/excalidraw/excalidraw | firebase-project/firestore.rules | Excalidraw whiteboard (excalidraw.com) |
| mamori-i-japan.rules | github.com/mamori-i-japan/mamori-i-japan-api | firebase.firestore.rules | Japan official COVID-19 contact-tracing backend |
| reach4help.rules | github.com/reach4help/reach4help | firebase/firestore.rules | Reach4Help mutual-aid platform |
| customerdb.rules | github.com/CustomerDB/app.customerdb.com | firestore.rules | CustomerDB SaaS |
| hoverboard.rules | github.com/gdg-x/hoverboard | firestore.rules | GDG conference platform (deployed for many DevFests) |

Notable hand-verified judgments encoded in the expected files:

- **excalidraw**: the open `get, write` on `/{document=**}` is a true positive
  (anyone holding a scene ID can overwrite the scene) — stays critical.
- **mamori-i-japan**: `request.auth.uid != null` read on
  `/prefectures/{prefectureId}/denormalizedForAppAccess/{prefectureId}` is
  broadcast data under a non-user parent key — correctly silent.
- **reach4help**: `/markers` is world-readable AND accepts anonymous creates, so
  the open read is reported at low (informational), not suppressed.
- **hoverboard**: the 30 open reads on write-locked conference content are
  suppressed (deliberate public content); the unconditional writes on
  `/notificationsSubscribers`, `/potentialPartners`, `/subscribers` stay critical
  (the `//allow create` comments show full `write` was shipped by accident);
  read-only collection-group wildcards report at medium.
- **customerdb**: thorough org-membership rules — zero findings (also the file
  that exposed the optional-trailing-semicolon parser gap fixed in M4).

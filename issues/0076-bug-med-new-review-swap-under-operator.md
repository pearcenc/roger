# 0076 — A different request can take over the review screen with Approve live

**Found:** Threat model code review at `222edb8` (static; not yet observed on a phone)
**Affects:** `Sources/Roger/RogerApp.swift`, `Sources/Roger/AppModel.swift`, `Sources/Roger/ApprovalControls.swift`, `Sources/Roger/ApprovalFeedback.swift`

## What happens

The main view chooses what to show by how many requests are pending, not by a
held selection: with exactly one request left it renders that request's review
directly (`RogerApp.swift:64-82`). When the request the operator is reading
goes away and one other remains, the other request's review appears in its
place. Its Approve control is live at once, with no settle delay
(`RogerApp.swift:414-420`, `ApprovalControls.swift:31-35`), and the screen
loses the "All requests" row, so the approval bar moves.

Three paths remove the request under review:

- It expires. `expire()` runs every second, removes it, clears the selection
  and writes only to `model.message`, which no view displays
  (`RogerApp.swift:224-227`, `AppModel.swift:735-753`).
- The operator decides it while one other is pending
  (`AppModel.swift:706-710`).
- A refresh finds the broker no longer lists it (`AppModel.swift:550-553`), so
  a broker can choose the moment.

No notice says the request changed. The dismissible approval notice appears
only when the operator's own action fails, names no request, and can sit above
the replacement review (`ApprovalFeedback.swift`, `RogerApp.swift:163-172`).
IOS-040 says the app "leaves the review, says why, and shows the remaining
queue"; on these paths it does not say why and goes straight to another review.

There is no swap while an SSH or secret deny sheet is open, because `busy` is
set. The sudo deny alert does not set it.

## Why it matters

An enrolled requester can time a second request against the first one's
deadline. A tap aimed at the request the operator read lands on one they did
not. Biometric authorization still gates the signature, but it identifies the
person, not the request, and two requests from the same requester can look
alike.

## What would close this

- When the request under review expires, is decided, or disappears, the app
  shows the queue (or an explicit interstitial) and names what happened. It
  does not present another request's review without an operator action.
- A newly presented review cannot be approved by a tap that began before it
  appeared.
- Any status or notice shown beside approval controls identifies the request
  it refers to.
- Regression coverage for the three removal paths with one other request
  pending, and the same cases added to the
  [device checks](../docs/testing/device.md) under #0053.

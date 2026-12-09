# 0053 — Verify the foreground approval queue on iPhone

**Found:** Operator reported that the same review reappeared after approval while Roger stayed open.
**Affects:** iPhone approval review and foreground queue refresh

## What happens

The foreground refresh fix has automated coverage for rejecting a response
from before an approval. The full review and biometric flow still needs
verification on a physical iPhone.

## Why it matters

An acknowledged request should stay out of the approval queue while the app
remains open. A separate pending request can look identical in the review.

## What would close this

- Follow the [foreground approval and retry checks](../docs/testing/device.md#ssh-and-broker-lifecycle)
  on a known phone build. Compare request IDs before and after acknowledgment
  and confirm there is no need to relaunch the app.
- Cancel biometric approval, interrupt broker delivery, and let an attempted
  approval expire. Verify that the review or queue explains what stopped the
  approval and that the delivery retry uses the saved decision.
- Verify that successful decisions show the broker acknowledgment in History
  and return to the queue. If a replacement opens automatically, follow the
  device checks in #0076.

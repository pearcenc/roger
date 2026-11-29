# 0036 — Prioritize the SSH approval review on iPhone

**Found:** Operator feedback during a phone-to-Docker SSH test
**Affects:** iOS SSH review and accessibility

## What happens

The SSH review gives key fingerprints and the certificate principal similar
visual weight to the destination and account. The decision controls are at
the bottom, and the requester's reason can take up much of the review.

## Why it matters

Operators should be able to identify the access being requested and find
both actions quickly, including with longer text or larger type.

## What would close this

- Pin the existing checkmark and X controls above the scrolling content.
  Center them with equal horizontal gaps. Put matching green Approve and red
  Deny text below the icons and retain their VoiceOver labels.
- Lead with the host, account, login window and plain-language source scope.
  Keep broad-source warnings visible in the summary.
- Show the enrolled requester and an expandable two-line reason preview.
  Keep the exact CIDRs, requester ID, key fingerprint and certificate
  principal in collapsed technical details.
- Preserve biometric approval, optional denial notes and decision retry.
  Verify on an iPhone that both actions stay visible when the reason expands,
  including at an accessibility text size.

## Outcome

The operator tested and accepted the revised SSH review on the physical
iPhone. The review pins the original icons and their color-matched labels
above the scrolling summary. The operator accepted closure based on that
walkthrough. The accessibility text-size variant has no separate observation.

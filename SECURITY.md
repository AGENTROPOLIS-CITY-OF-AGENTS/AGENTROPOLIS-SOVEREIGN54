# Security posture

Review-only. No network writes, execution or automatic authority restoration.
Use independently trusted Ed25519 public keys. Never trust keys embedded in untrusted bundles.
Use trusted directories without concurrent writers; filesystem races are not hardened.
Report findings privately to repository maintainers. No production admission until independent review, revocation, replay protection, signed receipts and rights checks are complete.

# TalkToMe Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Self-Activation Prevention**: A user creating or updating their own `/users/{userId}` document can NEVER set `subscriptionStatus: "active"`, extend `subscriptionExpiresAt`, or clear `isBlocked: true`. Only an Admin can modify subscription entitlements.
2. **Automatic Expiry Enforcement**: Active access to `/conversations/{userId}/messages`, `/calls`, `/exclusiveContent/{contentId}/protected`, and `/reviews` requires `user.subscriptionStatus == 'active' && user.subscriptionExpiresAt > request.time && user.isBlocked == false`.
3. **Unique UTR & Payment Integrity**: Every `/payments/{paymentId}` creation must start with `status == 'pending'`, match `request.auth.uid`, verify `email_verified == true`, and atomically create `/utrRegistry/{utrNumber}` in the same write batch so duplicate UTRs are rejected at the database layer.
4. **Strict Conversation Isolation**: `/conversations/{userId}` and its `/messages` subcollection can only be read/written by `{userId}` (when active & unblocked) or Admin. User A can never read or list User B's conversation or messages.
5. **Protected Exclusive Media**: Public `/exclusiveContent/{contentId}` holds only locked preview metadata; actual media URLs and full text reside in `/exclusiveContent/{contentId}/protected/media`, readable only by active subscribers or Admin.
6. **PII Isolation**: `/users/{userId}` contains `email`, `phone`, `dateOfBirth` and is readable strictly by `isOwner(userId) || isAdmin()`. `allow list` on `/users` is restricted strictly to `isAdmin()`.
7. **Admin Spoofing Guard**: Bootstrapped admin access checks both `request.auth.token.email == 'begumanju94@gmail.com'` AND `request.auth.token.email_verified == true`, or membership in `/admins/{uid}` managed only by existing Admins.
8. **Call Control Enforcement & Plan Tier Isolation**: Subscribers can only initiate `/calls/{callId}` when `user.subscriptionPlan == 'premium'` (₹1,999 Premium All Access, unexpired), `creatorProfile/main.callAvailability == 'available'`, and the requested call type (`voice` or `video`) is enabled. Plans `trial` (₹25), `monthly` (₹99), and `yearly` (₹999) unlock private chat only and are rejected from initiating calls.
9. **Canonical Plan Price Enforcement**: Creating `/payments/{paymentId}` validates exact plan-to-amount matching (`trial == 25`, `monthly == 99`, `yearly == 999`, `premium == 1999`).

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Self-Activated Subscription on Signup**: User creates `/users/uid1` with `subscriptionStatus: "active"`, `subscriptionPlan: "yearly"`. -> **DENIED**
2. **Privilege Escalation via User Update**: User updates `/users/uid1` with `affectedKeys: ['subscriptionStatus', 'subscriptionExpiresAt']`. -> **DENIED**
3. **Shadow Field Injection on Profile**: User creates `/users/uid1` with extra ghost field `isAdmin: true`. -> **DENIED**
4. **Pre-Approved Payment Fraud**: User creates `/payments/p1` with `status: "approved"`. -> **DENIED**
5. **Duplicate UTR Replay**: User creates `/payments/p2` reusing an existing `utrNumber` in `/utrRegistry/{utr}`. -> **DENIED**
6. **Cross-User Chat Snooping**: User B attempts `get` or `list` on `/conversations/userA/messages`. -> **DENIED**
7. **Expired Subscriber Sending Chat**: User with `subscriptionExpiresAt < request.time` creates message in `/conversations/userA/messages/m1`. -> **DENIED**
8. **Unverified Email Payment Submission**: User with `email_verified == false` creates `/payments/p1`. -> **DENIED**
9. **Locked Content Bypass**: Non-subscriber reads `/exclusiveContent/c1/protected/media`. -> **DENIED**
10. **Fake Review by Non-Subscriber**: Non-subscriber creates `/reviews/uid1` with `verifiedSubscriber: true, approved: true`. -> **DENIED**
11. **Admin Profile Tampering**: Non-admin user updates `/creatorProfile/main` or `/siteSettings/main`. -> **DENIED**
12. **ID Poisoning / Oversized String**: User creates `/reports/../../../etc` or injects a 500KB string into `subject`. -> **DENIED**
13. **Voice/Video Call on Non-Premium Plan**: Active `monthly` (₹99), `trial` (₹25), or `yearly` (₹999) subscriber creates `/calls/c1`. -> **DENIED**
14. **Payment Amount Tampering**: User creates `/payments/p_tamper` with `plan: "premium"` and `amount: 25`. -> **DENIED**

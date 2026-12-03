package dayward

import "time"

// Freshness policy for the legs that carry a timestamp (PROTOCOL.md §8.7).
//
// These two numbers are APPLICATION POLICY, not protocol constants. A
// conformant peer must tolerate any values another implementation picks; what
// is normative is that the check exists on legs 1 and 2 and uses a
// caller-supplied "now".
//
// The bounds are deliberately asymmetric rather than one symmetric window. A
// sent_at long in the past has a mundane explanation — a human took a while to
// open a forwarded link — so the max age is generous. A sent_at in the future
// has none beyond clock drift, so the tolerance is tight, but not zero, because
// the receiver's own clock is not trustworthy either and a slow local clock
// makes an honest message look future-dated.
const (
	DefaultMaxAge          = 72 * time.Hour
	DefaultFutureTolerance = 5 * time.Minute
)

// CheckFreshness applies the age and skew bounds. Exactly at either boundary is
// NOT a failure.
//
// Leg 3 has no freshness check and structurally cannot: ConnectAck has four
// fields and none of them is a timestamp. Do not invent one — adding it is a
// wire change, not a code change. Plan instead for an ack link minted months
// ago still arriving, and rely on the state-conditioned transition for replay.
//
// Practical warning for support: a device clock more than the future tolerance
// off makes every connect link report as expired, forever, no matter how many
// times it is re-minted. The two directions are returned distinguishably —
// ErrExpired and ErrSentInFuture (PROTOCOL.md §8.11) — even if your UI
// collapses them.
func CheckFreshness(sentAt Time, now time.Time, maxAge, futureTolerance time.Duration) error {
	t := sentAt.Time()
	if age := now.Sub(t); age > maxAge {
		return fail(ReasonExpired, "sent_at is older than the maximum age")
	}
	if skew := t.Sub(now); skew > futureTolerance {
		return fail(ReasonSentInFuture, "sent_at is further in the future than the tolerance allows")
	}
	return nil
}

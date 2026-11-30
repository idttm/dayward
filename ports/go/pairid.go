package dayward

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// DerivePairID computes the pairId of a relationship (PROTOCOL.md §4.1):
//
//	sorted = sort([didA, didB])                  // by UTF-8 byte value
//	pairId = HEX(SHA256(sorted[0] ‖ "|" ‖ sorted[1]))
//
// Sorting is what makes both devices agree without negotiating.
//
// It is not the mailbox address of an active pair; see MailboxAddress.
//
// This function does NOT validate its inputs, and that is on purpose: the
// derivation is frozen. It is persisted on every device and bound into every
// envelope key, and any change to it silently breaks every existing pair. Use
// DerivePairIDChecked in new code — the "|" join is
// ambiguous over arbitrary strings (derive("a|b","c") == derive("a","b|c")) and
// validating the inputs is what closes that, since the base58btc alphabet
// contains no "|" at all.
func DerivePairID(didA, didB string) string {
	first, second := didA, didB
	if strings.Compare(first, second) > 0 {
		first, second = second, first
	}
	sum := sha256.Sum256([]byte(first + "|" + second))
	return hex.EncodeToString(sum[:])
}

// DerivePairIDChecked validates both inputs as did:key strings (PROTOCOL.md
// §3.3, including both point-validation rules) and then derives the pairId.
// Prefer this everywhere.
func DerivePairIDChecked(didA, didB string) (string, error) {
	if err := ValidateDIDKey(didA); err != nil {
		return "", failCause(ReasonInvalidDID, "first argument is not a valid did:key", err)
	}
	if err := ValidateDIDKey(didB); err != nil {
		return "", failCause(ReasonInvalidDID, "second argument is not a valid did:key", err)
	}
	return DerivePairID(didA, didB), nil
}

// RedactPairID renders a pairId or a mailbox id for a log line. A mailbox id is
// a bearer capability: whoever holds it can read and write that mailbox, so it
// must never be logged in full (PROTOCOL.md §4.3). It also applies to a pairId,
// which names a relationship.
func RedactPairID(pairID string) string {
	if len(pairID) <= 8 {
		return "…"
	}
	return pairID[:8] + "…"
}

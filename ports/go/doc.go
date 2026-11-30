// Package dayward implements the verifiable core of the Dayward
// protocol, version 0.1: did:key identity, pairId and mailbox address
// derivation, the compact JWS profile with its five pinned purposes, the
// canonical wire encoding, the sealed envelope, the rdv-kc-v1 key confirmation,
// the one-scan pairing messages, and the human-carried link grammar.
//
// The package is transport-agnostic and application-agnostic. It holds no
// state, touches no clock unless you hand it one, and performs no I/O. The
// relay mailbox client lives in the sibling package
// github.com/idttm/dayward/ports/go/relay.
//
// # What the caller still owns
//
// Dayward places obligations on a receiver that no library can discharge:
// deduplication on (pair_id, message_id), the counter-round record, the
// finalize-to-proposal binding, a fresh availability check, and an affirmative
// human action before any irreversible effect. This package gives you the
// primitives and the validation; it does not give you a state machine, and it
// deliberately does not pretend the peer runs one.
//
// # Errors
//
// Every failure this package reports is an *Error carrying a stable Reason.
// Compare with errors.Is against the exported sentinels:
//
//	if errors.Is(err, dayward.ErrSmallOrderKey) { ... }
//
// or read the machine name with ReasonOf(err). Hostile input is refused with an
// error, never a panic.
package dayward

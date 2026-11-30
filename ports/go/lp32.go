package dayward

import (
	"crypto/subtle"
	"encoding/binary"
)

// lp32 encodes fields as U32BE(len) ‖ bytes, repeated, with NO separator byte
// anywhere (PROTOCOL.md §2.2).
//
// This encoding appears exactly three times in the protocol — the envelope AAD
// (§7.3), the key-confirmation HKDF info (§8.5.2) and the key-confirmation
// transcript (§8.5.3) — and all three are the same encoding. Do not add a
// separator to any of them, and do not build a new separator-joined
// construction anywhere: pairId's "|" join (§4) is frozen with a known
// ambiguity precisely because it shipped before this discipline existed.
//
// Lengths are UTF-8 BYTE counts, never character counts.
func lp32(fields ...[]byte) []byte {
	n := 0
	for _, f := range fields {
		n += 4 + len(f)
	}
	out := make([]byte, 0, n)
	var prefix [4]byte
	for _, f := range fields {
		binary.BigEndian.PutUint32(prefix[:], uint32(len(f)))
		out = append(out, prefix[:]...)
		out = append(out, f...)
	}
	return out
}

// bytesEqualConstantTime compares two byte strings without leaking where they
// first differ. Used for protected headers and confirmation tags.
func bytesEqualConstantTime(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

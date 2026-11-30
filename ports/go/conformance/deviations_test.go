package conformance

// deviations lists every place this port reports a machine reason different
// from the one a vector names, together with why. The accept/reject verdict is
// never deviated from — only the diagnostic string — and every hit is printed
// in the conformance summary.
//
// Keep this list short and keep it justified. A deviation that cannot be
// argued from the specification is a bug in this port, not an entry here.
var deviations = map[string]deviation{
	"links/reject_connect_accept_on_connect_path": {
		instead: []string{"invalid_header"},
		because: "links.json names this proof_of_possession_failed; jws.json " +
			"names the same refusal invalid_header for the identical purpose-swap " +
			"scenario one layer down (reject_connect_request_header_verified_as_connect_accept). " +
			"This port has one JWS layer and reports its one name, rather than a second, " +
			"link-level name for the same refusal.",
	},
}

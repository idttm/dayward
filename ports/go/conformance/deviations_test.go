package conformance

// deviations lists every place this port reports a machine reason different
// from the one a vector names, together with why. The accept/reject verdict is
// never deviated from — only the diagnostic string — and every hit is printed
// in the conformance summary.
//
// Keep this list short and keep it justified. A deviation that cannot be
// argued from the specification is a bug in this port, not an entry here.
//
// Empty since the 0.7 spec pass: links/reject_connect_accept_on_connect_path is
// now proof_of_possession_failed at the link layer (TRANSPORT.md §14.3 step
// 11), as the vector names it.
var deviations = map[string]deviation{}

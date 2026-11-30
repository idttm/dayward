// Package conformance runs the specification's test vectors against this port.
//
// The vectors are the authority for interoperability: where the prose and a
// vector disagree, the vector wins. Every set in Spec/vectors is loaded, every
// case in it is run as its own subtest so the report names it.
//
// A vector set with no registered runner FAILS the build, not skips it —
// unless it is named in declaredUnsupported, in which case (and only then) it
// is reported SKIPPED, loudly, with its case count and the recorded reason,
// rather than silently omitted. An absence of results must never read as a pass;
// see classifySetRunner.
package conformance

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Vector loading
// ---------------------------------------------------------------------------

// Set is one vectors/*.json file.
type Set struct {
	Name  string
	File  string
	Cases []*Case
	// Top holds the set's top-level members other than "cases", so a runner can
	// read the constants a set publishes alongside its executable content
	// (link hosts, HKDF salts, endpoint documentation).
	Top map[string]json.RawMessage
}

// Case is one entry of a set's "cases" array.
type Case struct {
	Name string
	Set  string
	raw  map[string]json.RawMessage
}

func loadSets(t *testing.T) []*Set {
	t.Helper()
	dir := os.Getenv("DAYWARD_VECTORS")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "Spec", "vectors")
	}
	entries, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("no vector files found under %q (set DAYWARD_VECTORS to override): %v", dir, err)
	}
	sort.Strings(entries)
	sets := make([]*Set, 0, len(entries))
	for _, path := range entries {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(data, &top); err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		var name string
		if err := json.Unmarshal(top["vector_set"], &name); err != nil || name == "" {
			t.Fatalf("missing or invalid vector_set in %s", path)
		}
		set := &Set{Name: name, File: filepath.Base(path), Top: top}
		if raw, ok := top["cases"]; ok {
			var cases []map[string]json.RawMessage
			if err := json.Unmarshal(raw, &cases); err != nil {
				t.Fatalf("parsing cases of %s: %v", path, err)
			}
			for _, c := range cases {
				var cname string
				if err := json.Unmarshal(c["name"], &cname); err != nil {
					t.Fatalf("case without a name in %s", path)
				}
				set.Cases = append(set.Cases, &Case{Name: cname, Set: name, raw: c})
			}
		}
		sets = append(sets, set)
	}
	return sets
}

// ---------------------------------------------------------------------------
// Case accessors
// ---------------------------------------------------------------------------

// Has reports whether the case carries key with a non-null value.
func (c *Case) Has(key string) bool {
	raw, ok := c.raw[key]
	return ok && string(raw) != "null"
}

// Str returns a required string member.
func (c *Case) Str(t *testing.T, key string) string {
	t.Helper()
	s, ok := c.OptStr(key)
	if !ok {
		t.Fatalf("case %q: missing string member %q", c.Name, key)
	}
	return s
}

// OptStr returns a string member, reporting false when it is absent or null.
func (c *Case) OptStr(key string) (string, bool) {
	raw, ok := c.raw[key]
	if !ok || string(raw) == "null" {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// Int returns a required integer member.
func (c *Case) Int(t *testing.T, key string) int64 {
	t.Helper()
	v, ok := c.OptInt(key)
	if !ok {
		t.Fatalf("case %q: missing integer member %q", c.Name, key)
	}
	return v
}

// OptInt returns an integer member, reporting false when absent or null.
func (c *Case) OptInt(key string) (int64, bool) {
	raw, ok := c.raw[key]
	if !ok || string(raw) == "null" {
		return 0, false
	}
	var v int64
	if json.Unmarshal(raw, &v) != nil {
		return 0, false
	}
	return v, true
}

// Bool returns a boolean member, defaulting to false.
func (c *Case) Bool(key string) bool {
	raw, ok := c.raw[key]
	if !ok {
		return false
	}
	var b bool
	_ = json.Unmarshal(raw, &b)
	return b
}

// B64 decodes a *_b64 member. VECTOR_FORMAT.md §1: every binary value in a
// vector file is base64url WITHOUT padding, whatever encoding the protocol
// itself uses for that field on the wire.
func (c *Case) B64(t *testing.T, key string) []byte {
	t.Helper()
	s := c.Str(t, key)
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("case %q: member %q is not unpadded base64url: %v", c.Name, key, err)
	}
	return b
}

// Expected returns "accept" or "reject".
func (c *Case) Expected(t *testing.T) string {
	t.Helper()
	return c.Str(t, "expected")
}

// Reason returns the reject reason the vector names, and whether the vector
// marks it advisory (VECTOR_FORMAT.md §4).
func (c *Case) Reason() (string, bool) {
	s, _ := c.OptStr("reason")
	return s, c.Bool("reason_advisory")
}

// ---------------------------------------------------------------------------
// Verdict checking
// ---------------------------------------------------------------------------

// reasonOf is set by the runners to this port's Reason extractor. It is a
// variable so the harness stays free of a dependency direction it does not
// need.
type reasonFunc func(error) string

// checkReject asserts that err is a refusal and that its machine reason
// matches what the vector names.
//
// The accept/reject verdict is always normative. The reason string is
// normative unless the case sets reason_advisory, or unless this port
// registers a documented deviation for it — every such deviation is printed in
// the final summary rather than quietly swallowed.
func checkReject(t *testing.T, c *Case, err error, reason reasonFunc) {
	t.Helper()
	if err == nil {
		t.Fatalf("case %q: expected reject, got accept", c.Name)
	}
	want, advisory := c.Reason()
	got := reason(err)
	if want == "" || got == want {
		return
	}
	if advisory {
		note(c, fmt.Sprintf("advisory reason: vector says %q, this port reports %q", want, got))
		return
	}
	if why, ok := deviations[c.Set+"/"+c.Name]; ok && why.accepts(got) {
		note(c, fmt.Sprintf("REASON DEVIATION: vector says %q, this port reports %q — %s", want, got, why.because))
		return
	}
	t.Fatalf("case %q: rejected for %q, vector expects %q (err: %v)", c.Name, got, want, err)
}

// checkAccept asserts that err is nil.
func checkAccept(t *testing.T, c *Case, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("case %q: expected accept, got reject: %v", c.Name, err)
	}
}

// deviation records a reason string this port reports in place of the one a
// vector names, with the justification. Nothing is silent: every hit is
// printed in the summary.
type deviation struct {
	instead []string
	because string
}

func (d deviation) accepts(got string) bool {
	for _, s := range d.instead {
		if s == got {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Result accounting
// ---------------------------------------------------------------------------

type tally struct {
	passed, failed, skipped int
	skipReason              string
}

var (
	results   = map[string]*tally{}
	order     []string
	notes     []string
	unhandled []string
)

func tallyFor(set string) *tally {
	tl, ok := results[set]
	if !ok {
		tl = &tally{}
		results[set] = tl
		order = append(order, set)
	}
	return tl
}

func note(c *Case, msg string) {
	notes = append(notes, fmt.Sprintf("%s/%s: %s", c.Set, c.Name, msg))
}

// ---------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------

// runners maps a vector set name to the function that executes one of its
// cases. A set with no entry here, and no entry in declaredUnsupported
// either, FAILS the build — see classifySetRunner and TestConformance.
var runners = map[string]func(t *testing.T, s *Set, c *Case){}

// declaredUnsupported names a vector set this port deliberately has not
// implemented yet, together with the reason. This is the ONLY way an
// unregistered set may report as a loud, honest SKIP rather than failing the
// build — see classifySetRunner. Adding a name here is a decision, made and
// reviewed like any other source change, not a gap that was simply never
// noticed; keep ports/README.md's own claims in sync with whatever is listed
// here.
var declaredUnsupported = map[string]string{}

// setDisposition is what TestConformance does with one vector set, decided by
// classifySetRunner.
type setDisposition int

const (
	// dispositionRun means the set has a registered runner and every case
	// should be executed as a subtest in the usual way.
	dispositionRun setDisposition = iota
	// dispositionSkipDeclared means the set has no runner but IS named in
	// declaredUnsupported: report it as a loud, reasoned skip.
	dispositionSkipDeclared
	// dispositionFailUndeclared means the set has no runner and is NOT
	// declared unsupported: this is the case that must fail the build rather
	// than silently pass as a skip.
	dispositionFailUndeclared
)

// classifySetRunner decides what TestConformance does with a vector set by
// name, given the current runners and declaredUnsupported. It is a pure
// function so the rule — an unregistered, undeclared set must never read as a
// pass — can be tested directly, without depending on Go test's own
// subtest/skip machinery or a nested `go test` invocation.
func classifySetRunner(name string) (setDisposition, string) {
	if _, ok := runners[name]; ok {
		return dispositionRun, ""
	}
	if reason, ok := declaredUnsupported[name]; ok {
		return dispositionSkipDeclared, reason
	}
	return dispositionFailUndeclared, ""
}

func TestConformance(t *testing.T) {
	sets := loadSets(t)
	validateInventory(t, sets)
	for _, s := range sets {
		tl := tallyFor(s.Name)
		switch disposition, reason := classifySetRunner(s.Name); disposition {
		case dispositionFailUndeclared:
			// An absence of results must never read as a pass: either register
			// a runner for the set, or add a reasoned entry to
			// declaredUnsupported.
			t.Errorf("%s: %d cases have no registered runner and are not declared "+
				"unsupported — implement it, or add a reasoned entry to "+
				"declaredUnsupported (see this file's package doc)", s.Name, len(s.Cases))
			tl.failed += len(s.Cases)
			unhandled = append(unhandled, fmt.Sprintf("%s (%d cases, UNDECLARED)", s.Name, len(s.Cases)))
			continue
		case dispositionSkipDeclared:
			tl.skipped += len(s.Cases)
			tl.skipReason = reason
			unhandled = append(unhandled, fmt.Sprintf("%s (%d cases)", s.Name, len(s.Cases)))
			t.Run(s.Name, func(t *testing.T) {
				t.Skipf("SET SKIPPED (declared unsupported): %s — %d cases NOT exercised (%s)", s.Name, len(s.Cases), reason)
			})
			continue
		}
		run := runners[s.Name]
		t.Run(s.Name, func(t *testing.T) {
			for _, c := range s.Cases {
				ran, skipped := false, false
				passed := t.Run(c.Name, func(t *testing.T) {
					ran = true
					defer func() { skipped = t.Skipped() }()
					run(t, s, c)
				})
				if !ran || skipped {
					tl.skipped++
					t.Errorf("case %s did not execute completely", c.Name)
				} else if passed {
					tl.passed++
				} else {
					tl.failed++
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// An unregistered set must fail, not skip
// ---------------------------------------------------------------------------

// TestUnregisteredUndeclaredSetFailsRatherThanSkips pins that rule. A name with
// no runner and no declaredUnsupported entry (a made-up name here) must classify
// as dispositionFailUndeclared, which TestConformance turns into a t.Errorf —
// never a silent skip.
func TestUnregisteredUndeclaredSetFailsRatherThanSkips(t *testing.T) {
	const madeUpName = "this_vector_set_name_will_never_exist_and_has_no_runner"
	if _, ok := runners[madeUpName]; ok {
		t.Fatalf("test setup invariant broken: %q must not have a registered runner", madeUpName)
	}
	if _, ok := declaredUnsupported[madeUpName]; ok {
		t.Fatalf("test setup invariant broken: %q must not be declared unsupported", madeUpName)
	}
	disposition, reason := classifySetRunner(madeUpName)
	if disposition != dispositionFailUndeclared {
		t.Fatalf("an unregistered, undeclared set must FAIL the build, not read as a pass or a quiet "+
			"skip — got disposition %v (reason %q)", disposition, reason)
	}
}

// One-scan is required for a full all-client release.
func TestOneScanHasRunner(t *testing.T) {
	if _, ok := runners["one_scan"]; !ok {
		t.Fatal("one_scan must be implemented")
	}
	if _, ok := declaredUnsupported["one_scan"]; ok {
		t.Fatal("one_scan cannot be excluded")
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	printSummary()
	if !receipt(code) && os.Getenv("DAYWARD_REQUIRE_FULL") == "1" {
		code = 1
	}
	os.Exit(code)
}

func printSummary() {
	var b strings.Builder
	fmt.Fprintf(&b, "\n=== Dayward conformance summary (Go port) ===\n")
	fmt.Fprintf(&b, "%-20s %8s %8s %8s\n", "set", "passed", "failed", "skipped")
	fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 47))
	var tp, tf, ts int
	sort.Strings(order)
	for _, name := range order {
		tl := results[name]
		fmt.Fprintf(&b, "%-20s %8d %8d %8d", name, tl.passed, tl.failed, tl.skipped)
		if tl.skipReason != "" {
			fmt.Fprintf(&b, "   <- SKIPPED: %s", tl.skipReason)
		}
		fmt.Fprintln(&b)
		tp, tf, ts = tp+tl.passed, tf+tl.failed, ts+tl.skipped
	}
	fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 47))
	fmt.Fprintf(&b, "%-20s %8d %8d %8d\n", "TOTAL", tp, tf, ts)
	if len(unhandled) > 0 {
		fmt.Fprintf(&b, "\nSETS NOT RUN (%d): %s\n", len(unhandled), strings.Join(unhandled, ", "))
	}
	if len(notes) > 0 {
		fmt.Fprintf(&b, "\nNotes (%d) — advisory reasons and documented deviations:\n", len(notes))
		sort.Strings(notes)
		for _, n := range notes {
			fmt.Fprintf(&b, "  * %s\n", n)
		}
	}
	fmt.Print(b.String())
}

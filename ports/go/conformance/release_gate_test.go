package conformance

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

var inventoryTotal int
var vectorsDigest string

// manifestPinned is set only after checkManifest has compared every pin.
var manifestPinned bool

func validateInventory(t *testing.T, sets []*Set) {
	t.Helper()
	names := map[string]bool{}
	h := sha256.New()
	dir := os.Getenv("DAYWARD_VECTORS")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "Spec", "vectors")
	}
	for _, set := range sets {
		if set.Name == "" || names[set.Name] || len(set.Cases) == 0 {
			t.Fatal("empty or duplicate vector set")
		}
		names[set.Name] = true
		cases := map[string]bool{}
		for _, c := range set.Cases {
			if c.Name == "" || cases[c.Name] {
				t.Fatal("empty or duplicate case name")
			}
			cases[c.Name] = true
		}
		inventoryTotal += len(set.Cases)
		raw, err := os.ReadFile(filepath.Join(dir, set.File))
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range [][]byte{[]byte(set.File), raw} {
			var size [8]byte
			binary.BigEndian.PutUint64(size[:], uint64(len(part)))
			h.Write(size[:])
			h.Write(part)
		}
	}
	for _, name := range []string{"did_key", "pair_id", "jws", "wire_encoding", "envelope", "key_confirmation", "links", "relay_http", "one_scan", "one_scan_receipt", "timestamps", "mailbox_address", "pair_secret", "pq_keys", "pq_carrier"} {
		if !names[name] {
			t.Fatalf("missing required set %s", name)
		}
	}
	vectorsDigest = hex.EncodeToString(h.Sum(nil))
	checkManifest(t, dir, sets, vectorsDigest)
}

// checkManifest fails the gate unless every set's case count and the digest of
// every vector file equal what Spec/vector_manifest.json pins. Re-pin on purpose
// with `python3 tools/interop/pin_vectors.py`.
func checkManifest(t *testing.T, dir string, sets []*Set, digest string) {
	t.Helper()
	path := os.Getenv("DAYWARD_VECTOR_MANIFEST")
	if path == "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(filepath.Dir(abs), "vector_manifest.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("vector manifest missing or unreadable: %v", err)
	}
	var manifest struct {
		Sets          map[string]int `json:"sets"`
		VectorsSHA256 string         `json:"vectors_sha256"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("vector manifest unreadable: %v", err)
	}
	if len(manifest.Sets) != len(sets) {
		t.Fatalf("vector sets differ from the pinned manifest: %d loaded, %d pinned", len(sets), len(manifest.Sets))
	}
	for _, set := range sets {
		pinned, ok := manifest.Sets[set.Name]
		if !ok || pinned != len(set.Cases) {
			t.Fatalf("%s: %d cases, manifest pins %d", set.Name, len(set.Cases), pinned)
		}
	}
	if manifest.VectorsSHA256 != digest {
		t.Fatalf("vectors_sha256 differs from the pinned manifest")
	}
	manifestPinned = true
	fmt.Printf("vector manifest: %d sets and the vectors digest match the pins\n", len(sets))
}
func receipt(code int) bool {
	passed, failed, unrun := 0, 0, 0
	for _, tl := range results {
		passed += tl.passed
		failed += tl.failed
		unrun += tl.skipped
	}
	if missing := inventoryTotal - passed - failed - unrun; missing > 0 {
		unrun += missing
	}
	full := code == 0 && inventoryTotal > 0 && passed == inventoryTotal && failed == 0 && unrun == 0 && vectorsDigest != "" && manifestPinned
	data, _ := json.Marshal(map[string]any{"schema": "dayward-conformance-gate/v1", "language": "go", "profile": "full", "scope": "profile", "ok": full, "full_conformance": full, "application_readiness": "not_assessed", "vectors_sha256": vectorsDigest, "totals": map[string]int{"total": inventoryTotal, "passed": passed, "failed": failed, "unrun": unrun}})
	fmt.Println("DAYWARD_RECEIPT " + string(data))
	return full
}

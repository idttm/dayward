package dayward

import "github.com/idttm/dayward/ports/go/internal/strictjson"

// ErrDuplicateJSONKey is returned when a JSON object contains the same decoded
// member name more than once. JSON escape spellings are decoded before the
// comparison, so `"a"` and `"\u0061"` are the same member.
//
// The protocol signs and authenticates bytes before decoding them. Resolving a
// repeated member with encoding/json's last-wins behaviour would let two
// implementations assign different meanings to those same authenticated bytes.
var ErrDuplicateJSONKey = strictjson.ErrDuplicateKey

// UnmarshalStrictJSON decodes data into destination and is stricter than
// encoding/json in four ways:
//
//   - duplicate object members are refused at every depth;
//   - invalid UTF-8 and unpaired \uD800-\uDFFF escapes are refused, where
//     encoding/json would substitute U+FFFD;
//   - arrays and objects may nest at most 128 levels;
//   - struct fields match a member by the exact json tag name. encoding/json
//     also accepts any case folding of the name, so it would read
//     "Display_Name" where every other implementation ignores an unknown key.
//
// Every protocol decoder in this package uses it.
//
// Exact matching covers structs, pointers to structs and slices of structs. A
// type with its own UnmarshalJSON or UnmarshalText decodes itself. Embedded
// struct fields are not promoted and the ",string" tag option is not supported.
func UnmarshalStrictJSON(data []byte, destination any) error {
	return strictjson.Unmarshal(data, destination)
}

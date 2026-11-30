// Package strictjson is the JSON reader behind dayward.UnmarshalStrictJSON and
// the relay client.
package strictjson

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// ErrDuplicateKey is dayward.ErrDuplicateJSONKey.
var ErrDuplicateKey = errors.New("duplicate JSON object member")

// maxDepth is the deepest nesting of arrays and objects a document may
// have. The scan below recurses once per level, and a Go stack overflow cannot
// be recovered, so the bound has to come before the recursion.
const maxDepth = 128

var (
	errTooDeep           = errors.New("invalid JSON: nested too deeply")
	errNotUTF8           = errors.New("invalid JSON: not UTF-8")
	errUnpairedSurrogate = errors.New("invalid JSON: unpaired surrogate escape")
)

// Unmarshal decodes data into destination under the rules documented on
// dayward.UnmarshalStrictJSON.
func Unmarshal(data []byte, destination any) error {
	if hasUnpairedSurrogateEscape(data) {
		return errUnpairedSurrogate
	}
	return UnmarshalRelay(data, destination)
}

// UnmarshalRelay is Unmarshal without the surrogate rule, for relay responses
// only. Anyone who can write to a mailbox can store a body holding an unpaired
// surrogate escape, and refusing the page would let that one row block every
// other row. The escape reads as U+FFFD, so the body is refused when it is
// decoded itself.
func UnmarshalRelay(data []byte, destination any) error {
	if !utf8.Valid(data) {
		return errNotUTF8
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return err
	}
	v := reflect.ValueOf(destination)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return json.Unmarshal(data, destination) // reports the caller's mistake
	}
	return decodeExact(data, v.Elem())
}

var (
	jsonUnmarshalerType = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshalerType = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// decodeExact decodes data into the addressable value v. Its null handling is
// encoding/json's: null empties a pointer or a slice and leaves a struct alone.
func decodeExact(data []byte, v reflect.Value) error {
	ptr := v.Addr()
	if ptr.Type().Implements(jsonUnmarshalerType) || ptr.Type().Implements(textUnmarshalerType) {
		return json.Unmarshal(data, ptr.Interface())
	}
	switch v.Kind() {
	case reflect.Pointer:
		if isNull(data) {
			v.SetZero()
			return nil
		}
		target := reflect.New(v.Type().Elem())
		if err := decodeExact(data, target.Elem()); err != nil {
			return err
		}
		v.Set(target)
		return nil

	case reflect.Struct:
		var members map[string]json.RawMessage
		if err := json.Unmarshal(data, &members); err != nil {
			return err
		}
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			if !field.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			raw, ok := members[name]
			if !ok {
				continue
			}
			if err := decodeExact(raw, v.Field(i)); err != nil {
				return err
			}
		}
		return nil

	case reflect.Slice:
		element := v.Type().Elem()
		for element.Kind() == reflect.Pointer {
			element = element.Elem()
		}
		if element.Kind() != reflect.Struct {
			return json.Unmarshal(data, ptr.Interface())
		}
		var items []json.RawMessage
		if err := json.Unmarshal(data, &items); err != nil {
			return err
		}
		if items == nil {
			v.SetZero()
			return nil
		}
		out := reflect.MakeSlice(v.Type(), len(items), len(items))
		for i, item := range items {
			if err := decodeExact(item, out.Index(i)); err != nil {
				return err
			}
		}
		v.Set(out)
		return nil

	default:
		return json.Unmarshal(data, ptr.Interface())
	}
}

func isNull(data []byte) bool {
	return string(bytes.TrimSpace(data)) == "null"
}

// hasUnpairedSurrogateEscape looks for a \uD800-\uDFFF escape that is not half
// of a pair. A backslash is legal JSON only inside a string, so no tokenizer is
// needed; a malformed escape is left to the parser to refuse.
func hasUnpairedSurrogateEscape(data []byte) bool {
	for i := 0; i < len(data); {
		if data[i] != '\\' {
			i++
			continue
		}
		unit, ok := unicodeEscape(data[i:])
		switch {
		case !ok:
			i += 2
		case unit >= 0xDC00 && unit <= 0xDFFF:
			return true
		case unit >= 0xD800 && unit <= 0xDBFF:
			low, ok := unicodeEscape(data[i+6:])
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 12
		default:
			i += 6
		}
	}
	return false
}

// unicodeEscape reads the \uXXXX escape at the start of b.
func unicodeEscape(b []byte) (uint16, bool) {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	var unit uint16
	for _, c := range b[2:6] {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		unit = unit<<4 | uint16(c)
	}
	return unit, true
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := scanValue(decoder, 0); err != nil {
		return err
	}
	// A second top-level value is invalid JSON. Keep this check here so the
	// preflight has the same complete-document boundary as json.Unmarshal.
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return errors.New("invalid JSON: trailing data")
		}
		return err
	}
	return nil
}

// scanValue reads one value. depth is the number of arrays and objects
// already open around it.
func scanValue(decoder *json.Decoder, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	if depth >= maxDepth {
		return errTooDeep
	}

	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("invalid JSON: object member name is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return ErrDuplicateKey
			}
			seen[key] = struct{}{}
			if err := scanValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("invalid JSON: object did not close")
		}
	case '[':
		for decoder.More() {
			if err := scanValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("invalid JSON: array did not close")
		}
	default:
		return errors.New("invalid JSON: unexpected delimiter")
	}
	return nil
}

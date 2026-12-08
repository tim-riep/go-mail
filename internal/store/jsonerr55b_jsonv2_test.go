//go:build goexperiment.jsonv2

package store

import (
	"encoding/json"
	"testing"
)

// TestJSONErrorTypeErrorWithCause: a type error with an inner syntax
// error is a type error (task 55). json.UnmarshalTypeError has the
// field Err only with JSONv2, so this case builds only there (task 55b,
// review 55-1 N1).
func TestJSONErrorTypeErrorWithCause(t *testing.T) {
	var v map[string]string
	syntax := json.Unmarshal([]byte(`{"a":x}`), &v)
	if _, ok := syntax.(*json.SyntaxError); !ok {
		t.Fatalf("no syntax error: %T", syntax)
	}
	err := &json.UnmarshalTypeError{Value: "secret", Field: "secret", Err: syntax}
	if got, want := JSONError([]byte(`{"a":1}`), err), "JSON value of the wrong type"; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}

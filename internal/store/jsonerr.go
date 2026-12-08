package store

import (
	"encoding/json"
	"strconv"
)

// JSONError describes err, an error of json.Unmarshal on data, without
// any part of data (task 54): a fixed kind and, for a syntax error, its
// byte offset. The text of err itself never leaves: since Go 1.27
// (encoding/json on JSONv2) a type error names the path down to the
// map key, and a syntax error in an escape quotes up to six input
// bytes. Keys and values of stored files can be addresses
// (addresses.json); Field, Value, map keys and input bytes are never
// part of the description.
//
// JSONError is safe for every error value (task 55): it looks at err
// only by its type, with a nil check for each case, and calls no method
// of an error it does not know. errors.As would call Unwrap and As
// along the chain, and a typed nil can panic there: since Go 1.27
// (*json.UnmarshalTypeError).Unwrap reads its receiver. json.Unmarshal
// returns its errors unwrapped; a wrapped error, a typed nil and any
// other error are "JSON not decodable".
func JSONError(data []byte, err error) string {
	switch e := err.(type) {
	case *json.SyntaxError:
		if e == nil {
			break
		}
		// Only the end of the input ends early, not a wrong last
		// octet (an offset counts the octet in error, so it is
		// len(data) as well). The text of encoding/json is compared
		// here and never passed on.
		if e.Offset >= int64(len(data)) && e.Error() == unexpectedEnd {
			return "JSON ends early"
		}
		return "JSON syntax error at byte offset " + strconv.FormatInt(e.Offset, 10)
	case *json.UnmarshalTypeError:
		if e == nil {
			break
		}
		return "JSON value of the wrong type"
	}
	return "JSON not decodable"
}

// unexpectedEnd is the text of the syntax error of encoding/json at the
// end of the input (the same in Go 1.26 and Go 1.27).
const unexpectedEnd = "unexpected end of JSON input"

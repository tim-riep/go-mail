package store

import (
	"encoding/json"
	"errors"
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
func JSONError(data []byte, err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se) && se != nil && se.Offset >= int64(len(data)):
		return "JSON ends early"
	case errors.As(err, &se) && se != nil:
		return "JSON syntax error at byte offset " + strconv.FormatInt(se.Offset, 10)
	case errors.As(err, &te):
		return "JSON value of the wrong type"
	}
	return "JSON not decodable"
}

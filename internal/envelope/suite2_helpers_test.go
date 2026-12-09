package envelope

// decodeTrailer decodes a trailer of suite 1, as the tests of suite 1
// did before suite 2 (version 1.5); the parser uses decodeTrailerFor
// with the suite of the preamble.
func decodeTrailer(data []byte) (*Trailer, error) { return decodeTrailerFor(data, Suite1) }

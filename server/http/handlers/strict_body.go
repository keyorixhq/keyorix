package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// errTrailingJSONData is decodeStrictJSONBody's refusal of bytes after the first
// JSON value (#5649).
var errTrailingJSONData = errors.New("unexpected data after JSON body")

// decodeStrictJSONBody decodes exactly one JSON value from r.Body into v and
// refuses anything after it: a second Decode must return io.EOF (trailing
// whitespace is fine). A request whose tail is ignored is a request the caller
// did not fully send, which a state-changing handler must not act on.
func decodeStrictJSONBody(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errTrailingJSONData
	}
	return nil
}

package httpx

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

// JSONBodyLimit is the body limit for JSON routes (the KYC upload has its own).
const JSONBodyLimit = 64 << 10

// DecodeJSON decodes exactly one JSON object from the request body into dst.
// It rejects a wrong content type, unknown fields (so extra fields such as
// "role" or "balance" can't be smuggled in), trailing data and oversize bodies.
// Field rules are checked afterwards with validate.Struct.
func DecodeJSON(r *http.Request, dst any) error {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return ErrBadRequest
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return ErrBadRequest
	}

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return decodeError(err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err != nil {
			return decodeError(err)
		}
		return ErrBadRequest // a second JSON value after the first
	}
	return nil
}

func decodeError(err error) error {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return ErrTooLarge
	}
	return ErrBadRequest
}

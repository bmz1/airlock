package core

import "errors"

// Domain sentinel errors mapped cleanly to HTTP status codes by the REST layer.
var (
	ErrInvalidInput = errors.New("invalid input")
	ErrConflict     = errors.New("conflict")
	ErrForbidden    = errors.New("forbidden")
)

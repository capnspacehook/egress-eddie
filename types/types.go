package types

import (
	"errors"

	"codeberg.org/miekg/dns"
)

var ErrLimitReached = errors.New("too many in-flight requests")

// RequestInfo is the base information from a DNS question in a request
// that is used to check that a DNS response has a matching question.
type RequestInfo struct {
	OriginalID   uint16
	OriginalName string

	ID uint16
	// Name is the raw question name from the request, fully qualified.
	Name             string
	Type             uint16
	Opcode           uint8
	Class            uint16
	RecursionDesired bool
}

func NewRequestInfo(req *dns.Msg) (RequestInfo, error) {
	q := req.Question[0]
	h := q.Header()
	if h == nil {
		return RequestInfo{}, errors.New("question header is nil")
	}

	return RequestInfo{
		ID:               req.ID,
		Name:             h.Name,
		Type:             dns.RRToType(q),
		Opcode:           req.Opcode,
		Class:            h.Class,
		RecursionDesired: req.RecursionDesired,
	}, nil
}

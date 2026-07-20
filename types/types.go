package types

import (
	"errors"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// RequestInfo is the base information from a DNS question in a request
// that is used to check that a DNS response has a matching question.
type RequestInfo struct {
	OriginalID   uint16
	OriginalName string

	ID     uint16
	Name   string
	Type   uint16
	Opcode uint8
	Class  uint16
}

func NewRequestInfo(req *dns.Msg, randomize bool) (RequestInfo, error) {
	q := req.Question[0]
	h := q.Header()
	if h == nil {
		return RequestInfo{}, errors.New("question header is nil")
	}

	// randomize the ID and question name if requested, this will help
	// detect blind spoofing attempts over UDP
	originalID := req.ID
	originalName := h.Name
	if randomize {
		req.ID = dns.ID()
		h.Name = dnsutil.Randomize(originalName)
	}

	return RequestInfo{
		OriginalID:   originalID,
		OriginalName: originalName,
		ID:           req.ID,
		Name:         h.Name,
		Type:         dns.RRToType(q),
		Opcode:       req.Opcode,
		Class:        h.Class,
	}, nil
}

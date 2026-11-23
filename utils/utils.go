package utils

import "codeberg.org/miekg/dns"

func AsciiLower(s string) string {
	i := 0
	for ; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			break
		}
	}
	if i == len(s) {
		return s
	}

	b := []byte(s)
	for ; i < len(b); i++ {
		if c := b[i]; 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}

	return string(b)
}

func DeepCloneMsg(m *dns.Msg) *dns.Msg {
	cp := m.Copy()
	// dns.Msg.Copy does a shallow copy, so we need to create new slices
	cp.Question = cloneRRs(m.Question)
	cp.Answer = cloneRRs(m.Answer)
	cp.Ns = cloneRRs(m.Ns)
	cp.Data = nil

	return cp
}

func cloneRRs(rrs []dns.RR) []dns.RR {
	rrsCopy := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		rrsCopy[i] = rr.Clone()
	}
	return rrsCopy
}

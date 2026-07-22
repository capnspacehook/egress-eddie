package egresseddie

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"go.uber.org/zap"
)

var (
	lowerOpcodeStrings   map[uint8]string
	lowerClassStrings    map[uint16]string
	lowerTypeStrings     map[uint16]string
	lowerRCodeStrings    map[uint16]string
	lowerEDNSCodeStrings map[uint16]string
)

func init() {
	lowerOpcodeStrings = make(map[uint8]string, len(dns.OpcodeToString))
	for k, v := range dns.OpcodeToString {
		lowerOpcodeStrings[k] = strings.ToLower(v)
	}
	lowerClassStrings = make(map[uint16]string, len(dns.ClassToString))
	for k, v := range dns.ClassToString {
		lowerClassStrings[k] = strings.ToLower(v)
	}
	lowerTypeStrings = make(map[uint16]string, len(dns.TypeToString))
	for k, v := range dns.TypeToString {
		lowerTypeStrings[k] = strings.ToLower(v)
	}
	lowerRCodeStrings = make(map[uint16]string, len(dns.RcodeToString))
	for k, v := range dns.RcodeToString {
		lowerRCodeStrings[k] = strings.ToLower(v)
	}
	lowerEDNSCodeStrings = make(map[uint16]string, len(dns.CodeToString))
	for k, v := range dns.CodeToString {
		lowerEDNSCodeStrings[k] = strings.ToLower(v)
	}
}

func netAddrToAddrPort(addr net.Addr) (netip.AddrPort, error) {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.AddrPort(), nil
	case *net.UDPAddr:
		return a.AddrPort(), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unknown address type %T", addr)
	}
}

func createResponse(req *dns.Msg, rcode uint16) *dns.Msg {
	resp := &dns.Msg{
		Data: make([]byte, 0, len(req.Data)),
	}
	dnsutil.SetReply(resp, req)
	resp.RecursionAvailable = true
	resp.Rcode = rcode

	return resp
}

func stripPrefixLabels(domain string) (string, int) {
	if domain == "" {
		return "", 0
	}

	var numFound int
	if domain[0] != '_' {
		return domain, 0
	}

	idx, end := dnsutil.Next(domain, 0)
	if end {
		return domain, 0
	}
	numFound++

	// max number of prefixed labels for all record types we support
	// is 2, but we want to know if more than 2 prefix labels were
	// found
	for range 2 {
		if domain[idx] != '_' {
			break
		}

		i, end := dnsutil.Next(domain, idx)
		if end {
			break
		}

		idx = i
		numFound++
	}

	return domain[idx:], numFound
}

// prepareDomainName removes a trailing dot and lowercases the domain
// name so it can be matched case-insensitively.
func prepareDomainName(domain string) string {
	if domain == "" {
		return ""
	}
	if domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}
	return strings.ToLower(domain)
}

func opcodeToString(qOpcode uint8) string {
	opcodeName, ok := lowerOpcodeStrings[qOpcode]
	if ok {
		return opcodeName
	}
	return "opcode" + strconv.Itoa(int(qOpcode))
}

func classToString(qClass uint16) string {
	className, ok := lowerClassStrings[qClass]
	if ok {
		return className
	}
	return "class" + strconv.Itoa(int(qClass))
}

func rrTypeToString(rrType uint16) string {
	typeName, ok := lowerTypeStrings[rrType]
	if ok {
		return typeName
	}
	return "type" + strconv.Itoa(int(rrType))
}

func rcodeToString(qRcode uint16) string {
	rcodeName, ok := lowerRCodeStrings[qRcode]
	if ok {
		return rcodeName
	}
	return "rcode" + strconv.Itoa(int(qRcode))
}

func ednsCodeToString(code uint16) string {
	if codeName, ok := lowerEDNSCodeStrings[code]; ok {
		return codeName
	}
	return "code" + strconv.Itoa(int(code))
}

func (f *filter) dropErrorFields(err error, dnsMsg *dns.Msg) []zap.Field {
	return dropErrorFields(err, dnsMsg, f.fullDNSLogging)
}

func (f *filter) dropReasonFields(reason error, dnsMsg *dns.Msg) []zap.Field {
	return dropReasonFields(reason, dnsMsg, f.fullDNSLogging)
}

func dropErrorFields(err error, dnsMsg *dns.Msg, fullDNSLogging bool) []zap.Field {
	return append([]zap.Field{zap.Error(err)}, dnsFields(dnsMsg, fullDNSLogging)...)
}

func dropReasonFields(reason error, dnsMsg *dns.Msg, fullDNSLogging bool) []zap.Field {
	var fields []zap.Field
	if s, ok := errors.AsType[*errorGate](reason); ok {
		// dedup errors, as there may be many duplicates
		errs := s.Unwrap()
		errStrs := make([]string, len(errs))
		for i, err := range errs {
			errStrs[i] = err.Error()
		}
		slices.Sort(errStrs)
		errStrs = slices.Compact(errStrs)

		fields = []zap.Field{zap.Strings("reasons", errStrs)}
	} else {
		fields = []zap.Field{zap.String("reason", reason.Error())}
	}
	return append(fields, dnsFields(dnsMsg, fullDNSLogging)...)
}

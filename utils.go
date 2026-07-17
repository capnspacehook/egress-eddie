package egresseddie

import (
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/florianl/go-nfqueue/v2"
	"go.uber.org/zap"
)

var (
	lowerOpcodeStrings   map[uint8]string
	lowerClassStrings    map[uint16]string
	lowerTypeStrings     map[uint16]string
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
	lowerEDNSCodeStrings = make(map[uint16]string, len(dns.CodeToString))
	for k, v := range dns.CodeToString {
		lowerEDNSCodeStrings[k] = strings.ToLower(v)
	}
}

func connIsEstablished(state uint32) bool {
	return state == stateEstablished || state == stateRelated || state == stateEstablishedReply || state == stateRelatedReply
}

func setVerdict(logger *zap.Logger, e enforcer, attr nfqueue.Attribute, v verdict, permissiveMode bool) {
	if v == ignoreVerdict {
		return
	}
	if permissiveMode {
		v = nfqueue.NfAccept
	}

	if err := e.SetVerdict(*attr.PacketID, int(v)); err != nil {
		logger.Error("setting verdict", zap.Error(err))
	}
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

func ednsCodeToString(code uint16) string {
	if codeName, ok := lowerEDNSCodeStrings[code]; ok {
		return codeName
	}
	return "code" + strconv.Itoa(int(code))
}

func (f *FilterManager) dropReasonFields(reason error, dnsMsg *dns.Msg) []zap.Field {
	return dropReasonFields(reason, dnsMsg, f.fullDNSLogging)
}

func (f *filter) dropReasonFields(reason error, dnsMsg *dns.Msg) []zap.Field {
	return dropReasonFields(reason, dnsMsg, f.fullDNSLogging)
}

func dropReasonFields(reason error, dnsMsg *dns.Msg, fullDNSLogging bool) []zap.Field {
	return append([]zap.Field{zap.String("reason", reason.Error())}, dnsFields(dnsMsg, fullDNSLogging)...)
}

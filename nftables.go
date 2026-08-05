package egresseddie

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

const (
	logPrefix    = "drop from filter %s: "
	logPrefixLen = len(logPrefix) - 2 // subtract the '%s'
)

type nftEnforcer struct {
	name string

	table  *nftables.Table
	logger *zap.Logger
}

type nftSubEnforcer struct {
	name string

	setV4 *nftables.Set
	setV6 *nftables.Set
}

type nftConn struct {
	nft    *nftables.Conn
	logger *zap.Logger
}

func InitNftables(config *Config) error {
	nft, err := nftables.New()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	table, err := findOrCreateTable(nft, config.TableName)
	if err != nil {
		return err
	}
	if err := createPortSet(config, nft, table); err != nil {
		return err
	}

	for _, filter := range config.Filters {
		for _, subFilter := range filter.SubFilters {
			name := createSetName(filter.Name, subFilter.Name)
			_, err = findOrCreateSet(table, name, false)
			if err != nil {
				return err
			}
			_, err = findOrCreateSet(table, name, true)
			if err != nil {
				return err
			}
			if err := createNFTChain(table, name); err != nil {
				return err
			}
		}
	}

	return nil
}

func findOrCreateTable(nft *nftables.Conn, name string) (*nftables.Table, error) {
	table, err := nft.ListTableOfFamily(name, nftables.TableFamilyINet)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			table = nft.AddTable(&nftables.Table{
				Name:   name,
				Family: nftables.TableFamilyINet,
			})
			if err := nft.Flush(); err != nil {
				return nil, fmt.Errorf("creating table %q: %w", name, err)
			}
			return table, nil
		}
		return nil, fmt.Errorf("finding nftables inet table %q: %w", name, err)
	}

	return table, nil
}

func createPortSet(config *Config, nft *nftables.Conn, table *nftables.Table) error {
	elems := make([]nftables.SetElement, 0, len(config.Filters))
	for _, opt := range config.Filters {
		elems = append(elems, nftables.SetElement{
			Key: binary.BigEndian.AppendUint16(nil, opt.ListenPort),
		})
	}

	set, err := nft.GetSetByName(table, listPortSetName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			set = &nftables.Set{
				Name:    listPortSetName,
				Table:   table,
				KeyType: nftables.TypeInetService,
			}
			if err := nft.AddSet(set, elems); err != nil {
				return fmt.Errorf("creating elements for listen port set %q: %w", listPortSetName, err)
			}
		} else {
			return fmt.Errorf("getting listen port set %q: %w", listPortSetName, err)
		}
	} else {
		// remove existing elements from set if it exists to prevent
		// stale ports from a previous config from sticking around
		nft.FlushSet(set)
		if err := nft.SetAddElements(set, elems); err != nil {
			return fmt.Errorf("creating elements for listen port set %q: %w", listPortSetName, err)
		}
	}

	if err := nft.Flush(); err != nil {
		return fmt.Errorf("adding elements to listen port set %q: %w", listPortSetName, err)
	}

	return nil
}

func findOrCreateSet(table *nftables.Table, name string, ipv6 bool) (*nftables.Set, error) {
	nft, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}

	setName := name
	var keyType nftables.SetDatatype
	if ipv6 {
		setName += "-v6"
		keyType = nftables.TypeIP6Addr
	} else {
		setName += "-v4"
		keyType = nftables.TypeIPAddr
	}

	var needCreate bool
	set, err := nft.GetSetByName(table, setName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			set = &nftables.Set{
				Table:      table,
				Name:       setName,
				KeyType:    keyType,
				HasTimeout: true,
			}
			if err := nft.AddSet(set, []nftables.SetElement{}); err != nil {
				return nil, fmt.Errorf("creating set %q: %w", setName, err)
			}
			needCreate = true
		} else {
			return nil, fmt.Errorf("getting set %q: %w", setName, err)
		}
	}

	if !needCreate {
		if !set.HasTimeout {
			return nil, fmt.Errorf("set %q has no timeout", setName)
		}
		if set.KeyType != keyType {
			return nil, fmt.Errorf("set %q has wrong key type", setName)
		}
		if set.Interval {
			return nil, fmt.Errorf("set %q has interval", setName)
		}
		if set.IsMap {
			return nil, fmt.Errorf("set %q is a map", setName)
		}

		return set, nil
	}

	if err := nft.Flush(); err != nil {
		return nil, fmt.Errorf("creating set %q: %w", setName, err)
	}

	return set, nil
}

func newNFTSets(table *nftables.Table, name string) (*nftables.Set, *nftables.Set, error) {
	setV4, err := findOrCreateSet(table, name, false)
	if err != nil {
		return nil, nil, err
	}
	setV6, err := findOrCreateSet(table, name, true)
	if err != nil {
		return nil, nil, err
	}

	return setV4, setV6, nil
}

func createNFTChain(table *nftables.Table, name string) error {
	nft, err := nftables.New()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	chainName := "filter_" + name
	chain, err := nft.ListChain(table, chainName)
	if err != nil {
		// TODO: use errors.Is when upstream wraps errors
		if strings.HasSuffix(err.Error(), "no such file or directory") {
			chain = &nftables.Chain{
				Name:  chainName,
				Table: table,
			}
			nft.AddChain(chain)
		} else {
			return fmt.Errorf("getting chain %q: %w", chainName, err)
		}
	} else {
		nft.FlushChain(chain)
	}

	nft.AddRule(newNFTAcceptRule(table, chain, name, false))
	nft.AddRule(newNFTAcceptRule(table, chain, name, true))
	nft.AddRule(newNFTLogDropRule(table, chain, name))

	if err := nft.Flush(); err != nil {
		return fmt.Errorf("recreating rules for chain %q: %w", chainName, err)
	}

	return nil
}

var ctStateNewExprs = []expr.Any{
	&expr.Ct{
		Register: 1,
		Key:      expr.CtKeySTATE,
	},
	&expr.Bitwise{
		SourceRegister: 1,
		DestRegister:   1,
		Len:            4,
		Mask:           []byte{0x8, 0x0, 0x0, 0x0}, // IP_CT_NEW
		Xor:            []byte{0x0, 0x0, 0x0, 0x0},
	},
	&expr.Cmp{
		Op:       expr.CmpOpNeq,
		Register: 1,
		Data:     []byte{0x0, 0x0, 0x0, 0x0},
	},
}

func newNFTAcceptRule(table *nftables.Table, chain *nftables.Chain, name string, ipv6 bool) *nftables.Rule {
	rule := &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{
				Key:      expr.MetaKeyNFPROTO,
				Register: 1,
			},
		},
	}

	proto := unix.NFPROTO_IPV4
	if ipv6 {
		proto = unix.NFPROTO_IPV6
	}
	rule.Exprs = append(rule.Exprs, &expr.Cmp{
		Op:       expr.CmpOpEq,
		Register: 1,
		Data:     []byte{byte(proto)},
	})

	offset := 16
	length := 4
	if ipv6 {
		offset = 24
		length = 16
	}
	rule.Exprs = append(rule.Exprs, &expr.Payload{
		OperationType:  expr.PayloadLoad,
		DestRegister:   1,
		SourceRegister: 0,
		Base:           expr.PayloadBaseNetworkHeader,
		Offset:         uint32(offset),
		Len:            uint32(length),
	})

	setName := name + "-v4"
	if ipv6 {
		setName = name + "-v6"
	}
	rule.Exprs = append(rule.Exprs, &expr.Lookup{
		SourceRegister: 1,
		SetName:        setName,
	})

	rule.Exprs = append(rule.Exprs, ctStateNewExprs...)
	rule.Exprs = append(rule.Exprs, &expr.Verdict{Kind: expr.VerdictAccept})

	return rule
}

func newNFTLogDropRule(table *nftables.Table, chain *nftables.Chain, name string) *nftables.Rule {
	return &nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: append(ctStateNewExprs,
			&expr.Log{
				Level: expr.LogLevelWarning,
				Key:   1<<unix.NFTA_LOG_PREFIX | 1<<unix.NFTA_LOG_LEVEL,
				Data:  []byte(fmt.Sprintf(logPrefix, name)),
			},
			&expr.Verdict{Kind: expr.VerdictDrop},
		),
	}
}

func newNFTEnforcer(name string, table *nftables.Table, logger *zap.Logger) *nftEnforcer {
	return &nftEnforcer{
		name:   name,
		table:  table,
		logger: logger,
	}
}

func (s *nftSubEnforcer) Name() string {
	return s.name
}

func (s *nftSubEnforcer) IPv4Set() *nftables.Set {
	return s.setV4
}

func (s *nftSubEnforcer) IPv6Set() *nftables.Set {
	return s.setV6
}

func (e *nftEnforcer) AddSubEnforcer(name string) (SubEnforcer, error) {
	combinedName := createSetName(e.name, name)
	setV4, setV6, err := newNFTSets(e.table, combinedName)
	if err != nil {
		return nil, err
	}

	return &nftSubEnforcer{
		name:  name,
		setV4: setV4,
		setV6: setV6,
	}, nil
}

func (e *nftEnforcer) Begin() (EnforcerBatch, error) {
	nft, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}
	return &nftConn{nft: nft, logger: e.logger}, nil
}

func (c *nftConn) Allow(se SubEnforcer, ipsToAllow map[netip.Addr]uint32) error {
	ipv4Elems := make([]nftables.SetElement, 0, len(ipsToAllow)/2)
	ipv6Elems := make([]nftables.SetElement, 0, len(ipsToAllow)/2)
	for ip, ttl := range ipsToAllow {
		if ttl == 0 {
			return fmt.Errorf("IP address %s has a zero TTL", ip)
		}

		if ip.Is4() {
			ipv4Elems = append(ipv4Elems, nftables.SetElement{
				Key:     ip.AsSlice(),
				Timeout: time.Duration(ttl) * time.Second,
			})
			c.logger.Debug("adding IPv4 addr", zap.String("sub.name", se.Name()), zap.Stringer("ip", ip), zap.Duration("ttl", time.Duration(ttl)*time.Second))
		} else {
			ipv6Elems = append(ipv6Elems, nftables.SetElement{
				Key:     ip.AsSlice(),
				Timeout: time.Duration(ttl) * time.Second,
			})
			c.logger.Debug("adding IPv6 addr", zap.String("sub.name", se.Name()), zap.Stringer("ip", ip), zap.Duration("ttl", time.Duration(ttl)*time.Second))
		}
	}

	if err := c.nft.SetAddElements(se.IPv4Set(), ipv4Elems); err != nil {
		return fmt.Errorf("creating IPv4 elements: %w", err)
	}
	if err := c.nft.SetAddElements(se.IPv6Set(), ipv6Elems); err != nil {
		return fmt.Errorf("creating IPv6 elements: %w", err)
	}

	return nil
}

func (c *nftConn) Commit() error {
	if err := c.nft.Flush(); err != nil {
		return fmt.Errorf("setting nftables set elements: %w", err)
	}
	return nil
}

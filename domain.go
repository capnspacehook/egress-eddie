package egresseddie

import (
	"errors"
	"fmt"

	"github.com/capnspacehook/egress-eddie/utils"
)

// ValidDomainName strictly checks a domain name and returns an error if
// it is invalid. It assumes the domain name is not a fully qualified
// domain name.
func ValidDomainName(dn string) error {
	if dn == "" {
		return errors.New("is empty")
	} else if len(dn) > 255 {
		return errors.New("exceeds 255 characters")
	}

	if dn[0] == '.' {
		return errors.New("starts with a dot")
	}

	labelLen := 0
	lastRune := rune(-1)
	underscorePrefixed := false
	for _, r := range dn {
		labelLen++

		if r == '-' {
			if labelLen == 1 {
				return errors.New("label starts with a dash")
			} else if labelLen == 2 && underscorePrefixed {
				return errors.New("label has a dash after an underscore")
			}
		} else if labelLen == 1 && r == '_' {
			lastRune = r
			underscorePrefixed = true
			continue
		}

		if r == '.' {
			if labelLen-1 > 63 {
				return errors.New("label exceeds 63 characters")
			} else if lastRune == '-' {
				return errors.New("label ends with a dash")
			} else if labelLen == 2 && lastRune == '_' {
				return errors.New("label contains only an underscore")
			} else if labelLen == 1 && lastRune == '.' {
				return errors.New("label is empty")
			}

			labelLen = 0
			underscorePrefixed = false
		} else if !validDomainRune(r) {
			return fmt.Errorf("contains illegal character %c", r)
		}

		lastRune = r
	}

	if labelLen > 63 {
		return errors.New("label exceeds 63 characters")
	} else if lastRune == '-' {
		return errors.New("label ends with a dash")
	} else if underscorePrefixed {
		return errors.New("last label starts with an underscore")
	}

	return nil
}

func validDomainRune(r rune) bool {
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
		return true
	}
	return false
}

// PrepareDomainName removes a trailing dot and lowercases the domain
// name so it can be matched case-insensitively.
func PrepareDomainName(domain string) string {
	if domain == "" {
		return ""
	}
	if domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}
	return utils.AsciiLower(domain)
}

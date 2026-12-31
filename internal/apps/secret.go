// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// secretFormat is an option's generate: setting as a package writes it.
type secretFormat struct {
	Format    string `yaml:"format"`
	Length    int    `yaml:"length"`
	MinLength int    `yaml:"min_length"`
	MaxLength int    `yaml:"max_length"`
	Bytes     int    `yaml:"bytes"`
	Prefix    string `yaml:"prefix"`
}

const (
	secretMinLength, secretMaxLength = 8, 512
	secretMinBytes, secretMaxBytes   = 16, 512
	secretMaxPrefix                  = 32
)

var (
	alnumValue = regexp.MustCompile(`^[A-Za-z0-9]*$`)
	hexValue   = regexp.MustCompile(`^[0-9A-Fa-f]*$`)
	uuidValue  = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// secretSpec checks a package's generate: setting for option name and returns it with every
// default filled in.
func secretSpec(name string, s secretFormat) (*protocol.AppSecretFormat, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("option %s: generate: "+format, append([]any{name}, a...)...)
	}
	out := protocol.AppSecretFormat{Format: s.Format, Prefix: s.Prefix}
	if len(s.Prefix) > secretMaxPrefix || strings.IndexFunc(s.Prefix, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return nil, bad("prefix must be at most %d printable characters without spaces", secretMaxPrefix)
	}
	lengths := s.Length != 0 || s.MinLength != 0 || s.MaxLength != 0
	switch s.Format {
	case protocol.AppSecretAlnum, protocol.AppSecretPassword:
		if s.Bytes != 0 {
			return nil, bad("%s takes length, not bytes", s.Format)
		}
		out.Length = cmp.Or(s.Length, 24)
		out.MinLength = cmp.Or(s.MinLength, out.Length)
		out.MaxLength = s.MaxLength
		if s.Format == protocol.AppSecretPassword && out.MinLength < 4 {
			return nil, bad("a password needs a min_length of at least 4")
		}
		if out.MinLength < 1 || out.MinLength > out.Length || (out.MaxLength != 0 && out.MaxLength < out.Length) {
			return nil, bad("min_length, length and max_length must be in increasing order")
		}
		if out.MaxLength > secretMaxLength {
			return nil, bad("max_length must be at most %d", secretMaxLength)
		}
	case protocol.AppSecretHex:
		if s.Bytes != 0 || s.MinLength != 0 || s.MaxLength != 0 {
			return nil, bad("hex takes only length, the exact number of digits")
		}
		out.Length = cmp.Or(s.Length, 64)
	case protocol.AppSecretBase64, protocol.AppSecretBase64URL:
		if lengths {
			return nil, bad("%s takes bytes, not a length", s.Format)
		}
		out.Bytes = cmp.Or(s.Bytes, 32)
		if out.Bytes < secretMinBytes || out.Bytes > secretMaxBytes {
			return nil, bad("bytes must be from %d to %d", secretMinBytes, secretMaxBytes)
		}
	case protocol.AppSecretUUID:
		if lengths || s.Bytes != 0 {
			return nil, bad("uuid takes no length or bytes")
		}
	default:
		return nil, bad("format must be alnum, hex, password, base64, base64url or uuid")
	}
	if out.Length != 0 && (out.Length < secretMinLength || out.Length > secretMaxLength) {
		return nil, bad("length must be from %d to %d", secretMinLength, secretMaxLength)
	}
	return &out, nil
}

// SecretDescription says in a few words what a value in format f looks like.
func SecretDescription(f protocol.AppSecretFormat) string {
	var d string
	switch f.Format {
	case protocol.AppSecretAlnum, protocol.AppSecretPassword:
		switch {
		case f.MaxLength == f.MinLength:
			d = fmt.Sprintf("exactly %d", f.MinLength)
		case f.MaxLength != 0:
			d = fmt.Sprintf("%d to %d", f.MinLength, f.MaxLength)
		default:
			d = fmt.Sprintf("at least %d", f.MinLength)
		}
		if f.Format == protocol.AppSecretAlnum {
			d += " letters and digits"
		} else {
			d += " characters with an upper-case letter, a lower-case letter, a digit and a symbol"
		}
	case protocol.AppSecretHex:
		d = fmt.Sprintf("exactly %d hexadecimal digits", f.Length)
	case protocol.AppSecretBase64:
		d = fmt.Sprintf("%d bytes in base64", f.Bytes)
	case protocol.AppSecretBase64URL:
		d = fmt.Sprintf("%d bytes in URL-safe base64", f.Bytes)
	case protocol.AppSecretUUID:
		d = "a UUID"
	}
	if f.Prefix != "" {
		d += fmt.Sprintf(", after %q", f.Prefix)
	}
	return d
}

// SecretFits reports whether value has format f.
func SecretFits(f protocol.AppSecretFormat, value string) bool {
	v, ok := strings.CutPrefix(value, f.Prefix)
	if !ok || strings.ContainsAny(v, "\r\n") {
		return false
	}
	switch f.Format {
	case protocol.AppSecretAlnum:
		return alnumValue.MatchString(v) && lengthFits(f, v)
	case protocol.AppSecretPassword:
		var upper, lower, digit, symbol bool
		for _, r := range v {
			switch {
			case r <= ' ' || r > '~':
				return false
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsLower(r):
				lower = true
			case unicode.IsDigit(r):
				digit = true
			default:
				symbol = true
			}
		}
		return upper && lower && digit && symbol && lengthFits(f, v)
	case protocol.AppSecretHex:
		return len(v) == f.Length && hexValue.MatchString(v)
	case protocol.AppSecretBase64:
		b, err := base64.StdEncoding.Strict().DecodeString(v)
		return err == nil && len(b) == f.Bytes
	case protocol.AppSecretBase64URL:
		b, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(v, "="))
		return err == nil && len(b) == f.Bytes
	case protocol.AppSecretUUID:
		return uuidValue.MatchString(v)
	}
	return false
}

func lengthFits(f protocol.AppSecretFormat, v string) bool {
	return len(v) >= f.MinLength && (f.MaxLength == 0 || len(v) <= f.MaxLength)
}

// SecretProblems lists each answer in s that does not have its field's format. An answer equal to
// the recorded one is not checked again, so an install made before its package asked for a format,
// or with a value typed before, keeps working and updating.
func SecretProblems(p Package, answers, recorded map[string]string) []string {
	var problems []string
	for _, f := range p.Fields {
		if f.Generate == nil {
			continue
		}
		v, ok := answers[f.Variable]
		if !ok || v == "" || (recorded != nil && recorded[f.Variable] == v) || SecretFits(*f.Generate, v) {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s must be %s; use Generate.", f.Label, SecretDescription(*f.Generate)))
	}
	return problems
}

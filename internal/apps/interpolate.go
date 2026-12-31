// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"cmp"
	"fmt"
	"strings"
)

const nameChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"

// ref is one Compose variable reference: $NAME or ${NAME[op arg]}, where op is :-, -, :? or ?.
// The escape $$ is a ref with no name.
type ref struct {
	end     int // index just past the reference
	name    string
	op, arg string
}

// nextRef parses the reference that starts at s[i], which is '$'.
func nextRef(s string, i int) (ref, error) {
	rest := s[i+1:]
	switch {
	case strings.HasPrefix(rest, "$"):
		return ref{end: i + 2}, nil
	case strings.HasPrefix(rest, "{"):
		depth := 0
		for j := i + 1; j < len(s); j++ {
			switch s[j] {
			case '{':
				depth++
			case '}':
				if depth--; depth == 0 {
					r, err := parseBraced(s[i+2 : j])
					r.end = j + 1
					return r, err
				}
			}
		}
		return ref{}, fmt.Errorf("unclosed ${ in %q", s)
	}
	name := rest[:len(rest)-len(strings.TrimLeft(rest, nameChars))]
	if !variableName.MatchString(name) {
		return ref{}, fmt.Errorf("invalid $ in %q; write $$ for a literal $", s)
	}
	return ref{end: i + 1 + len(name), name: name}, nil
}

func parseBraced(body string) (ref, error) {
	rest := strings.TrimLeft(body, nameChars)
	r := ref{name: body[:len(body)-len(rest)]}
	if !variableName.MatchString(r.name) {
		return ref{}, fmt.Errorf("invalid variable ${%s}", body)
	}
	for _, op := range []string{":-", ":?", "-", "?"} {
		if arg, ok := strings.CutPrefix(rest, op); ok {
			r.op, r.arg = op, arg
			return r, nil
		}
	}
	if rest != "" {
		return ref{}, fmt.Errorf("unsupported variable form ${%s}", body)
	}
	return r, nil
}

// eachRef calls fn for every variable reference in s, including those inside defaults.
func eachRef(s string, fn func(ref)) error {
	for i := strings.IndexByte(s, '$'); i >= 0; i = strings.IndexByte(s, '$') {
		r, err := nextRef(s, i)
		if err != nil {
			return err
		}
		if r.name != "" {
			fn(r)
			if err := eachRef(r.arg, fn); err != nil {
				return err
			}
		}
		s = s[r.end:]
	}
	return nil
}

// wholeRef reports whether s is exactly one variable reference.
func wholeRef(s string) (ref, bool) {
	if !strings.HasPrefix(s, "$") {
		return ref{}, false
	}
	r, err := nextRef(s, 0)
	return r, err == nil && r.name != "" && r.end == len(s)
}

// interpolate replaces every reference in s with its value; lookup reports whether a variable
// is set.
func interpolate(s string, lookup func(string) (string, bool)) (string, error) {
	var b strings.Builder
	for i := strings.IndexByte(s, '$'); i >= 0; i = strings.IndexByte(s, '$') {
		b.WriteString(s[:i])
		r, err := nextRef(s, i)
		if err != nil {
			return "", err
		}
		v, err := resolve(r, lookup)
		if err != nil {
			return "", err
		}
		b.WriteString(v)
		s = s[r.end:]
	}
	b.WriteString(s)
	return b.String(), nil
}

func resolve(r ref, lookup func(string) (string, bool)) (string, error) {
	if r.name == "" {
		return "$", nil
	}
	v, ok := lookup(r.name)
	if ok && !(v == "" && strings.HasPrefix(r.op, ":")) {
		return v, nil
	}
	switch r.op {
	case ":-", "-":
		return interpolate(r.arg, lookup)
	case ":?", "?":
		return "", fmt.Errorf("%s: %s", r.name, cmp.Or(r.arg, "needs a value"))
	}
	return "", fmt.Errorf("%s needs a value", r.name)
}

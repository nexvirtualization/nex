// SPDX-License-Identifier: AGPL-3.0-only
package appruntime

import (
	"errors"
	"path/filepath"
	"strings"
)

type Invocation struct{ Verb, ContainerID, Bundle, Log, LogFormat string }

func (i Invocation) CreatesContainer() bool { return i.Verb == "create" || i.Verb == "run" }

// ParseInvocation inspects only create/run arguments. Other verbs (including
// exec, state and delete) go straight to Debian runc with the original argv.
func ParseInvocation(args []string) (Invocation, error) {
	inv := Invocation{LogFormat: "text"}
	globalValues := map[string]bool{"--root": true, "--log": true, "--log-format": true, "--criu": true, "--rootless": true}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if !strings.HasPrefix(arg, "-") {
			inv.Verb = arg
			break
		}
		key, value, equals := strings.Cut(arg, "=")
		if globalValues[key] {
			if !equals {
				if len(args) == 0 {
					return inv, errors.New("missing global option value")
				}
				value = args[0]
				args = args[1:]
			}
			if key == "--log" {
				inv.Log = value
			}
			if key == "--log-format" {
				inv.LogFormat = value
			}
			continue
		}
		if key != "--debug" && key != "--systemd-cgroup" && key != "--help" && key != "--version" {
			return inv, errors.New("unknown runtime global option")
		}
	}
	if !inv.CreatesContainer() {
		return inv, nil
	}
	values := map[string]bool{"--bundle": true, "-b": true, "--console-socket": true, "--pid-file": true, "--preserve-fds": true}
	flags := map[string]bool{"--no-pivot": true, "--no-new-keyring": true, "--detach": true, "-d": true, "--no-subreaper": true, "--keep": true}
	positional := false
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" && !positional {
			positional = true
			continue
		}
		if !positional && strings.HasPrefix(arg, "-") {
			key, value, equals := strings.Cut(arg, "=")
			if values[key] {
				if !equals {
					if len(args) == 0 {
						return inv, errors.New("missing create option value")
					}
					value = args[0]
					args = args[1:]
				}
				if key == "--bundle" || key == "-b" {
					if inv.Bundle != "" || value == "" {
						return inv, errors.New("ambiguous bundle")
					}
					inv.Bundle = value
				}
			} else if !flags[key] {
				return inv, errors.New("unknown runtime create option")
			}
		} else {
			if inv.ContainerID != "" {
				return inv, errors.New("multiple runtime container IDs")
			}
			inv.ContainerID = arg
		}
	}
	if !containerID.MatchString(inv.ContainerID) {
		return inv, errors.New("invalid Docker runtime container ID")
	}
	if inv.Bundle == "" {
		inv.Bundle = "."
	}
	var err error
	inv.Bundle, err = filepath.Abs(inv.Bundle)
	return inv, err
}

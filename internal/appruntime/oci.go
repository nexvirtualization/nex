// SPDX-License-Identifier: AGPL-3.0-only
package appruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type object map[string]json.RawMessage

func decodeObject(raw []byte) (object, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("OCI object required")
	}
	o := object{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("OCI object key required")
		}
		if _, repeated := o[key]; repeated {
			return nil, fmt.Errorf("duplicate OCI field %s", key)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		o[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing OCI data")
	}
	return o, nil
}
func child(o object, key string) (object, error) {
	raw, err := field(o, key)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		return decodeObject(raw)
	}
	return object{}, nil
}

// runc decodes OCI structs case-insensitively. Reject aliases so a raw-map
// lookup cannot overlook device access that its decoder would accept.
func field(o object, key string) (json.RawMessage, error) {
	for name := range o {
		if name != key && strings.EqualFold(name, key) {
			return nil, fmt.Errorf("OCI field %s must use canonical spelling %s", name, key)
		}
	}
	return o[key], nil
}

func put(o object, key string, v any) { o[key], _ = json.Marshal(v) }

// Default Docker pseudo devices are not PCI grants. No other preexisting node
// or read/write rule may smuggle device access around the projection.
func baseline(major, minor int64) bool {
	return major == 1 && (minor == 3 || minor == 5 || minor == 7 || minor == 8 || minor == 9) || major == 5 && (minor == 0 || minor == 1 || minor == 2)
}

func patch(spec []byte, devices []Device) ([]byte, error) {
	if len(spec) > 4<<20 {
		return nil, errors.New("OCI spec exceeds bound")
	}
	root, err := decodeObject(spec)
	if err != nil {
		return nil, err
	}
	process, err := child(root, "process")
	if err != nil {
		return nil, err
	}
	rawUser, err := field(process, "user")
	if err != nil {
		return nil, err
	}
	var user struct{ UID, GID uint32 }
	if rawUser != nil {
		if err := json.Unmarshal(rawUser, &user); err != nil {
			return nil, err
		}
	}
	linux, err := child(root, "linux")
	if err != nil {
		return nil, err
	}
	resources, err := child(linux, "resources")
	if err != nil {
		return nil, err
	}
	var nodes, rules []json.RawMessage
	raw, err := field(linux, "devices")
	if err != nil {
		return nil, err
	}
	if raw != nil {
		if err = json.Unmarshal(raw, &nodes); err != nil {
			return nil, err
		}
	}
	raw, err = field(resources, "devices")
	if err != nil {
		return nil, err
	}
	if raw != nil {
		if err = json.Unmarshal(raw, &rules); err != nil {
			return nil, err
		}
	}
	byPath := map[string]Device{}
	for _, d := range devices {
		byPath[d.Path] = d
	}
	existing := map[string]bool{}
	for i, raw := range nodes {
		var n struct {
			Path         string
			Type         string
			Major, Minor int64
		}
		if err = json.Unmarshal(raw, &n); err != nil {
			return nil, err
		}
		if existing[n.Path] {
			return nil, errors.New("duplicate OCI device")
		}
		existing[n.Path] = true
		if n.Type != "c" {
			return nil, errors.New("unexpected OCI device type")
		}
		if d, ok := byPath[n.Path]; ok {
			if d.Major != n.Major || d.Minor != n.Minor {
				return nil, errors.New("OCI device conflicts with grant")
			}
			node, err := decodeObject(raw)
			if err != nil {
				return nil, err
			}
			put(node, "fileMode", uint32(0660))
			put(node, "uid", user.UID)
			put(node, "gid", user.GID)
			nodes[i], _ = json.Marshal(node)
		} else if !baseline(n.Major, n.Minor) {
			return nil, errors.New("the container asks for a device Nex has not approved")
		}
	}
	for _, raw := range rules {
		var r struct {
			Allow        bool
			Type         string
			Major, Minor *int64
			Access       string
		}
		if err = json.Unmarshal(raw, &r); err != nil {
			return nil, err
		}
		// runc treats an omitted type as "a", including mknod-only rules.
		if r.Allow && (r.Type == "a" || r.Type == "") {
			return nil, errors.New("the container asks for access to every device, which Nex does not allow")
		}
		if !r.Allow || !strings.ContainsAny(r.Access, "rw") {
			continue
		}
		allowed := false
		if r.Type == "c" && r.Major != nil {
			if r.Minor != nil && baseline(*r.Major, *r.Minor) {
				allowed = true
			}
			// Docker's standard devpts rule, unchanged.
			if *r.Major == 136 && r.Minor == nil {
				allowed = true
			}
			for _, d := range devices {
				if r.Minor != nil && *r.Major == d.Major && *r.Minor == d.Minor {
					allowed = true
					for _, access := range r.Access {
						if !strings.ContainsRune(d.Access, access) {
							allowed = false
						}
					}
				}
			}
		}
		if !allowed {
			return nil, errors.New("the container asks for device access Nex has not approved")
		}
	}
	for _, d := range devices {
		if !existing[d.Path] {
			raw, _ := json.Marshal(map[string]any{"path": d.Path, "type": "c", "major": d.Major, "minor": d.Minor, "fileMode": uint32(0660), "uid": user.UID, "gid": user.GID})
			nodes = append(nodes, raw)
		}
		present := false
		for _, raw := range rules {
			var rule struct {
				Allow        bool
				Type, Access string
				Major, Minor *int64
			}
			if err := json.Unmarshal(raw, &rule); err != nil {
				return nil, err
			}
			if rule.Allow && rule.Type == "c" && rule.Major != nil && rule.Minor != nil && *rule.Major == d.Major && *rule.Minor == d.Minor && rule.Access == d.Access {
				present = true
			}
		}
		if !present {
			raw, _ := json.Marshal(map[string]any{"allow": true, "type": "c", "major": d.Major, "minor": d.Minor, "access": d.Access})
			rules = append(rules, raw)
		}
	}
	if len(devices) == 0 {
		return spec, nil
	}
	put(linux, "devices", nodes)
	put(resources, "devices", rules)
	put(linux, "resources", resources)
	put(root, "linux", linux)
	out, err := json.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("OCI patch: %w", err)
	}
	return out, nil
}

// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"fmt"
	"regexp"
)

// ClusterTagColoursMax is how many tags one cluster may colour.
const ClusterTagColoursMax = 256

var tagColour = regexp.MustCompile(`^#[0-9a-f]{6}$`)

// ClusterTagColourRequest sets one tag's colour on the cluster master; an empty Colour clears it.
type ClusterTagColourRequest struct {
	ClusterID string `json:"cluster_id"`
	Tag       string `json:"tag"`
	Colour    string `json:"colour"`
}

func (v ClusterTagColourRequest) Valid() error {
	if v.ClusterID == "" {
		return errors.New("tag colour request names no cluster")
	}
	if !vmTag.MatchString(v.Tag) {
		return fmt.Errorf("tag %q must be 1 to 32 lowercase letters, digits or hyphens", v.Tag)
	}
	if v.Colour != "" && !tagColour.MatchString(v.Colour) {
		return errors.New("a tag colour must be # followed by six lowercase hex digits")
	}
	return nil
}

func ValidTagColours(m map[string]string) error {
	if len(m) > ClusterTagColoursMax {
		return fmt.Errorf("a cluster allows at most %d tag colours", ClusterTagColoursMax)
	}
	for tag, colour := range m {
		if !vmTag.MatchString(tag) || !tagColour.MatchString(colour) {
			return fmt.Errorf("tag colour %q: %q is invalid", tag, colour)
		}
	}
	return nil
}

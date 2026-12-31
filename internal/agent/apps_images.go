// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Application.Digests pins images to the last deployment even when upstream tags move.
// RefreshImages pins the offered digests so the next deploy needn't resolve tags again.
//
// The master checks tags through local Docker every six hours and on catalogue refresh
// at most every ten minutes because registries can count lookups against pull limits.
// Update offers live in memory and appear in the applications report. A new master checks again.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	appsImagesEvery         = 6 * time.Hour
	appsImagesCheckNowEvery = 10 * time.Minute
	appsImagesCallTimeout   = 20 * time.Second
	appsImagesChecking      atomic.Bool // one check at a time

	appsImagesMu   sync.Mutex
	appsImagesSeen appsImagesCheck

	// A registry may be a bracketed IPv6 address, as Docker reads references.
	appsImageRef       = regexp.MustCompile(`^(\[[0-9A-Fa-f:]+\](:[0-9]+)?/)?[A-Za-z0-9][A-Za-z0-9._/:-]{0,511}$`)
	appsRegistryDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// appsImagesCheck is the master's last registry check.
type appsImagesCheck struct {
	ClusterID string
	At        time.Time // when it started
	Error     string
	Apps      map[string]appsNewerImages // by application ID, only those with a newer image
}

// appsNewerImages are the digests the registry serves now for the tags that moved, and the pins
// they were compared with: once the application is deployed again they say nothing about it.
type appsNewerImages struct {
	Pinned map[string]string
	Newer  map[string]string
}

// appsImageDigest is the digest the registry serves for an image reference now, without pulling it.
// Docker answers with the same descriptor Swarm pins when it resolves a tag. The cluster's sign-in
// for the image's registry, if it has one, goes with the request.
func appsImageDigest(ctx context.Context, ref string, registries []protocol.AppRegistry) (string, error) {
	// A tag may hold "..", but a path segment of dots would leave Docker's distribution route.
	if !appsImageRef.MatchString(ref) || slices.ContainsFunc(strings.Split(ref, "/"), func(part string) bool { return part == "." || part == ".." }) {
		return "", fmt.Errorf("%q is not an image reference", ref)
	}
	ctx, cancel := context.WithTimeout(ctx, appsImagesCallTimeout)
	defer cancel()
	var answer struct {
		Descriptor struct {
			Digest string `json:"digest"`
		}
	}
	if err := dockerAPIAuth(ctx, http.MethodGet, "/distribution/"+ref+"/json", appsRegistryAuth(registries, ref), nil, &answer); err != nil {
		return "", err
	}
	if !appsRegistryDigest.MatchString(answer.Descriptor.Digest) {
		return "", errors.New("the registry answered without an image digest")
	}
	return answer.Descriptor.Digest, nil
}

// appsCheckImages checks each distinct pinned tag once per interval. Failed lookups
// contribute to the error count and message but never produce update offers.
func appsCheckImages(ctx context.Context, clusterID string, apps protocol.ClusterApps, every time.Duration) {
	if last := appsImagesLast(); last.ClusterID == clusterID && time.Since(last.At) < every {
		return
	}
	check := appsImagesCheck{ClusterID: clusterID, At: time.Now().UTC(), Apps: map[string]appsNewerImages{}}
	current := map[string]string{} // by reference; "" when the registry did not answer
	var failed []string
	var first error
	for _, app := range apps.Applications {
		newer := map[string]string{}
		for _, ref := range slices.Sorted(maps.Keys(app.Digests)) {
			digest, asked := current[ref]
			if !asked {
				var err error
				if digest, err = appsImageDigest(ctx, ref, apps.Registries); err != nil {
					failed = append(failed, ref)
					if first == nil {
						first = err
					}
				}
				current[ref] = digest
			}
			if digest != "" && digest != app.Digests[ref] {
				newer[ref] = digest
			}
		}
		if len(newer) > 0 {
			check.Apps[app.ID] = appsNewerImages{Pinned: maps.Clone(app.Digests), Newer: newer}
		}
	}
	if ctx.Err() != nil {
		// Keep existing offers but advance the timestamp to avoid retrying a slow registry immediately.
		appsImagesMu.Lock()
		if appsImagesSeen.ClusterID != clusterID {
			appsImagesSeen = appsImagesCheck{ClusterID: clusterID}
		}
		appsImagesSeen.At, appsImagesSeen.Error = check.At, "The last check did not finish in time."
		appsImagesMu.Unlock()
		return
	}
	var dial *net.OpError
	switch {
	case len(failed) == 0:
	case errors.As(first, &dial) && dial.Op == "dial":
		// Core reaches the registry through the master's own applications engine.
		check.Error = "The cluster master could not run the check; applications may be off on it."
	case len(failed) == 1:
		check.Error = fmt.Sprintf("Could not check %s: %v", failed[0], first)
	default:
		check.Error = fmt.Sprintf("Could not check %s and %d other images: %v", failed[0], len(failed)-1, first)
	}
	appsImagesMu.Lock()
	appsImagesSeen = check
	appsImagesMu.Unlock()
}

// appsCheckImagesSoon checks unless this master checked less than every ago, without holding up
// its caller: a slow registry must not delay the applications or the catalogue answer.
func appsCheckImagesSoon(clusterID string, apps protocol.ClusterApps, every time.Duration) {
	if !appsImagesChecking.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer appsImagesChecking.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		appsCheckImages(ctx, clusterID, apps, every)
	}()
}

func appsImagesLast() appsImagesCheck {
	appsImagesMu.Lock()
	defer appsImagesMu.Unlock()
	return appsImagesSeen
}

// appsNewerImagesFor is the key over the newer images the last check found for an application
// still pinned as it was then, or "" when it found none.
func appsNewerImagesFor(clusterID string, app protocol.Application) string {
	last := appsImagesLast()
	found, ok := last.Apps[app.ID]
	if last.ClusterID != clusterID || !ok || !maps.Equal(found.Pinned, app.Digests) {
		return ""
	}
	var lines strings.Builder
	for _, ref := range slices.Sorted(maps.Keys(found.Newer)) {
		lines.WriteString(ref + "@" + found.Newer[ref] + "\n")
	}
	return appsDigest(lines.String())
}

// appsOfferedDigests are the application's pins with the newer images the last check offered for
// them, or nil when it offered none for these pins.
func appsOfferedDigests(clusterID string, app protocol.Application) map[string]string {
	last := appsImagesLast()
	found, ok := last.Apps[app.ID]
	if last.ClusterID != clusterID || !ok || !maps.Equal(found.Pinned, app.Digests) {
		return nil
	}
	digests := maps.Clone(app.Digests)
	maps.Copy(digests, found.Newer)
	return digests
}

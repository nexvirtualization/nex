// SPDX-License-Identifier: AGPL-3.0-only
package updatehelper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/nexupdate"
)

const (
	maxMetadata = 1 << 20
	maxBundle   = 1 << 30
)

// bundleName is the file name of the controller-bundle payload; its version is the release version.
var bundleName = regexp.MustCompile(`^nex-controller-([0-9][0-9A-Za-z.+_-]{0,63})-linux-amd64\.tar\.gz$`)

// release is a verified controller-bundle release.
type release struct {
	version  string
	sequence int
	comp     nexupdate.Component
	src      nexupdate.Source
	trust    nexupdate.TrustDoc
}

// verify authenticates the channel's release the way Nex Core's update engine does: the pinned trust of the
// running release plus every persisted rotation, the channel pointer (signature, expiry, replay, floor) and the
// manifest it names. It ratchets the trust version, replay point and rollback floor only when all of it holds.
func (r *run) verify(ctx context.Context) (*release, error) {
	if r.st.InstalledSequence <= 0 {
		return nil, errors.New("the installed release sequence is not recorded, so a downgrade could not be ruled out; reinstall the Controller with the current install script")
	}
	h := r.h
	src := r.source()
	now := h.now()
	trust, err := nexupdate.LoadTrust(h.p(optDir, "current/share/trust.json"), h.updateDir())
	if err != nil {
		return nil, err
	}
	if trust.Version < r.st.TrustVersion {
		return nil, errors.New("the saved update signing keys are older than the ones already trusted; reinstall the Controller")
	}
	if trust, err = nexupdate.RefreshTrust(ctx, src, trust, h.updateDir(), now); err != nil {
		return nil, err
	}
	channel := r.cfg.Channel
	craw, err := src.Fetch(ctx, channel+"/channel.json", maxMetadata)
	if err != nil {
		return nil, err
	}
	csig, err := src.Fetch(ctx, channel+"/channel.sig", 128)
	if err != nil {
		return nil, err
	}
	ch, err := nexupdate.VerifyChannel(trust, craw, csig, channel, now)
	if err != nil {
		return nil, err
	}
	key := r.cfg.UpdatesURL + "\n" + channel
	seen := r.st.Replay[key]
	if ch.ChannelSerial < seen.Serial || ch.ChannelSerial == seen.Serial && seen.SHA != "" && ch.ManifestSHA256 != seen.SHA {
		return nil, errors.New("channel_replayed: channel.json is older than the one already accepted")
	}
	floor := max(r.st.RollbackFloor, ch.MinSequence)
	if ch.Sequence < floor {
		return nil, errors.New("below_rollback_floor: the release is below the rollback floor")
	}
	dir := "releases/" + strconv.Itoa(ch.Sequence) + "/"
	mraw, err := src.Fetch(ctx, dir+"manifest.json", maxMetadata)
	if err != nil {
		return nil, err
	}
	msig, err := src.Fetch(ctx, dir+"manifest.sig", 128)
	if err != nil {
		return nil, err
	}
	m, err := nexupdate.VerifyManifest(trust, mraw, msig, channel, ch.ManifestSHA256, now)
	if err != nil {
		return nil, err
	}
	if m.Sequence != ch.Sequence {
		return nil, errors.New("metadata_invalid: the manifest is for another sequence")
	}
	if m.Created.After(now) {
		return nil, errors.New("clock_behind: the clock is earlier than the release was created; set the clock first")
	}
	rel, err := bundleOf(m)
	if err != nil {
		return nil, err
	}
	if rel.sequence < r.st.InstalledSequence {
		return nil, fmt.Errorf("downgrade refused: release sequence %d is older than the installed %d", rel.sequence, r.st.InstalledSequence)
	}
	rel.src, rel.trust = src, trust
	if r.st.Replay == nil {
		r.st.Replay = map[string]replayPoint{}
	}
	r.st.Replay[key] = replayPoint{Serial: max(seen.Serial, ch.ChannelSerial), SHA: ch.ManifestSHA256}
	r.st.RollbackFloor = floor
	r.st.TrustVersion = max(r.st.TrustVersion, trust.Version)
	if err = r.saveState(); err != nil {
		return nil, err
	}
	return rel, nil
}

// bundleOf picks the one controller-bundle component of a verified manifest.
func bundleOf(m nexupdate.Manifest) (*release, error) {
	var found []nexupdate.Component
	for _, c := range m.Components {
		if c.Kind == "controller-bundle" {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		return nil, errors.New("metadata_invalid: the release must carry exactly one controller-bundle component")
	}
	c := found[0]
	match := bundleName.FindStringSubmatch(c.Name)
	if match == nil || !c.OnDemand || c.Bytes <= 0 || c.Bytes > maxBundle {
		return nil, errors.New("metadata_invalid: the controller-bundle component is invalid")
	}
	return &release{version: match[1], sequence: m.Sequence, comp: c}, nil
}

// checkBundleTrust refuses a release whose pinned trust.json is not one this helper already holds: the running
// release's pinned document, or a rotation that was verified and persisted. A bundle must not be able to
// replace the trust anchor that vouches for later bundles.
func (r *run) checkBundleTrust(releaseDir string, trust nexupdate.TrustDoc) error {
	bad := errors.New("the release carries a trust.json that is not part of the verified trust chain")
	raw, err := os.ReadFile(filepath.Join(releaseDir, "share", "trust.json"))
	if err != nil {
		return bad
	}
	doc, err := nexupdate.ParseTrust(raw)
	if err != nil || doc.Version > trust.Version {
		return bad
	}
	pinned, err := os.ReadFile(r.h.p(optDir, "current/share/trust.json"))
	if err != nil {
		return bad
	}
	if cur, err := nexupdate.ParseTrust(pinned); err == nil && cur.Version == doc.Version {
		if !bytes.Equal(pinned, raw) {
			return bad
		}
		return nil
	}
	persisted, err := os.ReadFile(filepath.Join(r.h.updateDir(), "trust."+strconv.Itoa(doc.Version)+".json"))
	if err != nil || !bytes.Equal(bytes.TrimSpace(persisted), bytes.TrimSpace(raw)) {
		return bad
	}
	return nil
}

// validateRelease checks an unpacked release is the one the manifest named and is runnable.
func (r *run) validateRelease(dir string, rel *release) error {
	b, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if err != nil || strings.TrimSpace(string(b)) != rel.version {
		return errors.New("the bundle's VERSION does not match the release")
	}
	for _, name := range []string{"bin/nex-controller", "share/trust.json", "lib/systemd/nex-controller.service", "lib/systemd/nex-controller-update.path", "lib/systemd/nex-controller-update.service"} {
		if info, err := os.Lstat(filepath.Join(dir, name)); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("the bundle lacks %s", name)
		}
	}
	if info, _ := os.Stat(filepath.Join(dir, "bin/nex-controller")); info.Mode().Perm()&0o100 == 0 {
		return errors.New("the bundle's nex-controller is not executable")
	}
	return r.checkBundleTrust(dir, rel.trust)
}

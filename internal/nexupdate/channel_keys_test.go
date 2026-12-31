// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// channelKeys is a trust document of a root key and three release keys: the stable key (valid for stable
// only), the development key (valid for dev only) and a legacy key whose entry has no channels field.
type channelKeys struct {
	trust                        TrustDoc
	stable, dev, legacy          ed25519.PrivateKey
	stablePub, devPub, legacyPub ed25519.PublicKey
}

func newChannelKeys(t *testing.T) channelKeys {
	t.Helper()
	var c channelKeys
	rootPub, _ := keyPair(t)
	c.stablePub, c.stable = keyPair(t)
	c.devPub, c.dev = keyPair(t)
	c.legacyPub, c.legacy = keyPair(t)
	stable := NewTrustKey("rel-stable", "release", c.stablePub, t0.Add(180*24*time.Hour))
	stable.Channels = []string{"stable"}
	dev := NewTrustKey("rel-dev", "release", c.devPub, t0.Add(180*24*time.Hour))
	dev.Channels = []string{"dev"}
	legacy := NewTrustKey("rel-legacy", "release", c.legacyPub, t0.Add(180*24*time.Hour))
	legacy.Channels = nil
	c.trust = TrustDoc{Format: 1, Version: 1, Keys: []TrustKey{NewTrustKey("root-1", "root", rootPub, t0.Add(365*24*time.Hour)), stable, dev, legacy}}
	return c
}

func signedChannel(t *testing.T, key ed25519.PrivateKey, channel string) (raw, sig []byte) {
	t.Helper()
	sum := sha256.Sum256([]byte("manifest"))
	raw, err := json.Marshal(Channel{Format: 1, Channel: channel, ChannelSerial: 1, Sequence: 2, ManifestSHA256: hex.EncodeToString(sum[:]), Expires: t0.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return raw, ed25519.Sign(key, raw)
}

func signedManifest(t *testing.T, key ed25519.PrivateKey) (raw, sig []byte) {
	t.Helper()
	raw, err := json.Marshal(Manifest{Format: 1, Sequence: 2, Label: "v2", Architecture: Architecture, Created: t0})
	if err != nil {
		t.Fatal(err)
	}
	return raw, ed25519.Sign(key, raw)
}

func TestReleaseKeyIsRestrictedToItsChannels(t *testing.T) {
	keys := newChannelKeys(t)
	for _, c := range []struct {
		name    string
		key     ed25519.PrivateKey
		channel string
		ok      bool
	}{
		{"stable key signs stable", keys.stable, "stable", true},
		{"dev key signs dev", keys.dev, "dev", true},
		{"dev key cannot sign stable", keys.dev, "stable", false},
		{"stable key cannot sign dev", keys.stable, "dev", false},
		{"a key with no channels field signs nothing: stable", keys.legacy, "stable", false},
		{"a key with no channels field signs nothing: dev", keys.legacy, "dev", false},
		{"nobody signs for an unnamed channel", keys.stable, "", false},
		{"nobody signs for a channel no key names", keys.stable, "beta", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, sig := signedChannel(t, c.key, c.channel)
			got, err := VerifyChannel(keys.trust, raw, sig, c.channel, t0)
			if c.ok != (err == nil) {
				t.Fatalf("channel.json: err = %v, want ok=%v", err, c.ok)
			}
			if err != nil {
				wantCode(t, err, "bad_signature")
			} else if got.Channel != c.channel {
				t.Fatalf("channel %q", got.Channel)
			}
			mraw, msig := signedManifest(t, c.key)
			_, err = VerifyManifest(keys.trust, mraw, msig, c.channel, "", t0)
			if c.ok != (err == nil) {
				t.Fatalf("manifest.json: err = %v, want ok=%v", err, c.ok)
			}
			if err != nil {
				wantCode(t, err, "bad_signature")
			}
		})
	}
}

func TestAKeyValidForTwoChannelsSignsBoth(t *testing.T) {
	keys := newChannelKeys(t)
	keys.trust.Keys[1].Channels = []string{"stable", "dev"}
	for _, channel := range []string{"stable", "dev"} {
		raw, sig := signedChannel(t, keys.stable, channel)
		if _, err := VerifyChannel(keys.trust, raw, sig, channel, t0); err != nil {
			t.Fatalf("%s: %v", channel, err)
		}
	}
}

func TestChannelNameInsideTheSignedDocumentStillHasToMatch(t *testing.T) {
	keys := newChannelKeys(t)
	// The dev key signs a document that claims stable and is served as dev: the key fits the served channel,
	// the claimed name does not.
	raw, sig := signedChannel(t, keys.dev, "stable")
	_, err := VerifyChannel(keys.trust, raw, sig, "dev", t0)
	wantCode(t, err, "metadata_invalid")
}

func TestTrustRotationNeedsAReleaseKeyWithChannels(t *testing.T) {
	r := newRig(t)
	next := r.pub.trust
	next.Version = 2
	next.Keys = append([]TrustKey(nil), next.Keys...)
	next.Keys[1].Channels = nil
	raw, _ := json.Marshal(next)
	_, err := VerifyTrust(r.pub.trust, raw, ed25519.Sign(r.pub.rootKey, raw), t0)
	wantCode(t, err, "metadata_invalid")

	next.Keys[1].Channels = []string{"stable"}
	raw, _ = json.Marshal(next)
	if _, err = VerifyTrust(r.pub.trust, raw, ed25519.Sign(r.pub.rootKey, raw), t0); err != nil {
		t.Fatal(err)
	}
}

// restrict makes the one release key of the rig valid for the given channels only, in the pinned trust.
func (r *rig) restrict(channels ...string) {
	r.t.Helper()
	d := r.pub.trust
	d.Keys = append([]TrustKey(nil), d.Keys...)
	d.Keys[1].Channels = channels
	raw, _ := json.Marshal(d)
	if err := os.WriteFile(r.pub.pinned, raw, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func TestCheckRefusesAReleaseKeyThatIsNotValidForTheHostChannel(t *testing.T) {
	for name, c := range map[string]struct {
		channels []string
		code     string
	}{
		"stable key listed for stable":                     {[]string{"stable"}, ""},
		"dev key signing the stable channel":               {[]string{"dev"}, "bad_signature"},
		"legacy key with no channels field":                {nil, "bad_signature"},
		"key with an empty channels list":                  {[]string{}, "bad_signature"},
		"key listed for stable and dev":                    {[]string{"stable", "dev"}, ""},
		"channel names are matched exactly, not by prefix": {[]string{"stable-lts"}, "bad_signature"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.pub.release(2, "v2", true)
			r.restrict(c.channels...)
			st, err := r.eng.Check(context.Background())
			if c.code == "" {
				if err != nil || st.Available == nil || st.Available.Sequence != 2 {
					t.Fatalf("Check = %+v, %v", st, err)
				}
				return
			}
			wantCode(t, err, c.code)
			if got := r.status(); got.Available != nil || got.ChannelSerial != 0 {
				t.Fatalf("a refused check changed the record: %+v", got)
			}
		})
	}
}

func TestCheckRefusesAManifestSignedByTheOtherChannelsKey(t *testing.T) {
	// channel.json is signed by the stable key but the manifest it points to by a key valid for dev only.
	r := newRig(t)
	devPub, devKey := keyPair(t)
	dev := NewTrustKey("rel-dev", "release", devPub, t0.Add(180*24*time.Hour))
	dev.Channels = []string{"dev"}
	r.pub.trust.Keys = append(append([]TrustKey(nil), r.pub.trust.Keys...), dev)
	r.pub.trust.Keys[1].Channels = []string{"stable"}
	raw, _ := json.Marshal(r.pub.trust)
	os.WriteFile(r.pub.pinned, raw, 0o644)
	r.pub.release(2, "v2", true)
	manifest, _ := os.ReadFile(filepath.Join(r.pub.dir, "releases/2/manifest.json"))
	os.WriteFile(filepath.Join(r.pub.dir, "releases/2/manifest.sig"), ed25519.Sign(devKey, manifest), 0o644)
	_, err := r.eng.Check(context.Background())
	wantCode(t, err, "bad_signature")
}

func TestDevHostRefusesTheStableKeyWhenItIsRestrictedToStable(t *testing.T) {
	r := newRig(t)
	r.cfg.Settings = func() (string, string) { return "https://updates.example.test", "dev" }
	r.restart()
	r.pub.channel = "dev"
	r.pub.release(2, "v2", true)
	r.restrict("stable")
	_, err := r.eng.Check(context.Background())
	wantCode(t, err, "bad_signature")
	r.restrict("dev")
	if st, err := r.eng.Check(context.Background()); err != nil || st.Available == nil {
		t.Fatalf("Check = %+v, %v", st, err)
	}
}

func TestStagedReleaseRemembersTheChannelItWasVerifiedFrom(t *testing.T) {
	r := newRig(t)
	r.pub.release(2, "v2", true)
	r.mustApply("req-channel-0001", nil)
	if got := readUpdate(t, r.cfg.Dir).Staged; got == nil || got.Channel != "stable" {
		t.Fatalf("staged record %+v does not name the channel", got)
	}
}

func TestLayerManifestIsCheckedAgainstTheReleasesChannel(t *testing.T) {
	record := func(r *layerTrustRig, channel string) {
		b, _ := json.Marshal(map[string]any{"update": map[string]any{"phase": "idle",
			"current": map[string]any{"label": "base", "sequence": 7, "root_hash": "00", "channel": channel}}})
		r.write(filepath.Join(r.cfg.Dir, "state.json"), b)
	}
	pinRelease := func(r *layerTrustRig, channels ...string) {
		rel := NewTrustKey("rel-1", "release", r.relPub, t0.Add(30*24*time.Hour))
		rel.Channels = channels
		r.pin(TrustDoc{Format: 1, Version: 1, Keys: []TrustKey{NewTrustKey("root-1", "root", r.rootPub, t0.Add(365*24*time.Hour)), rel}})
	}
	for name, c := range map[string]struct {
		setup func(r *layerTrustRig)
		ok    bool
	}{
		"no record: the key must fit the channel the host follows": {func(r *layerTrustRig) { pinRelease(r, "stable") }, true},
		"no record and the key is valid for another channel only":  {func(r *layerTrustRig) { pinRelease(r, "dev") }, false},
		"a key with no channels signs no layer manifest":           {func(r *layerTrustRig) { pinRelease(r) }, false},
		"the release came from dev: a dev key vouches after the host moved to stable": {func(r *layerTrustRig) {
			pinRelease(r, "dev")
			record(r, "dev")
		}, true},
		"the release came from dev: a stable-only key does not": {func(r *layerTrustRig) {
			pinRelease(r, "stable")
			record(r, "dev")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newLayerTrustRig(t)
			r.cfg.Settings = func() (string, string) { return "", "stable" }
			c.setup(r)
			if ok, reason := r.offered(); ok != c.ok {
				t.Fatalf("offered = %v (%s), want %v", ok, reason, c.ok)
			}
		})
	}
}

func TestBundleOfAChannelIsJudgedByThatChannelsKeys(t *testing.T) {
	r := newRig(t)
	r.cfg.Settings = func() (string, string) { return "https://updates.example.test", "dev" }
	r.pub.release(3, "v3", true) // the stable channel of the tree
	r.bundle("spring", t0.Add(180*24*time.Hour))
	importStable := func(id string) Operation {
		t.Helper()
		if _, _, err := r.importFrom(id, "inbox/spring", func(q *ImportRequest) { q.Channel = "stable" }); err != nil {
			t.Fatal(err)
		}
		return r.wait()
	}
	// The host follows dev and the one release key is listed for dev only: the stable bundle it signed is
	// refused, because the bundle's own channel decides, not the host's.
	r.restrict("dev")
	if op := importStable("req-import-0001"); op.Error == nil || op.Error.Code != "bad_signature" {
		t.Fatalf("a bundle signed by a key that is not valid for its channel: %+v", op)
	}
	r.restrict("stable")
	if op := importStable("req-import-0002"); op.Error != nil || op.Sequence != 3 {
		t.Fatalf("the bundle of a channel its key is valid for: %+v", op)
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
package appcatalogue

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func curatedIndex(t *testing.T, edit func(*index)) []byte {
	idx := index{Format: 1, Commit: commitA, Created: day1, Apps: []RawApp{app("sonarr"), app("radarr"), app("prowlarr")},
		Shelf: &Shelf{Title: "Start here", Apps: []string{"radarr", "sonarr"}},
		Sets: []Set{{ID: "media", Name: "Media set", Apps: []string{"sonarr", "radarr"},
			Folders: []SetFolder{{ID: "library", Label: "Media library", Apps: map[string]string{"sonarr": "MEDIA", "radarr": "MEDIA"}}}}}}
	if edit != nil {
		edit(&idx)
	}
	b, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCurationIsServedAfterValidation(t *testing.T) {
	srv := newServer(t)
	st := openStore(t)
	if shelf, sets := st.Curation(protocol.OfficialCatalogueID); shelf != nil || sets != nil {
		t.Fatal("curation before any fetch")
	}
	added := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	srv.publish(curatedIndex(t, func(idx *index) { idx.Apps[0].Added, idx.Apps[0].Updated = added, day1 }))
	if got := st.Fetch(context.Background(), srv.Client(), official(srv)); got.Error != "" {
		t.Fatal(got.Error)
	}
	shelf, sets := st.Curation(protocol.OfficialCatalogueID)
	if shelf == nil || shelf.Title != "Start here" || !reflect.DeepEqual(shelf.Apps, []string{"radarr", "sonarr"}) || len(sets) != 1 || sets[0].Folders[0].Apps["radarr"] != "MEDIA" {
		t.Fatalf("%+v %+v", shelf, sets)
	}
	if a, _ := st.App(protocol.OfficialCatalogueID, "sonarr"); !a.Added.Equal(added) || !a.Updated.Equal(day1) || a.Digest != digest(a) {
		t.Fatalf("dates are kept and are not part of the digest: %+v", a)
	}
}

func TestCurationRefusals(t *testing.T) {
	for name, edit := range map[string]func(*index){
		"shelf names an unknown app": func(idx *index) { idx.Shelf.Apps = []string{"lidarr"} },
		"shelf repeats an app":       func(idx *index) { idx.Shelf.Apps = []string{"radarr", "radarr"} },
		"shelf without a title":      func(idx *index) { idx.Shelf.Title = "" },
		"set of one app":             func(idx *index) { idx.Sets[0].Apps = []string{"sonarr"} },
		"set repeated":               func(idx *index) { idx.Sets = append(idx.Sets, idx.Sets[0]) },
		"set ID":                     func(idx *index) { idx.Sets[0].ID = "Media Set" },
		"folder of an app outside the set": func(idx *index) {
			idx.Sets[0].Folders[0].Apps["prowlarr"] = "DATA"
		},
		"folder variable":    func(idx *index) { idx.Sets[0].Folders[0].Apps["sonarr"] = "${MEDIA}" },
		"folder label":       func(idx *index) { idx.Sets[0].Folders[0].Label = "line\nbreak" },
		"folder with no app": func(idx *index) { idx.Sets[0].Folders[0].Apps = nil },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseIndex(curatedIndex(t, edit)); err == nil {
				t.Fatal("invalid curation accepted")
			}
		})
	}
	if _, err := parseIndex(curatedIndex(t, func(idx *index) { idx.Shelf, idx.Sets = nil, nil })); err != nil {
		t.Fatalf("an index without curation: %v", err)
	}
}

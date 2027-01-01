// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const driveMiB = 1 << 20

// driveTestContent is repeatable content without a repeating block.
func driveTestContent(size int) []byte {
	content := make([]byte, size)
	state := uint32(1)
	for i := range content {
		state = state*1664525 + 1013904223
		content[i] = byte(state >> 24)
	}
	return content
}

// anotherDriveClient is another host's client for the same account.
func anotherDriveClient(c *driveClient) *driveClient {
	driveClientsMu.Lock()
	delete(driveClients, c.accountID)
	driveClientsMu.Unlock()
	driveRecent.Delete(c.accountID)
	return driveClientFor(c.accountID, c.credential)
}

func driveTestID(t *testing.T, c *driveClient) string {
	t.Helper()
	ids, err := c.GenerateIDs(t.Context(), 1)
	if err != nil || len(ids) != 1 {
		t.Fatalf("no file ID: %v %v", ids, err)
	}
	return ids[0]
}

// newDriveUpload is a file ready to send into the root folder.
func newDriveUpload(t *testing.T, c *driveClient, r *driveRoot, content []byte) driveFile {
	t.Helper()
	return driveFile{ID: driveTestID(t, c), Name: "disk.qcow2", Parents: []string{r.id}, Size: int64(len(content))}
}

func uploadDriveTestFile(t *testing.T, c *driveClient, r *driveRoot, content []byte) driveFile {
	t.Helper()
	f, err := r.Upload(t.Context(), newDriveUpload(t, c, r, content), bytes.NewReader(content), nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestDriveUploadChunkBounds(t *testing.T) {
	for elapsed, want := range map[time.Duration]int64{
		0:                256 << 20,
		3 * time.Second:  42*driveMiB + 512<<10,
		10 * time.Minute: 256 << 10,
	} {
		if got := nextDriveUploadChunk(32*driveMiB, elapsed); got != want {
			t.Errorf("32 MiB in %s: next chunk is %d bytes, want %d", elapsed, got, want)
		}
	}
}

func TestDriveUploadAdjustsToLink(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	// Make the first PUT slow and the second fast, independent of the test runner.
	start := fake.now()
	var elapsed atomic.Int64
	c.env.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	fake.inject(
		&fakeDriveFault{on: "chunk", times: 1, before: func() { elapsed.Add(int64(32 * time.Second)) }},
		&fakeDriveFault{on: "chunk", times: 1, before: func() { elapsed.Add(int64(400 * time.Millisecond)) }})
	content := driveTestContent(76 * driveMiB)
	var acked []int64
	f, err := r.Upload(t.Context(), newDriveUpload(t, c, r, content), bytes.NewReader(content), func(n int64) { acked = append(acked, n) })
	if err != nil || f.SHA256 != sha256Hex(content) {
		t.Fatalf("upload: %+v %v", f, err)
	}
	if want := []int64{32 * driveMiB, 4 * driveMiB, 40 * driveMiB}; !slices.Equal(acked, want) {
		t.Fatalf("acknowledged %v, want %v", acked, want)
	}
}

func TestDriveUploadResumesAfterPartialAndLostReply(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	fake.inject(
		&fakeDriveFault{on: "chunk", times: 1, keep: 256 << 10},
		&fakeDriveFault{on: "chunk", times: 1, keep: 512 << 10, lostReply: true})
	content := driveTestContent(driveMiB + 1)
	var acked []int64
	f, err := r.Upload(t.Context(), newDriveUpload(t, c, r, content), bytes.NewReader(content), func(n int64) { acked = append(acked, n) })
	if err != nil || f.SHA256 != sha256Hex(content) || fake.count("status") != 1 {
		t.Fatalf("upload: %+v %v, %d probes", f, err, fake.count("status"))
	}
	if want := []int64{256 << 10, 512 << 10, 256<<10 + 1}; !slices.Equal(acked, want) {
		t.Fatalf("acknowledged %v, want %v", acked, want)
	}
}

func TestDriveUploadResumesAfterDrop(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	content := driveTestContent(100 * driveMiB)
	fake.inject(&fakeDriveFault{on: "chunk", skip: 1, times: 1, drop: true, dropAfter: 8 * driveMiB})
	var acked []int64
	f, err := r.Upload(t.Context(), newDriveUpload(t, c, r, content), bytes.NewReader(content), func(n int64) { acked = append(acked, n) })
	if err != nil {
		t.Fatal(err)
	}
	if f.Size != int64(len(content)) || f.SHA256 != sha256Hex(content) || !f.OwnedByMe {
		t.Fatalf("stored file differs: %+v", f)
	}
	if fake.received > 132*driveMiB || fake.count("start") != 1 {
		t.Fatalf("sent %d MiB in %d uploads", fake.received/driveMiB, fake.count("start"))
	}
	var total int64
	for _, n := range acked {
		total += n
	}
	if total != int64(len(content)) || fake.count("status") != 1 || acked[0] != 32*driveMiB {
		t.Fatalf("acknowledged %v after %d probes", acked, fake.count("status"))
	}
}

func TestDriveUploadSurvivesTokenExpiry(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	content := driveTestContent(40 * driveMiB)
	f := newDriveUpload(t, c, r, content)
	fake.inject(&fakeDriveFault{on: "chunk", skip: 1, times: 1, status: http.StatusUnauthorized, body: fakeDriveUnauthorized})
	stored, err := r.Upload(t.Context(), f, bytes.NewReader(content), nil)
	if err != nil || stored.SHA256 != sha256Hex(content) {
		t.Fatalf("upload: %+v %v", stored, err)
	}
	if fake.count("start") != 1 || fake.count("token") != 2 {
		t.Fatalf("%d uploads and %d token requests", fake.count("start"), fake.count("token"))
	}
}

func TestDriveUploadLostReplyKeepsOneFile(t *testing.T) {
	for _, forgetful := range []bool{false, true} {
		t.Run(fmt.Sprintf("session forgotten %v", forgetful), func(t *testing.T) {
			fake := newFakeDrive(t)
			c, r := fake.newRepository(t)
			fake.forgetful = forgetful
			content := []byte("a small disk")
			fake.inject(&fakeDriveFault{on: "chunk", times: 1, lostReply: true})
			var acked int64
			f, err := r.Upload(t.Context(), newDriveUpload(t, c, r, content), bytes.NewReader(content), func(n int64) { acked += n })
			if err != nil || f.SHA256 != sha256Hex(content) || fake.received != int64(len(content)) || acked != fake.received {
				t.Fatalf("upload: %+v %v, %d bytes sent, %d acknowledged", f, err, fake.received, acked)
			}
			if files, err := r.List(t.Context(), ""); err != nil || len(files) != 1 {
				t.Fatalf("listed: %+v %v", files, err)
			}
		})
	}
}

// The ID now names something else, so the upload is not done.
func TestDriveLostSessionWithAnotherFile(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	upload := newDriveUpload(t, c, r, []byte("four"))
	fake.inject(&fakeDriveFault{on: "chunk", status: http.StatusNotFound, body: "Not Found", before: func() {
		fake.add("account-1", driveFile{ID: upload.ID, Name: upload.Name, Parents: upload.Parents,
			Properties: map[string]string{driveRepositoryProperty: r.id}}, []byte("eleven byte"))
	}})
	if _, err := r.Upload(t.Context(), upload, strings.NewReader("four"), nil); !errors.Is(err, errDriveExists) || fake.count("start") != 1 {
		t.Fatalf("got %v after %d uploads", err, fake.count("start"))
	}
}

func TestDriveUploadStartsAgainAfterLostSession(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	content := driveTestContent(33 * driveMiB)
	upload := newDriveUpload(t, c, r, content)
	fake.inject(&fakeDriveFault{on: "chunk", skip: 1, times: 1, status: http.StatusNotFound, body: "Not Found"})
	acked := int64(0)
	f, err := r.Upload(t.Context(), upload, bytes.NewReader(content), func(n int64) { acked += n })
	if err != nil || f.ID != upload.ID || f.SHA256 != sha256Hex(content) || fake.count("start") != 2 || acked != int64(len(content)) {
		t.Fatalf("upload: %+v %v, %d uploads, %d acknowledged", f, err, fake.count("start"), acked)
	}
	fake.inject(&fakeDriveFault{on: "chunk", status: http.StatusNotFound, body: "Not Found"})
	if _, err := r.Upload(t.Context(), newDriveUpload(t, c, r, content), bytes.NewReader(content), nil); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an upload whose sessions keep vanishing: %v", err)
	}
}

// A staged file that cannot be read is this host's fault, not Google's, and is not retried.
func TestDriveUploadReportsLocalReadErrors(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	f := newDriveUpload(t, c, r, []byte("four"))
	f.Size = 9
	if _, err := r.Upload(t.Context(), f, strings.NewReader("four"), nil); !errors.Is(err, io.ErrUnexpectedEOF) || len(fake.waits) != 0 {
		t.Fatalf("a file shorter than expected: %v", err)
	}
}

func TestDriveEmptyUpload(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	if f := uploadDriveTestFile(t, c, r, nil); f.Size != 0 || f.SHA256 != sha256Hex(nil) {
		t.Fatalf("empty file: %+v", f)
	}
}

// A used ID is refused, whether the file is still there or was deleted.
func TestDriveUsedIDs(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	state := driveTestID(t, c)
	point, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "point", MimeType: driveFolderType, Parents: []string{r.id},
		Properties: map[string]string{driveStateProperty: state}})
	if err != nil {
		t.Fatal(err)
	}
	marker := driveFile{ID: state, Name: ".nex-state", Parents: []string{point.ID}, Properties: map[string]string{"nexState": "committed"}}
	created, err := r.Create(t.Context(), marker)
	if err != nil || created.Properties["nexState"] != "committed" || created.Properties[driveRepositoryProperty] != r.id {
		t.Fatalf("create: %+v %v", created, err)
	}
	if _, err := r.Create(t.Context(), marker); !errors.Is(err, errDriveExists) {
		t.Fatalf("second create: %v", err)
	}
	upload := marker
	upload.Size = 4
	if _, err := r.Upload(t.Context(), upload, strings.NewReader("data"), nil); !errors.Is(err, errDriveExists) {
		t.Fatalf("upload with a used ID: %v", err)
	}
	if err := r.Delete(t.Context(), created); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Create(t.Context(), marker); !errors.Is(err, errDriveIDDeleted) || errors.Is(err, errDriveExists) {
		t.Fatalf("create with a deleted ID: %v", err)
	}
}

// Our own lost reply looks like a used ID. The caller reads the ID it chose, and then the ID is done with.
func TestDriveGeneratedIDsAreDropped(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	uploadDriveTestFile(t, c, r, []byte("data"))
	if len(c.generated) != 0 {
		t.Fatalf("kept after an upload: %v", c.generated)
	}
	marker := driveFile{ID: driveTestID(t, c), Name: "a", Parents: []string{r.id}}
	fake.inject(&fakeDriveFault{on: "create", times: 1, lostReply: true})
	if _, err := r.Create(t.Context(), marker); !errors.Is(err, errDriveExists) {
		t.Fatalf("create after a lost reply: %v", err)
	}
	for range 2 {
		if got, err := r.Get(t.Context(), marker); err != nil || got.Name != "a" {
			t.Fatalf("read back: %+v %v", got, err)
		}
	}
	if _, err := c.CreateRoot(t.Context(), driveTestID(t, c), "Nex Backups"); err != nil {
		t.Fatal(err)
	}
	if len(c.generated) != 0 {
		t.Fatalf("kept after the files were made: %v", c.generated)
	}
	driveTestID(t, c)
	fake.advance(8 * 24 * time.Hour)
	if driveTestID(t, c); len(c.generated) != 1 {
		t.Fatalf("unused IDs are kept: %v", c.generated)
	}
}

// Signing in again must not leave the old refresh token in memory.
func TestDriveReplacedCredentialIsForgotten(t *testing.T) {
	fake := newFakeDrive(t)
	old := fake.signIn("account-1")
	first := driveClientFor("account-1", old)
	if driveClientFor("account-1", old) != first {
		t.Fatal("one credential has two clients")
	}
	other := driveClientFor("account-2", fake.signIn("account-2"))
	again := old
	again.ClientID = "another-app"
	if driveClientFor("account-1", again) == first {
		t.Fatal("a new credential got the old client")
	}
	if driveClientFor("account-1", old) == first {
		t.Fatal("the replaced client was kept")
	}
	if driveClientFor("account-2", fake.signIn("account-2")) != other {
		t.Fatal("another account lost its client")
	}
	// A sign-in does not know its account yet, and may be abandoned.
	if driveClientFor("", old) == driveClientFor("", old) {
		t.Fatal("a client without an account was kept")
	}
}

func TestDriveTokenRefreshIsSingleFlight(t *testing.T) {
	fake := newFakeDrive(t)
	credential := fake.signIn("account-1")
	asked, release := make(chan struct{}), make(chan struct{})
	fake.inject(&fakeDriveFault{on: "token", times: 1, before: func() { close(asked); <-release }})
	// The caller that started the request gives up; the others still get its token.
	first, cancel := context.WithCancel(t.Context())
	gaveUp := make(chan error, 1)
	go func() {
		_, err := driveClientFor("account-1", credential).About(first)
		gaveUp <- err
	}()
	<-asked
	var wg sync.WaitGroup
	results := make(chan error, 20)
	for range 20 {
		wg.Go(func() {
			_, err := driveClientFor("account-1", credential).About(t.Context())
			results <- err
		})
	}
	cancel()
	if err := <-gaveUp; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
	close(release)
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := fake.count("token"); n != 1 {
		t.Fatalf("%d token requests", n)
	}
}

func TestDriveTokenIsRenewedBeforeItEnds(t *testing.T) {
	fake := newFakeDrive(t)
	c := driveClientFor("account-1", fake.signIn("account-1"))
	for range 2 {
		if about, err := c.About(t.Context()); err != nil || about.AccountID != "account-1" || about.Email != "account-1@example.com" || about.Limit != 0 {
			t.Fatalf("about: %+v %v", about, err)
		}
		fake.advance(time.Hour - 30*time.Second)
	}
	if fake.count("token") != 2 || fake.count("about") != 2 {
		t.Fatalf("%d token requests, %d about requests", fake.count("token"), fake.count("about"))
	}
}

func TestDriveErrorsAreTyped(t *testing.T) {
	create := func(t *testing.T, c *driveClient, r *driveRoot) error {
		_, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "a", Parents: []string{r.id}})
		return err
	}
	upload := func(t *testing.T, c *driveClient, r *driveRoot) error {
		_, err := r.Upload(t.Context(), newDriveUpload(t, c, r, []byte("data")), strings.NewReader("data"), nil)
		return err
	}
	about := func(t *testing.T, c *driveClient, _ *driveRoot) error { _, err := c.About(t.Context()); return err }
	root := func(t *testing.T, _ *driveClient, r *driveRoot) error { _, err := r.Root(t.Context()); return err }
	for name, test := range map[string]struct {
		on     string
		status int
		body   string
		do     func(*testing.T, *driveClient, *driveRoot) error
		want   error
	}{
		"used ID":              {"create", 409, fakeDriveUsedID, create, errDriveExists},
		"used ID at the end":   {"chunk", 409, fakeDriveUsedID, upload, errDriveExists},
		"deleted ID":           {"create", 400, fakeDriveDeletedID, create, errDriveIDDeleted},
		"sign-in ended":        {"token", 400, fakeDriveSignInEnded, about, errDriveSignIn},
		"secret removed":       {"token", 401, `{"error":"invalid_client","error_description":"Unauthorized"}`, about, errDriveSignIn},
		"app removed":          {"token", 401, `{"error":"deleted_client","error_description":"The OAuth client was deleted."}`, about, errDriveSignIn},
		"root missing":         {"get", 404, fakeDriveNotFound, root, errDriveFolderGone},
		"created in lost root": {"create", 404, fakeDriveNotFound, create, errDriveFolderGone},
		"uploaded to lost root": {
			"start", 404, fakeDriveNotFound, upload, errDriveFolderGone},
		"storage full":               {"start", 403, fakeDriveFull, upload, errDriveStorageFull},
		"daily limit at the start":   {"start", 403, fakeDriveDailyLimit, upload, errDriveUploadLimit},
		"daily limit during a chunk": {"chunk", 403, fakeDriveDailyLimit, upload, errDriveUploadLimit},
		"Drive off":                  {"about", 403, fakeDriveOff, about, errDriveOff},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeDrive(t)
			c, r := fake.newRepository(t)
			fake.inject(&fakeDriveFault{on: test.on, status: test.status, body: test.body})
			err := test.do(t, c, r)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrBackupConflict) {
				t.Fatalf("%v reads as a missing or damaged backup", err)
			}
			if len(fake.waits) != 0 {
				t.Fatalf("a permanent answer was retried after %v", fake.waits)
			}
		})
	}
}

func TestDriveMissingFileIsNotExist(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	f := uploadDriveTestFile(t, c, r, []byte("data"))
	other := c.root(r.id)
	if listed, err := other.List(t.Context(), "name = "+driveQuote("disk.qcow2")); err != nil || len(listed) != 1 {
		t.Fatalf("listed: %+v %v", listed, err)
	}
	if err := other.Delete(t.Context(), f); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(t.Context(), f); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("get: %v", err)
	}
	if _, err := r.Download(t.Context(), f, 0, f.Size); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("download: %v", err)
	}
	if err := r.Rename(t.Context(), f, "b"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rename: %v", err)
	}
	if err := r.Delete(t.Context(), f); err != nil {
		t.Fatalf("deleting a deleted file: %v", err)
	}
}

func TestDriveRetriesBusyAnswers(t *testing.T) {
	fake := newFakeDrive(t)
	c := driveClientFor("account-1", fake.signIn("account-1"))
	fake.inject(
		&fakeDriveFault{on: "token", times: 1, status: 503, body: "busy"},
		&fakeDriveFault{on: "about", times: 1, status: 429, body: fakeDriveTooMany},
		&fakeDriveFault{on: "about", times: 1, status: 403, body: fakeDriveUserRate},
		// Outside an upload even this message is only a rate limit.
		&fakeDriveFault{on: "about", times: 1, status: 403, body: fakeDriveDailyLimit},
		&fakeDriveFault{on: "about", times: 1, status: 500})
	if _, err := c.About(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(fake.waits) != 5 {
		t.Fatalf("waited %v", fake.waits)
	}
	for i, wait := range fake.waits {
		if full := time.Second << i; wait < full/2 || wait > full {
			t.Fatalf("wait %d was %s, want %s to %s", i, wait, full/2, full)
		}
	}

	fake.waits = nil
	fake.inject(&fakeDriveFault{on: "about", status: 503, body: "busy"})
	_, err := c.About(t.Context())
	total := time.Duration(0)
	for _, wait := range fake.waits {
		total += wait
		if wait > 64*time.Second {
			t.Fatalf("waited %s at once", wait)
		}
	}
	if err == nil || errors.Is(err, errDriveUploadLimit) || total > 10*time.Minute || total < 8*time.Minute {
		t.Fatalf("gave up after %s: %v", total, err)
	}
}

// On a slow line one chunk takes longer than the retry limit; a failure after it still gets its retries.
func TestDriveSlowChunkIsRetried(t *testing.T) {
	for name, answer := range map[string]fakeDriveFault{
		"refused": {status: 403, body: fakeDriveUserRate},
		"busy":    {status: 503},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeDrive(t)
			c, r := fake.newRepository(t)
			early, slow := answer, answer
			early.on, early.times = "chunk", 1
			slow.on, slow.times, slow.before = "chunk", 3, func() { fake.advance(11 * time.Minute) }
			fake.inject(&early, &slow)
			uploadDriveTestFile(t, c, r, []byte("data"))
			if err := c.uploadLimit(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Each confirmed chunk gives the next one its own ten minutes.
func TestDriveProgressRenewsPatience(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	busy := func(skip int) *fakeDriveFault {
		return &fakeDriveFault{on: "chunk", skip: skip, times: 12, status: 503}
	}
	// Twelve refusals before each of the first three chunks. Keep each PUT
	// at least four seconds long so all three are needed.
	fake.inject(busy(0), busy(1), busy(2), &fakeDriveFault{on: "chunk", before: func() { fake.advance(4 * time.Second) }})
	uploadDriveTestFile(t, c, r, driveTestContent(65*driveMiB))
	total := time.Duration(0)
	for _, wait := range fake.waits {
		total += wait
	}
	if total <= driveRetryLimit {
		t.Fatalf("waited only %s, which proves nothing", total)
	}
}

// Google taking back what it confirmed is not progress each time it is sent again.
func TestDriveUploadGoingBackwardsEnds(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	fake.inject(
		&fakeDriveFault{on: "chunk", times: 200, status: http.StatusPermanentRedirect, header: map[string]string{"Range": "bytes=0-4"}},
		&fakeDriveFault{on: "status", times: 200, status: http.StatusPermanentRedirect})
	content := []byte("ten bytes!")
	if _, err := r.Upload(t.Context(), newDriveUpload(t, c, r, content), bytes.NewReader(content), nil); !errors.Is(err, errDriveUnreachable) {
		t.Fatalf("after %d chunks: %v", fake.count("chunk"), err)
	}
}

// A rate limit on the token endpoint says nothing about uploads.
func TestDriveTokenRefusalIsNotTheUploadLimit(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	upload := newDriveUpload(t, c, r, []byte("data"))
	if _, err := r.Root(t.Context()); err != nil {
		t.Fatal(err)
	}
	fake.advance(2 * time.Hour)
	fake.inject(&fakeDriveFault{on: "token", status: 429, body: `{"error":"rate_limit_exceeded"}`})
	_, err := r.Upload(t.Context(), upload, strings.NewReader("data"), nil)
	if err == nil || errors.Is(err, errDriveUploadLimit) || c.uploadLimit() != nil || len(fake.waits) == 0 {
		t.Fatalf("got %v after %d waits", err, len(fake.waits))
	}
}

// Nor does a missing token endpoint mean that the upload is lost and must be sent again.
func TestDriveTokenNotFoundIsNotALostUpload(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	upload := newDriveUpload(t, c, r, []byte("data"))
	fake.inject(&fakeDriveFault{on: "chunk", times: 1, status: 503, before: func() { fake.advance(2 * time.Hour) }},
		&fakeDriveFault{on: "token", times: 1, status: http.StatusNotFound, body: "Not Found"})
	var failure driveFailure
	if _, err := r.Upload(t.Context(), upload, strings.NewReader("data"), nil); !errors.As(err, &failure) || failure.status != http.StatusNotFound || fake.count("start") != 1 {
		t.Fatalf("got %v after %d uploads", err, fake.count("start"))
	}
}

func TestDriveNeverFollowsRedirects(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	for _, on := range []string{"token", "about", "create", "start", "chunk", "download"} {
		for _, status := range []int{302, 307, 308} {
			t.Run(fmt.Sprintf("%s %d", on, status), func(t *testing.T) {
				fake := newFakeDrive(t)
				c, r := fake.newRepository(t)
				stored := uploadDriveTestFile(t, c, r, []byte("data"))
				upload := newDriveUpload(t, c, r, []byte("data"))
				fresh := driveFile{ID: driveTestID(t, c), Name: "a", Parents: []string{r.id}}
				if on == "token" {
					fake.advance(2 * time.Hour)
				}
				fake.inject(&fakeDriveFault{on: on, status: status, header: map[string]string{"Location": other.URL + "/"}})
				var failed error
				switch on {
				case "create":
					_, failed = r.Create(t.Context(), fresh)
				case "start", "chunk":
					_, failed = r.Upload(t.Context(), upload, strings.NewReader("data"), nil)
				case "download":
					_, failed = r.Download(t.Context(), stored, 0, stored.Size)
				default:
					_, failed = c.About(t.Context())
				}
				if failed == nil || reached.Load() != 0 {
					t.Fatalf("got %v, %d requests went elsewhere", failed, reached.Load())
				}
			})
		}
	}
}

func TestDriveRefusesAnotherUploadAddress(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	for _, address := range []string{"", other.URL + "/upload/drive/v3/files?upload_id=1", driveEnv.uploadURL + ".example.com/files", driveEnv.apiURL + "/files"} {
		header := map[string]string{"Location": address}
		if address == "" {
			header = nil
		}
		fake.inject(&fakeDriveFault{on: "start", status: http.StatusOK, header: header})
		_, err := r.Upload(t.Context(), newDriveUpload(t, c, r, []byte("data")), strings.NewReader("data"), nil)
		if err == nil || reached.Load() != 0 || fake.count("chunk")+fake.count("other") != 0 {
			t.Fatalf("address %q: %v", address, err)
		}
		if address != "" && strings.Contains(err.Error(), address) {
			t.Fatalf("the error shows the address: %v", err)
		}
	}
}

func TestDriveSecondUnauthorizedIsAnError(t *testing.T) {
	fake := newFakeDrive(t)
	c := driveClientFor("account-1", fake.signIn("account-1"))
	fake.inject(&fakeDriveFault{on: "about", times: 50, status: http.StatusUnauthorized, body: fakeDriveUnauthorized})
	_, err := c.About(t.Context())
	if err == nil || errors.Is(err, errDriveSignIn) || fake.count("about") != 2 || fake.count("token") != 2 || len(fake.waits) != 0 {
		t.Fatalf("got %v after %d requests and %d tokens", err, fake.count("about"), fake.count("token"))
	}
}

func TestDriveStuckRefreshEnds(t *testing.T) {
	fake := newFakeDrive(t)
	driveEnv.refreshLimit = 50 * time.Millisecond
	release := make(chan struct{})
	defer close(release)
	fake.inject(&fakeDriveFault{on: "token", times: 1, before: func() { <-release }})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := driveClientFor("account-1", fake.signIn("account-1")).About(ctx); err != nil || fake.count("token") != 2 {
		t.Fatalf("got %v after %d token requests", err, fake.count("token"))
	}
}

func TestDriveUploadLimitIsRemembered(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	fake.dailyLimit["account-1"] = true
	upload := newDriveUpload(t, c, r, []byte("data"))
	send := func() error {
		_, err := r.Upload(t.Context(), upload, strings.NewReader("data"), nil)
		return err
	}
	if err := send(); !errors.Is(err, errDriveUploadLimit) {
		t.Fatalf("first upload: %v", err)
	}
	requests := len(fake.requests)
	fake.advance(59 * time.Minute)
	if err := send(); !errors.Is(err, errDriveUploadLimit) || !errors.Is(c.uploadLimit(), errDriveUploadLimit) {
		t.Fatalf("upload within the hour: %v", err)
	}
	if len(fake.requests) != requests {
		t.Fatalf("asked Google again: %v", fake.requests[requests:])
	}
	// A new sign-in is still the same account, and everything but uploading still works.
	again := fake.signIn("account-1")
	again.ClientID = "another-app"
	if err := driveClientFor("account-1", again).uploadLimit(); !errors.Is(err, errDriveUploadLimit) {
		t.Fatalf("the limit was forgotten with a new app: %v", err)
	}
	marker, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: ".nex-state", Parents: []string{r.id}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(t.Context(), marker); err != nil {
		t.Fatal(err)
	}
	other := driveClientFor("account-2", fake.signIn("account-2"))
	folder := fake.add("account-2", driveFile{Name: "Nex Backups", MimeType: driveFolderType, Properties: map[string]string{driveRootProperty: "1"}}, nil)
	uploadDriveTestFile(t, other, other.root(folder.ID), []byte("data"))

	fake.dailyLimit["account-1"] = false
	fake.advance(2 * time.Minute)
	if err := send(); err != nil {
		t.Fatalf("upload after the hour: %v", err)
	}
}

// Google documents no distinct error for the daily limit, so ten minutes of nothing but refusals is one too.
func TestDriveUnbrokenRefusalsAreTheUploadLimit(t *testing.T) {
	refused := func(times int) *fakeDriveFault {
		return &fakeDriveFault{on: "chunk", times: times, status: 403, body: fakeDriveUserRate}
	}
	for name, test := range map[string]struct {
		faults []*fakeDriveFault
		limit  bool
	}{
		"only refusals":    {[]*fakeDriveFault{refused(0)}, true},
		"a break between":  {[]*fakeDriveFault{refused(3), {on: "chunk", times: 1, status: 503}, refused(0)}, false},
		"nothing but busy": {[]*fakeDriveFault{{on: "chunk", status: 503}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeDrive(t)
			c, r := fake.newRepository(t)
			fake.inject(test.faults...)
			_, err := r.Upload(t.Context(), newDriveUpload(t, c, r, []byte("data")), strings.NewReader("data"), nil)
			if err == nil || errors.Is(err, errDriveUploadLimit) != test.limit || (c.uploadLimit() != nil) != test.limit {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Run("a short burst", func(t *testing.T) {
		fake := newFakeDrive(t)
		c, r := fake.newRepository(t)
		fake.inject(refused(5))
		uploadDriveTestFile(t, c, r, []byte("data"))
	})
}

// A full account refuses content before any is sent, and still allows what settles or clears a backup.
func TestDriveFullStorage(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	f := uploadDriveTestFile(t, c, r, []byte("data"))
	fake.limit, fake.otherUsage, fake.received = 1000, 2000, 0
	about, err := c.About(t.Context())
	if err != nil || about.Limit != 1000 || about.Usage != 2004 {
		t.Fatalf("about: %+v %v", about, err)
	}
	if _, err := r.Upload(t.Context(), newDriveUpload(t, c, r, []byte("more")), strings.NewReader("more"), nil); !errors.Is(err, errDriveStorageFull) || fake.received != 0 {
		t.Fatalf("upload: %v, %d bytes sent", err, fake.received)
	}
	if _, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: ".nex-state", Parents: []string{r.id}}); err != nil {
		t.Fatal(err)
	}
	uploadDriveTestFile(t, c, r, nil)
	if err := r.Rename(t.Context(), f, "renamed"); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(t.Context(), f); err != nil {
		t.Fatal(err)
	}
}

func TestDriveErrorsHideSecrets(t *testing.T) {
	const leak = "refresh-token-of-account-1 fake-client-secret access-token-000002 upload-session-000004"
	echo := `{"error":{"code":%d,"message":"` + leak + `","errors":[{"message":"` + leak + `","reason":"` + leak + `","location":"` + leak + `"}]}}`
	for _, operation := range []string{"token", "about", "get", "list", "create", "start", "chunk", "status", "download", "rename", "delete"} {
		for name, fault := range map[string]fakeDriveFault{
			"refused": {status: 400, body: fmt.Sprintf(echo, 400)},
			"busy":    {status: 503, body: leak},
			"garbled": {status: 200, body: leak},
			"moved":   {status: 302, body: leak},
			"closed":  {lostReply: true},
			"token":   {status: 400, body: `{"error":"` + leak + `","error_description":"` + leak + `"}`},
		} {
			t.Run(operation+" "+name, func(t *testing.T) {
				fake := newFakeDrive(t)
				c, r := fake.newRepository(t)
				f := newDriveUpload(t, c, r, []byte("data"))
				stored, err := r.Upload(t.Context(), f, strings.NewReader("data"), nil)
				if err != nil {
					t.Fatal(err)
				}
				f.ID = driveTestID(t, c)
				fault.on = operation
				faults := []*fakeDriveFault{&fault}
				if operation == "status" {
					faults = append(faults, &fakeDriveFault{on: "chunk", drop: true})
				}
				fake.inject(faults...)
				if operation == "token" {
					fake.advance(2 * time.Hour)
				}
				var failures []error
				note := func(err error) {
					if err != nil {
						failures = append(failures, err)
					}
				}
				_, err = c.About(t.Context())
				note(err)
				_, err = r.Get(t.Context(), stored)
				note(err)
				_, err = r.List(t.Context(), "")
				note(err)
				_, err = r.Create(t.Context(), f)
				note(err)
				f.ID = reservedDriveTestID(c)
				_, err = r.Upload(t.Context(), f, strings.NewReader("data"), nil)
				note(err)
				if body, err := r.Download(t.Context(), stored, 0, stored.Size); err != nil {
					note(err)
				} else {
					_, err := io.Copy(io.Discard, body)
					note(err)
					_ = body.Close()
				}
				note(r.Rename(t.Context(), stored, "b"))
				note(r.Delete(t.Context(), stored))
				unverified := operation == "delete" || operation == "rename" || operation == "download"
				if len(failures) == 0 && !(unverified && name == "garbled") && !(operation == "chunk" && name == "closed") {
					t.Fatal("nothing failed")
				}
				for _, err := range failures {
					for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
						for _, secret := range append(strings.Fields(leak), "access-token", "upload-session", "upload_id", fake.server.URL) {
							if strings.Contains(text, secret) {
								t.Fatalf("%q shows %q", text, secret)
							}
						}
					}
				}
			})
		}
	}
}

// reservedDriveTestID is an ID made without Google, for when the fake refuses to give one.
func reservedDriveTestID(c *driveClient) string {
	const id = "fake-id-reserved"
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generated[id] = c.env.now()
	return id
}

func TestDriveRefusesForeignFiles(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	mark := map[string]string{driveRepositoryProperty: r.id, driveRootProperty: "1"}
	shared := fake.add("account-2", driveFile{Name: "Nex Backups", MimeType: driveFolderType, Properties: mark}, nil, "account-1")
	elsewhere := fake.add("account-1", driveFile{Name: "Holiday", MimeType: driveFolderType}, nil)
	foreign := map[string]driveFile{
		"shared folder":          shared,
		"file in shared folder":  fake.add("account-2", driveFile{Name: "manifest.json", Parents: []string{shared.ID}, Properties: mark}, []byte("x"), "account-1"),
		"other's file in ours":   fake.add("account-2", driveFile{Name: "manifest.json", Parents: []string{r.id}, Properties: mark}, []byte("x"), "account-1"),
		"without nexRepo":        fake.add("account-1", driveFile{Name: "manifest.json", Parents: []string{r.id}}, []byte("x")),
		"for another repository": fake.add("account-1", driveFile{Name: "manifest.json", Parents: []string{r.id}, Properties: map[string]string{driveRepositoryProperty: "other"}}, []byte("x")),
		"outside the root":       fake.add("account-1", driveFile{Name: "manifest.json", Parents: []string{elsewhere.ID}, Properties: mark}, []byte("x")),
		"a user's own file":      elsewhere,
	}
	listed, err := r.List(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range foreign {
		t.Run(name, func(t *testing.T) {
			if name != "outside the root" && slices.ContainsFunc(listed, func(l driveFile) bool { return l.ID == f.ID }) {
				t.Error("it is listed")
			}
			// A caller that lies about the file gets no further.
			f.OwnedByMe, f.Properties, f.Parents = true, mark, []string{r.id}
			if _, err := r.Get(t.Context(), f); !errors.Is(err, errDriveForeign) {
				t.Errorf("get: %v", err)
			}
			if body, err := r.Download(t.Context(), f, 0, f.Size); !errors.Is(err, errDriveForeign) {
				t.Errorf("download: %v %v", body, err)
			}
			if err := r.Rename(t.Context(), f, "mine"); !errors.Is(err, errDriveForeign) {
				t.Errorf("rename: %v", err)
			}
			if err := r.Delete(t.Context(), f); !errors.Is(err, errDriveForeign) {
				t.Errorf("delete: %v", err)
			}
			if _, err := r.Create(t.Context(), f); !errors.Is(err, errDriveForeign) {
				t.Errorf("create with its ID: %v", err)
			}
			if _, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "a", Parents: []string{f.ID}}); !errors.Is(err, errDriveForeign) {
				t.Errorf("create inside: %v", err)
			}
			if fake.named(f.ID) {
				t.Errorf("a request was sent for it: %v", fake.requests)
			}
		})
	}
	root := driveFile{ID: r.id, OwnedByMe: true, Properties: mark, Parents: []string{r.id}}
	if err := r.Rename(t.Context(), root, "x"); !errors.Is(err, errDriveForeign) {
		t.Errorf("renaming the root folder: %v", err)
	}
	if err := r.Delete(t.Context(), root); !errors.Is(err, errDriveForeign) {
		t.Errorf("deleting the root folder: %v", err)
	}
	if fake.count("rename")+fake.count("delete")+fake.count("download")+fake.count("create") != 0 {
		t.Errorf("requests: %v", fake.requests)
	}
}

// A folder another account shared is never this account's repository, whatever it carries.
func TestDriveRootMustBeOwn(t *testing.T) {
	fake := newFakeDrive(t)
	c := driveClientFor("account-1", fake.signIn("account-1"))
	mark := map[string]string{driveRootProperty: "1"}
	shared := fake.add("account-2", driveFile{Name: "Nex Backups", MimeType: driveFolderType, Properties: mark}, nil, "account-1")
	fake.mu.Lock()
	fake.files[shared.ID].Properties[driveRepositoryProperty] = shared.ID
	fake.mu.Unlock()
	// The user's own file inside it, marked as the shared folder's.
	fake.add("account-1", driveFile{Name: "manifest.json", Parents: []string{shared.ID}, Properties: map[string]string{driveRepositoryProperty: shared.ID}}, []byte("x"))
	if roots, err := c.Roots(t.Context()); err != nil || len(roots) != 0 {
		t.Fatalf("found %+v %v", roots, err)
	}
	r := c.root(shared.ID)
	if _, err := r.Root(t.Context()); !errors.Is(err, errDriveFolderGone) {
		t.Fatalf("root: %v", err)
	}
	if files, err := r.List(t.Context(), ""); !errors.Is(err, errDriveFolderGone) {
		t.Fatalf("listed %+v %v", files, err)
	}
	if _, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "a", Parents: []string{shared.ID}}); !errors.Is(err, errDriveFolderGone) || fake.count("create") != 0 {
		t.Fatalf("create: %v", err)
	}

	own, err := c.CreateRoot(t.Context(), driveTestID(t, c), "Nex Backups")
	if err != nil || own.Properties[driveRootProperty] != "1" {
		t.Fatalf("own root: %+v %v", own, err)
	}
	if roots, err := c.Roots(t.Context()); err != nil || len(roots) != 1 || roots[0].ID != own.ID {
		t.Fatalf("found %+v %v", roots, err)
	}
	if files, err := c.root(own.ID).List(t.Context(), ""); err != nil || len(files) != 0 {
		t.Fatalf("the root folder is in its own listing: %+v %v", files, err)
	}
	fake.mu.Lock()
	fake.files[own.ID].Trashed = true
	fake.mu.Unlock()
	// Its contents are no longer listed, which must not read as an empty repository.
	if _, err := c.root(own.ID).List(t.Context(), ""); !errors.Is(err, errDriveFolderGone) {
		t.Fatalf("listing a root folder in the trash: %v", err)
	}
}

// What was true when a file was listed is checked again on every read.
func TestDriveGetChecksTheReplyAgain(t *testing.T) {
	for name, test := range map[string]struct {
		edit func(*fakeDrive, *fakeDriveFile)
		want error
	}{
		"another owner": {func(_ *fakeDrive, f *fakeDriveFile) { f.owner, f.sharedWith = "account-2", []string{"account-1"} }, errDriveForeign},
		"no nexRepo":    {func(_ *fakeDrive, f *fakeDriveFile) { f.Properties = nil }, errDriveForeign},
		"moved out":     {func(_ *fakeDrive, f *fakeDriveFile) { f.Parents = []string{fakeDriveMyRoot + "account-1"} }, errDriveForeign},
		"in the trash":  {func(_ *fakeDrive, f *fakeDriveFile) { f.Trashed = true }, os.ErrNotExist},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeDrive(t)
			c, r := fake.newRepository(t)
			f := uploadDriveTestFile(t, c, r, []byte("data"))
			unseen := newDriveUpload(t, c, r, []byte("data"))
			fake.add("account-1", driveFile{ID: unseen.ID, Name: "a", Parents: unseen.Parents, Properties: map[string]string{driveRepositoryProperty: r.id}}, nil)
			fake.mu.Lock()
			test.edit(fake, fake.files[f.ID])
			test.edit(fake, fake.files[unseen.ID])
			fake.mu.Unlock()
			for _, file := range []driveFile{f, unseen} {
				if got, err := r.Get(t.Context(), file); !errors.Is(err, test.want) {
					t.Errorf("got %+v %v", got, err)
				}
			}
		})
	}
}

func TestDriveRechecksLocationBeforeMutation(t *testing.T) {
	for _, change := range []string{"file moved", "parent moved", "ownership changed", "mark removed"} {
		t.Run(change, func(t *testing.T) {
			fake := newFakeDrive(t)
			_, root := fake.newRepository(t)
			mark := map[string]string{driveRepositoryProperty: root.id}
			parent := fake.add("account-1", driveFile{Name: "point", MimeType: driveFolderType, Parents: []string{root.id}, Properties: mark}, nil)
			file := fake.add("account-1", driveFile{Name: "disk", Parents: []string{parent.ID}, Properties: mark}, nil)
			if _, err := root.List(t.Context(), ""); err != nil {
				t.Fatal(err)
			}
			fake.mu.Lock()
			f := fake.files[file.ID]
			switch change {
			case "file moved":
				f.Parents = []string{fakeDriveMyRoot + "account-1"}
			case "parent moved":
				fake.files[parent.ID].Parents = []string{fakeDriveMyRoot + "account-1"}
			case "ownership changed":
				f.owner, f.sharedWith = "account-2", []string{"account-1"}
			case "mark removed":
				f.Properties = nil
			}
			fake.mu.Unlock()
			if err := root.Rename(t.Context(), file, "renamed"); !errors.Is(err, errDriveForeign) {
				t.Errorf("rename: %v", err)
			}
			if err := root.Delete(t.Context(), file); !errors.Is(err, errDriveForeign) {
				t.Errorf("delete: %v", err)
			}
			if fake.count("rename")+fake.count("delete") != 0 {
				t.Errorf("sent a mutation: %v", fake.requests)
			}
		})
	}
}

func TestDriveRechecksLocationAfterTokenRefresh(t *testing.T) {
	fake := newFakeDrive(t)
	c, root := fake.newRepository(t)
	file := uploadDriveTestFile(t, c, root, []byte("data"))
	fake.inject(&fakeDriveFault{on: "delete", times: 1, status: http.StatusUnauthorized, body: fakeDriveUnauthorized, before: func() {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		fake.files[file.ID].Parents = []string{fakeDriveMyRoot + "account-1"}
	}})
	if err := root.Delete(t.Context(), file); !errors.Is(err, errDriveForeign) || fake.count("delete") != 1 {
		t.Fatalf("retried delete after the file moved: %v, %v", err, fake.requests)
	}
}

// Another host may have made a point's state file moments ago, before Google lists it.
func TestDriveReadsAnUnlistedStateFile(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	mark := map[string]string{driveRepositoryProperty: r.id}
	state := driveTestID(t, driveClientFor("account-1", fake.signIn("account-1")))
	point := fake.add("account-1", driveFile{Name: "point", MimeType: driveFolderType, Parents: []string{r.id},
		Properties: map[string]string{driveRepositoryProperty: r.id, driveStateProperty: state}}, nil)
	fake.listDelay = time.Hour
	fake.add("account-1", driveFile{ID: state, Name: ".nex-state", Parents: []string{point.ID}, Properties: mark}, nil)
	delete(c.generated, state) // the other host's client made it

	fresh := c.root(r.id)
	for _, handle := range []*driveRoot{r, fresh} {
		if files, err := handle.List(t.Context(), ""); err != nil || len(files) != 1 {
			t.Fatalf("listed %+v %v", files, err)
		}
	}
	ask := driveFile{ID: state, Parents: []string{point.ID}}
	if _, err := r.Get(t.Context(), ask); err != nil {
		t.Fatalf("state named by a listed point: %v", err)
	}
	unnamed := driveFile{ID: "another", Parents: []string{point.ID}}
	if _, err := r.Get(t.Context(), unnamed); !errors.Is(err, errDriveForeign) || fake.named("another") {
		t.Fatalf("an ID the point does not name: %v", err)
	}
	for name, edit := range map[string]func(*fakeDriveFile){
		"another owner":  func(f *fakeDriveFile) { f.owner, f.sharedWith = "account-2", []string{"account-1"} },
		"another parent": func(f *fakeDriveFile) { f.Parents = []string{r.id} },
		"no nexRepo":     func(f *fakeDriveFile) { f.Properties = nil },
	} {
		t.Run(name, func(t *testing.T) {
			fake.mu.Lock()
			saved := *fake.files[state]
			edit(fake.files[state])
			fake.mu.Unlock()
			if _, err := fresh.Get(t.Context(), ask); !errors.Is(err, errDriveForeign) {
				t.Errorf("trusted: %v", err)
			}
			fake.mu.Lock()
			*fake.files[state] = saved
			fake.mu.Unlock()
		})
	}
}

func TestDriveListing(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	fake.pageSize = 2
	folder, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "it's", MimeType: driveFolderType, Parents: []string{r.id}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b", "c", "d"} {
		if _, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: name, Parents: []string{folder.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	other := c.root(r.id)
	files, err := other.List(t.Context(), "")
	if err != nil || len(files) != 5 || fake.count("list") != 3 {
		t.Fatalf("%d files in %d pages: %v", len(files), fake.count("list"), err)
	}
	if files, err = other.List(t.Context(), "name = "+driveQuote("it's")+" or name = 'a'"); err != nil || len(files) != 2 || files[0].Created.IsZero() {
		t.Fatalf("by name: %+v %v", files, err)
	}
	// A handle that has seen only a file still finds its way up to the root folder.
	narrow := c.root(r.id)
	if files, err = narrow.List(t.Context(), "name = 'd'"); err != nil || len(files) != 1 {
		t.Fatalf("by name: %+v %v", files, err)
	}
	if _, err := narrow.Get(t.Context(), files[0]); err != nil {
		t.Fatal(err)
	}
	fake.listDelay = 5 * time.Second
	if _, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "late", Parents: []string{r.id}}); err != nil {
		t.Fatal(err)
	}
	if files, err = r.List(t.Context(), "name = 'late'"); err != nil || len(files) != 0 {
		t.Fatalf("listed at once: %+v %v", files, err)
	}
	fake.advance(driveListingDelay)
	if files, err = r.List(t.Context(), "name = 'late'"); err != nil || len(files) != 1 {
		t.Fatalf("not listed after the delay: %+v %v", files, err)
	}
	if err := r.Delete(t.Context(), folder); err != nil {
		t.Fatal(err)
	}
	fake.advance(driveListingDelay)
	if files, err = r.List(t.Context(), ""); err != nil || len(files) != 1 {
		t.Fatalf("after deleting the folder: %+v %v", files, err)
	}
}

func TestDriveIncompleteListingIsAnError(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	uploadDriveTestFile(t, c, r, []byte("data"))
	fake.incomplete = true
	if files, err := r.List(t.Context(), ""); err == nil || files != nil {
		t.Fatalf("listed %+v", files)
	}
	if roots, err := c.Roots(t.Context()); err == nil || len(roots) != 0 {
		t.Fatalf("root folders %+v", roots)
	}
}

// The fake must show files in a deleted folder for as long as Google does.
func TestDriveDeletedFolderEmptiesLater(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	fake.childDelay = 5200 * time.Millisecond
	folder, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "point", MimeType: driveFolderType, Parents: []string{r.id}})
	if err != nil {
		t.Fatal(err)
	}
	child, err := r.Create(t.Context(), driveFile{ID: driveTestID(t, c), Name: "a", Parents: []string{folder.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(t.Context(), folder); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(t.Context(), folder); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the folder: %v", err)
	}
	if _, err := r.Get(t.Context(), child); err != nil {
		t.Fatalf("its file, at once: %v", err)
	}
	other := anotherDriveClient(c).root(r.id)
	if files, err := other.List(t.Context(), ""); err != nil || len(files) != 1 {
		t.Fatalf("listed at once: %+v %v", files, err)
	}
	fake.advance(5200 * time.Millisecond)
	if _, err := r.Get(t.Context(), child); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("its file, later: %v", err)
	}
	if files, err := other.List(t.Context(), ""); err != nil || len(files) != 0 {
		t.Fatalf("listed later: %+v %v", files, err)
	}
}

// A listing knows at once what this client did, and after the delay it believes only Google.
func TestDriveListingKnowsOwnChanges(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	fake.listDelay, fake.childDelay = driveListingDelay-time.Second, 5*time.Second
	create := func(f driveFile) driveFile {
		t.Helper()
		f.ID = driveTestID(t, c)
		made, err := r.Create(t.Context(), f)
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	folder := create(driveFile{Name: "folder", MimeType: driveFolderType, Parents: []string{r.id}})
	file := create(driveFile{Name: "a", Parents: []string{folder.ID}})
	own, other := c.root(r.id), anotherDriveClient(c).root(r.id)
	join := func(files []driveFile, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range files {
			names = append(names, f.Name)
		}
		slices.Sort(names)
		return strings.Join(names, " ")
	}
	names := func(r *driveRoot) string { t.Helper(); return join(r.List(t.Context(), "")) }
	if got := join(own.Folders(t.Context(), []string{"a", "folder"})) + ", " + join(own.Within(t.Context(), []driveFile{folder})); got != "folder, a" {
		t.Fatalf("own new files by name and by folder: %q", got)
	}
	if got := names(own); got != "a folder" {
		t.Fatalf("own new files: %q", got)
	}
	if got := names(other); got != "" {
		t.Fatalf("another host's new files: %q", got)
	}
	if _, err := own.Get(t.Context(), file); err != nil {
		t.Fatalf("a listed own file: %v", err)
	}
	fake.advance(driveListingDelay)
	if err := own.Rename(t.Context(), file, "b"); err != nil {
		t.Fatal(err)
	}
	if got := names(own) + ", " + names(other); got != "b folder, a folder" {
		t.Fatalf("a renamed file: %q", got)
	}
	if err := own.Delete(t.Context(), folder); err != nil {
		t.Fatal(err)
	}
	if got := names(own) + ", " + names(other); got != ", a folder" {
		t.Fatalf("a deleted folder: %q", got)
	}

	// Someone else removes or renames a new file, and another repository has new files too.
	late := create(driveFile{Name: "late", Parents: []string{r.id}})
	fake.mu.Lock()
	fake.remove(fake.files[late.ID])
	fake.mu.Unlock()
	fake.advance(driveListingDelay)
	if got := names(own); got != "" {
		t.Fatalf("listed %q after the delay", got)
	}
	fake.listDelay = 0
	mine := create(driveFile{Name: "mine", Parents: []string{r.id}})
	fake.mu.Lock()
	fake.change(fake.files[mine.ID], func() { fake.files[mine.ID].Name = "theirs" })
	fake.mu.Unlock()
	if got := names(own); got != "theirs" {
		t.Fatalf("a file renamed by someone else: %q", got)
	}
	_, second := fake.newRepository(t)
	if got := names(c.root(second.id)); got != "" {
		t.Fatalf("another repository's files: %q", got)
	}
	// Without an account, as during a sign-in, a client's changes are its own.
	if a, b := driveClientFor("", c.credential), driveClientFor("", c.credential); a.recent == b.recent {
		t.Fatal("two sign-ins share their changes")
	}
}

// Google may take a disk image for malware. Its owner can still have it back.
func TestDriveDownloadsFlaggedFiles(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	f := uploadDriveTestFile(t, c, r, []byte("flagged disk"))
	fake.mu.Lock()
	fake.files[f.ID].flagged = true
	fake.mu.Unlock()
	for _, offset := range []int64{0, 8} {
		body, err := r.Download(t.Context(), f, offset, f.Size)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(body)
		_ = body.Close()
		if err != nil || string(got) != "flagged disk"[offset:] {
			t.Fatalf("from %d: %q %v", offset, got, err)
		}
	}
}

func TestDriveDownload(t *testing.T) {
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	content := driveTestContent(driveMiB)
	f := uploadDriveTestFile(t, c, r, content)
	read := func(offset int64) ([]byte, error) {
		body, err := r.Download(t.Context(), f, offset, f.Size)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		return io.ReadAll(body)
	}
	for _, offset := range []int64{0, 1, 600_000, driveMiB} {
		if got, err := read(offset); err != nil || !bytes.Equal(got, content[offset:]) {
			t.Fatalf("from %d: %d bytes, %v", offset, len(got), err)
		}
	}
	fake.inject(&fakeDriveFault{on: "download", times: 1, drop: true, dropAfter: 600_000})
	got, err := read(0)
	if !errors.Is(err, errDriveUnreachable) || !bytes.Equal(got, content[:len(got)]) {
		t.Fatalf("a dropped download gave %d bytes and %v", len(got), err)
	}
	if rest, err := read(int64(len(got))); err != nil || !bytes.Equal(append(got, rest...), content) {
		t.Fatalf("resumed download: %v", err)
	}
	// A service that ignores the range must not be taken for the rest of the file.
	fake.inject(&fakeDriveFault{on: "download", status: http.StatusOK, body: "whole"})
	if _, err := read(10); err == nil {
		t.Fatal("a reply from the wrong position was accepted")
	}
}

// A large file comes over several connections at once, and reads as one.
func TestDriveParallelDownload(t *testing.T) {
	part := driveDownloadPart
	driveDownloadPart = 64 << 10
	t.Cleanup(func() { driveDownloadPart = part })
	fake := newFakeDrive(t)
	c, r := fake.newRepository(t)
	content := driveTestContent(driveMiB + 123) // 17 parts, so buffers are used again
	f := uploadDriveTestFile(t, c, r, content)
	open := func(ctx context.Context) io.ReadCloser { return (&driveTree{root: r}).reader(ctx, f) }

	// The first request is answered only once all the others of the window have arrived.
	fake.inject(&fakeDriveFault{on: "download", times: 1, before: func() {
		for deadline := time.Now().Add(10 * time.Second); fake.count("download") < driveDownloads; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Error("the parts are not requested at once")
				return
			}
		}
	}},
		&fakeDriveFault{on: "download", skip: 3, times: 2, drop: true, dropAfter: 10_000},
		&fakeDriveFault{on: "download", skip: 6, times: 2, status: http.StatusTooManyRequests, body: fakeDriveTooMany})
	body := open(t.Context())
	got, err := io.ReadAll(body)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("read %d of %d bytes: %v", len(got), len(content), err)
	}
	if n := fake.count("download"); n != 17+4 {
		t.Fatalf("%d downloads", n)
	}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}

	t.Run("closed early", func(t *testing.T) {
		before := fake.count("download")
		body := open(t.Context())
		if _, err := io.ReadFull(body, make([]byte, 10)); err != nil {
			t.Fatal(err)
		}
		if err := body.Close(); err != nil {
			t.Fatal(err)
		}
		if n := fake.count("download") - before; n > driveDownloads {
			t.Fatalf("%d downloads", n)
		}
		if _, err := body.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("read after close: %v", err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		fake.inject(&fakeDriveFault{on: "download", skip: 10, times: 1, before: cancel})
		body := open(ctx)
		defer body.Close()
		if got, err := io.ReadAll(body); !errors.Is(err, context.Canceled) || !bytes.HasPrefix(content, got) {
			t.Fatalf("read %d bytes: %v", len(got), err)
		}
	})
	t.Run("a part fails for good", func(t *testing.T) {
		fake.inject(&fakeDriveFault{on: "download", skip: 10, times: 1, status: http.StatusNotFound, body: fakeDriveNotFound})
		body := open(t.Context())
		defer body.Close()
		if got, err := io.ReadAll(body); !errors.Is(err, os.ErrNotExist) || !bytes.HasPrefix(content, got) {
			t.Fatalf("read %d bytes: %v", len(got), err)
		}
	})
	t.Run("shorter than listed", func(t *testing.T) {
		fake.mu.Lock()
		fake.files[f.ID].content = content[:100_000]
		fake.mu.Unlock()
		body := open(t.Context())
		defer body.Close()
		if got, err := io.ReadAll(body); err != nil || !bytes.Equal(got, content[:100_000]) {
			t.Fatalf("read %d bytes: %v", len(got), err)
		}
	})
}

func TestDriveClockError(t *testing.T) {
	const year = 365 * 24 * time.Hour
	for name, test := range map[string]struct {
		google, skew time.Duration // the fake's certificate is valid from 1970 to 2084
		clock        bool
	}{
		"host far ahead":       {0, 64 * year, true},
		"host before build":    {0, -70 * year, true},
		"certificate too old":  {64 * year, 0, false},
		"a few minutes behind": {64 * year, -4 * time.Minute, false},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeDrive(t)
			fake.advance(test.google)
			fake.skew = test.skew
			_, err := driveClientFor("account-1", fake.signIn("account-1")).About(t.Context())
			if err == nil || errors.Is(err, errDriveClock) != test.clock || errors.Is(err, errDriveSignIn) {
				t.Fatalf("got %v", err)
			}
			if fake.count("token")+fake.count("about") != 0 || len(fake.waits) != 0 {
				t.Fatalf("requests %v, waits %v", fake.requests, fake.waits)
			}
		})
	}
	t.Run("wrong clock, valid certificate", func(t *testing.T) {
		fake := newFakeDrive(t)
		fake.skew = 10 * time.Minute
		if _, err := driveClientFor("account-1", fake.signIn("account-1")).About(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

// A dead connection fails by the same rule as the other remote repositories.
func TestDriveConnectionsWatchProgress(t *testing.T) {
	fake := newFakeDrive(t)
	c := driveClientFor("account-1", fake.signIn("account-1"))
	conn, err := c.http.Transport.(*http.Transport).DialContext(t.Context(), "tcp", fake.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if watched, ok := conn.(progressConn); !ok || watched.timeout != 2*time.Minute {
		t.Fatalf("connection is %T", conn)
	}
}

// A timeout reads as before everywhere. Only who asks learns what Google answered until then.
func TestDrivePatienceKeepsGooglesAnswer(t *testing.T) {
	busy := newDriveFailure(http.StatusServiceUnavailable, "backendError")
	for name, test := range map[string]struct {
		before []error // the tries, with nil for progress
		ended  error
		late   bool
	}{
		"answered":             {[]error{busy}, context.DeadlineExceeded, true},
		"then the line failed": {[]error{busy, errDriveUnreachable}, context.DeadlineExceeded, true},
		"then progress":        {[]error{busy, nil}, context.DeadlineExceeded, false},
		"slow":                 {[]error{errDriveUnreachable}, context.DeadlineExceeded, false},
		"cancelled":            {[]error{busy}, context.Canceled, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := (&driveClient{env: driveEnvironment{sleep: func(context.Context, time.Duration) error { return nil }}}).patience()
			for _, err := range test.before {
				if err == nil {
					p.progress()
				} else if err := p.next(t.Context(), err); err != nil {
					t.Fatal(err)
				}
			}
			err := p.next(t.Context(), test.ended)
			var late driveLateAnswer
			if !errors.Is(err, test.ended) || err.Error() != test.ended.Error() || errors.As(err, new(driveFailure)) {
				t.Fatalf("the timeout became %v", err)
			}
			if errors.As(err, &late) != test.late || test.late && late.answer != error(busy) {
				t.Fatalf("answer = %v", late.answer)
			}
		})
	}
}

func TestDriveClientReleasedWithCredential(t *testing.T) {
	for _, action := range []string{"forget", "eject"} {
		t.Run(action, func(t *testing.T) {
			r := newDriveTest(t)
			if err := r.backend.Verify(t.Context()); err != nil {
				t.Fatal(err)
			}
			resolved, err := ResolveBackupCredential(r.s, r.repo)
			if err != nil {
				t.Fatal(err)
			}
			other := driveClientFor("account-2", r.fake.signIn("account-2"))
			switch action {
			case "forget":
				backupSaveRepos(t, r.s)
				if err := retireBackupRepositoryCredential(r.s, r.repo); err != nil {
					t.Fatal(err)
				}
			case "eject":
				r.s.State.ClusterID = "cluster-2"
				if err := eraseForeignBackupCredentials(r.s); err != nil {
					t.Fatal(err)
				}
			}
			// A caller that resolved its credential just before removal can open the
			// backend later. It must not cache that credential again.
			_, _ = newGDriveBackupStorageWithCredential(r.s, r.repo, resolved)
			driveClientsMu.Lock()
			defer driveClientsMu.Unlock()
			if driveClients["account-1"] != nil || driveClients["account-2"] != other {
				t.Fatal("expected only the unrelated client to remain cached")
			}
		})
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const diskTransferTestVM = "12345678-1234-4234-8234-123456789012"

// diskTransferTestFolder is diskTransferTestVM's folder on file storage.
const diskTransferTestFolder = "guest-" + diskTransferTestVM

// stubDiskTransferHost makes repositories ready without root-owned paths and shrinks the
// chunk so small files take several requests.
func stubDiskTransferHost(t *testing.T) {
	t.Helper()
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	oldChunk, oldDir := diskTransferChunk, diskTransferCreateDir
	diskTransferChunk = 1024
	diskTransferCreateDir = func(_ context.Context, _ *Store, _, dir string) (bool, error) {
		if err := os.MkdirAll(filepath.Dir(dir), 0711); err != nil {
			return false, err
		}
		if err := os.Mkdir(dir, 0711); !errors.Is(err, os.ErrExist) {
			return err == nil, err
		}
		return false, nil
	}
	t.Cleanup(func() { diskTransferChunk, diskTransferCreateDir = oldChunk, oldDir })
}

func setDiskTransferClock(t *testing.T, now time.Time) {
	t.Helper()
	old := diskTransferNow
	diskTransferNow = func() time.Time { return now }
	t.Cleanup(func() { diskTransferNow = old })
}

func fakeDiskTransferQemuImg(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	if err := os.WriteFile(filepath.Join(dir, "qemu-img"), []byte("#!/bin/sh\necho \"$@\" >> '"+log+"'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func diskTransferTestSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type diskTransferLab struct {
	t                        *testing.T
	receiver, sender         *Store
	receiverRoot, senderRoot string
	server                   *httptest.Server
	pin                      string
}

// newDiskTransferLab is a sender and a receiver, each with a registered local repository, and
// the receiver's data plane behind a TLS server. wrap may stand between them.
func newDiskTransferLab(t *testing.T, wrap func(http.Handler) http.Handler) *diskTransferLab {
	t.Helper()
	stubDiskTransferHost(t)
	l := &diskTransferLab{t: t, receiver: testStore(t), sender: testStore(t), receiverRoot: t.TempDir(), senderRoot: t.TempDir()}
	for _, host := range []struct {
		s    *Store
		root string
	}{{l.receiver, l.receiverRoot}, {l.sender, l.senderRoot}} {
		journal := filepath.Join(host.s.dir, vmhost.JournalDir)
		if err := os.MkdirAll(journal, 0700); err != nil {
			t.Fatal(err)
		}
		writeManagedJournal(t, journal, "storage-1", protocol.Command{OperationID: "storage-1", Kind: "storage-register",
			Storage: &protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: host.root}})
	}
	var handler http.Handler = DiskTransferHandler(l.receiver)
	if wrap != nil {
		handler = wrap(handler)
	}
	l.server = httptest.NewTLSServer(handler)
	t.Cleanup(l.server.Close)
	sum := sha256.Sum256(l.server.Certificate().Raw)
	l.pin = hex.EncodeToString(sum[:])
	return l
}

// source writes a deterministic file into a VM directory of the sender's repository.
func (l *diskTransferLab) source(name string, size int) (string, []byte) {
	l.t.Helper()
	dir := filepath.Join(l.senderRoot, "nex/vms", diskTransferTestFolder)
	if err := os.MkdirAll(dir, 0700); err != nil {
		l.t.Fatal(err)
	}
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*7 + i/251)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		l.t.Fatal(err)
	}
	return path, data
}

func (l *diskTransferLab) target(name string) string {
	return filepath.Join(l.receiverRoot, "nex/vms", diskTransferTestFolder, name)
}

func (l *diskTransferLab) reserve(id string, files []diskTransferFile) string {
	l.t.Helper()
	token, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: id, Files: files, ExpiresAt: diskTransferNow().Add(time.Hour)})
	if err != nil {
		l.t.Fatal(err)
	}
	return token
}

func (l *diskTransferLab) job(id, token string, files []diskTransferFile) diskTransferSendJob {
	return diskTransferSendJob{TransferID: id, Endpoint: l.server.URL, PinSHA256: l.pin, Token: token, Files: files}
}

// do makes a raw data-plane request.
func (l *diskTransferLab) do(method, path, token string, body []byte) (int, diskTransferFileProgress) {
	l.t.Helper()
	req, err := http.NewRequest(method, l.server.URL+path, bytes.NewReader(body))
	if err != nil {
		l.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := l.server.Client().Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	var p diskTransferFileProgress
	_ = json.NewDecoder(resp.Body).Decode(&p)
	return resp.StatusCode, p
}

func waitDiskTransfer(t *testing.T, s *Store, id string) diskTransferProgress {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		p, err := diskTransferSendStatus(s, id)
		if err != nil {
			t.Fatal(err)
		}
		if p.State == "done" || p.State == "failed" {
			return p
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the disk transfer did not finish")
	return diskTransferProgress{}
}

func requireFileContent(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s does not hold the sent bytes: %d bytes, %v", path, len(got), err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("%s mode = %v, %v", path, info, err)
	}
	if _, err := os.Stat(path + ".part"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s.part was left behind: %v", path, err)
	}
}

func TestDiskTransferSendsFilesAndRebasesQcow2(t *testing.T) {
	log := fakeDiskTransferQemuImg(t)
	l := newDiskTransferLab(t, nil)
	baseSource, base := l.source("base.qcow2", 3000)
	headSource, head := l.source("head.qcow2", 5000)
	files := []diskTransferFile{
		{Index: 0, Source: baseSource, Target: l.target("base.qcow2"), Size: 3000, Format: "qcow2"},
		{Index: 1, Source: headSource, Target: l.target("head.qcow2"), Size: 5000, Format: "qcow2", BackingTarget: l.target("base.qcow2")},
	}
	token := l.reserve("move-1", files)
	job := l.job("move-1", token, files)
	if err := startDiskTransferSend(l.sender, job); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "move-1"); p.State != "done" || p.Bytes != 8000 || p.Total != 8000 || p.Error != "" {
		t.Fatalf("sender progress = %+v", p)
	}
	requireFileContent(t, l.target("base.qcow2"), base)
	requireFileContent(t, l.target("head.qcow2"), head)
	calls, err := os.ReadFile(log)
	want := "rebase -u -f qcow2 -F qcow2 -b " + l.target("base.qcow2") + " " + l.target("head.qcow2") + ".part\n"
	if err != nil || string(calls) != want {
		t.Fatalf("qemu-img ran %q, %v; want only %q", calls, err, want)
	}
	receipts, err := diskTransferReceipts(l.receiver, "move-1")
	if err != nil || len(receipts) != 2 || receipts[0] != diskTransferTestSum(base) || receipts[1] != diskTransferTestSum(head) {
		t.Fatalf("receipts = %v, %v", receipts, err)
	}
	if p, err := diskTransferReceiveStatus(l.receiver, "move-1"); err != nil || p.State != "done" || p.Bytes != 8000 || p.Total != 8000 {
		t.Fatalf("receiver progress = %+v, %v", p, err)
	}
	// Starting the finished job again, even with a replaced token, changes nothing.
	if err := startDiskTransferSend(l.sender, l.job("move-1", "another", files)); err != nil {
		t.Fatalf("a finished job was not idempotent: %v", err)
	}
	if err := finishDiskTransfer(l.receiver, "move-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := diskTransferReceiveStatus(l.receiver, "move-1"); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("receiver status after finish = %v", err)
	}
	requireFileContent(t, l.target("head.qcow2"), head)
	if err := finishDiskTransfer(l.receiver, "move-1"); err != nil {
		t.Fatalf("finishing twice: %v", err)
	}
}

func TestDiskTransferRunsThroughThePeerHandlerWithoutClientCertificate(t *testing.T) {
	var lab *diskTransferLab
	lab = newDiskTransferLab(t, func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ClusterPeerHandler(lab.receiver).ServeHTTP(w, r) })
	})
	source, data := lab.source("disk.qcow2", 2500)
	files := []diskTransferFile{{Index: 0, Source: source, Target: lab.target("disk.qcow2"), Size: 2500, Format: "raw"}}
	token := lab.reserve("move-1", files)
	if err := startDiskTransferSend(lab.sender, lab.job("move-1", token, files)); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, lab.sender, "move-1"); p.State != "done" {
		t.Fatalf("sender progress = %+v", p)
	}
	requireFileContent(t, lab.target("disk.qcow2"), data)
	if status, _ := lab.do(http.MethodGet, "/api/v1/disk-transfer/nothing/0", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("a transfer without a reservation answered %d", status)
	}
	if status, _ := lab.do(http.MethodGet, "/api/v1/disk-transfers/move-1/0", token, nil); status != http.StatusNotFound {
		t.Fatalf("a path beside the route answered %d", status)
	}
}

func TestDiskTransferHandlerProtocol(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, data := l.source("disk.img", 100)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 100, Format: "raw"}}
	token := l.reserve("t1", files)
	file := diskTransferPath + "t1/0"
	for name, c := range map[string]struct {
		method, path, token string
		want                int
	}{
		"no token":         {http.MethodGet, file, "", http.StatusUnauthorized},
		"wrong token":      {http.MethodGet, file, "wrong", http.StatusUnauthorized},
		"unknown transfer": {http.MethodGet, diskTransferPath + "nope/0", token, http.StatusUnauthorized},
		"unknown file":     {http.MethodGet, diskTransferPath + "t1/5", token, http.StatusNotFound},
		"extra segment":    {http.MethodGet, file + "/extra", token, http.StatusNotFound},
		"bad method":       {http.MethodDelete, file, token, http.StatusMethodNotAllowed},
		"get complete":     {http.MethodGet, file + "/complete", token, http.StatusMethodNotAllowed},
	} {
		if status, _ := l.do(c.method, c.path, c.token, nil); status != c.want {
			t.Errorf("%s answered %d, want %d", name, status, c.want)
		}
	}
	if status, p := l.do(http.MethodGet, file, token, nil); status != http.StatusOK || p.Received != 0 || p.Size != 100 || p.Complete {
		t.Fatalf("fresh file = %d %+v", status, p)
	}
	if status, p := l.do(http.MethodPut, file+"?offset=0", token, data[:40]); status != http.StatusOK || p.Received != 40 {
		t.Fatalf("first chunk = %d %+v", status, p)
	}
	// An offset that does not continue the bytes held is refused with the count the receiver holds.
	if status, p := l.do(http.MethodPut, file+"?offset=0", token, data[:40]); status != http.StatusConflict || p.Received != 40 {
		t.Fatalf("repeated chunk = %d %+v", status, p)
	}
	if status, p := l.do(http.MethodPut, file+"?offset=60", token, data[60:]); status != http.StatusConflict || p.Received != 40 {
		t.Fatalf("chunk with a gap = %d %+v", status, p)
	}
	if status, _ := l.do(http.MethodPut, file+"?offset=40", token, data); status != http.StatusBadRequest {
		t.Fatalf("chunk past the end answered %d", status)
	}
	sum, _ := json.Marshal(map[string]string{"sha256": diskTransferTestSum(data)})
	if status, _ := l.do(http.MethodPost, file+"/complete", token, sum); status != http.StatusConflict {
		t.Fatalf("completing a partial file answered %d", status)
	}
	if status, p := l.do(http.MethodPut, file+"?offset=40", token, data[40:]); status != http.StatusOK || p.Received != 100 {
		t.Fatalf("last chunk = %d %+v", status, p)
	}
	if status, _ := l.do(http.MethodPost, file+"/complete", token, []byte(`{"sha256":"xyz"}`)); status != http.StatusBadRequest {
		t.Fatalf("a malformed checksum answered %d", status)
	}
	wrong, _ := json.Marshal(map[string]string{"sha256": strings.Repeat("0", 64)})
	if status, p := l.do(http.MethodPost, file+"/complete", token, wrong); status != http.StatusUnprocessableEntity || p.Error == "" {
		t.Fatalf("a wrong checksum = %d %+v", status, p)
	}
	// The mismatch starts the file over and the target does not exist.
	if status, p := l.do(http.MethodGet, file, token, nil); status != http.StatusOK || p.Received != 0 || p.Error == "" {
		t.Fatalf("file after a mismatch = %d %+v", status, p)
	}
	if status, err := diskTransferReceiveStatus(l.receiver, "t1"); err != nil || status.State != "failed" {
		t.Fatalf("receiver after a mismatch = %+v, %v", status, err)
	}
	for _, p := range []string{files[0].Target, files[0].Target + ".part"} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s exists after a mismatch: %v", p, err)
		}
	}
	if status, _ := l.do(http.MethodPut, file+"?offset=0", token, data); status != http.StatusOK {
		t.Fatalf("resending answered %d", status)
	}
	for range 2 { // completing is repeatable
		if status, p := l.do(http.MethodPost, file+"/complete", token, sum); status != http.StatusOK || !p.Complete || p.SHA256 != diskTransferTestSum(data) {
			t.Fatalf("complete = %d %+v", status, p)
		}
	}
	requireFileContent(t, files[0].Target, data)
	if status, _ := l.do(http.MethodPut, file+"?offset=100", token, data[:1]); status != http.StatusBadRequest {
		t.Fatalf("a chunk after completion answered %d", status)
	}
	if status, _ := l.do(http.MethodPut, file+"?offset=0", token, data[:10]); status != http.StatusConflict {
		t.Fatalf("a chunk for a finished file answered %d", status)
	}
}

func TestDiskTransferTokenAndPinFailuresArePermanent(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, data := l.source("disk.img", 2000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 2000, Format: "raw"}}
	token := l.reserve("t1", files)
	bad := l.job("t1", "wrong-token", files)
	if err := startDiskTransferSend(l.sender, bad); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t1"); p.State != "failed" || p.Retryable || !strings.Contains(p.Error, "token") {
		t.Fatalf("progress with a wrong token = %+v", p)
	}
	if err := startDiskTransferSend(l.sender, bad); err == nil {
		t.Fatal("a permanently failed job restarted with the same token")
	}
	if err := startDiskTransferSend(l.sender, l.job("t1", token, files)); err != nil {
		t.Fatalf("a replaced token did not restart the job: %v", err)
	}
	if p := waitDiskTransfer(t, l.sender, "t1"); p.State != "done" {
		t.Fatalf("progress with the right token = %+v", p)
	}
	requireFileContent(t, files[0].Target, data)

	// Another VM's copy: a reservation never adds to a VM folder that already holds files.
	other := []diskTransferFile{{Index: 0, Source: source, Target: filepath.Join(l.receiverRoot, "nex/vms", "other-22222222-2222-4222-8222-222222222222", "other.img"), Size: 2000, Format: "raw"}}
	otherToken := l.reserve("t2", other)
	wrongPin := l.job("t2", otherToken, other)
	wrongPin.PinSHA256 = strings.Repeat("0", 64)
	if err := startDiskTransferSend(l.sender, wrongPin); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t2"); p.State != "failed" || p.Retryable || !strings.Contains(p.Error, "pinned") {
		t.Fatalf("progress with a wrong pin = %+v", p)
	}
	if _, err := os.Stat(other[0].Target + ".part"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a sender that failed the pin wrote data: %v", err)
	}

	unreachable := l.job("t3", token, []diskTransferFile{{Index: 0, Source: source, Target: l.target("third.img"), Size: 2000, Format: "raw"}})
	unreachable.Endpoint = "https://127.0.0.1:1"
	if err := startDiskTransferSend(l.sender, unreachable); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t3"); p.State != "failed" || !p.Retryable {
		t.Fatalf("progress with an unreachable receiver = %+v", p)
	}
}

func TestDiskTransferResumesAfterAnInterruptedChunk(t *testing.T) {
	var (
		mu      sync.Mutex
		offsets []int64
		cut     atomic.Bool
	)
	cut.Store(true)
	l := newDiskTransferLab(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
				mu.Lock()
				offsets = append(offsets, offset)
				mu.Unlock()
				if cut.Load() && offset == 2048 {
					if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
						conn.Close()
					}
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	source, data := l.source("disk.qcow2", 5000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.qcow2"), Size: 5000, Format: "raw"}}
	token := l.reserve("t1", files)
	job := l.job("t1", token, files)
	if err := startDiskTransferSend(l.sender, job); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t1"); p.State != "failed" || !p.Retryable || p.Bytes != 2048 {
		t.Fatalf("progress after the connection dropped = %+v", p)
	}
	if p, err := diskTransferReceiveStatus(l.receiver, "t1"); err != nil || p.State != "running" || p.Bytes != 2048 || p.Total != 5000 {
		t.Fatalf("receiver after the connection dropped = %+v, %v", p, err)
	}
	cut.Store(false)
	if err := startDiskTransferSend(l.sender, job); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t1"); p.State != "done" || p.Bytes != 5000 {
		t.Fatalf("progress after resuming = %+v", p)
	}
	requireFileContent(t, files[0].Target, data)
	mu.Lock()
	defer mu.Unlock()
	zero := 0
	for _, offset := range offsets {
		if offset == 0 {
			zero++
		}
	}
	if zero != 1 || offsets[len(offsets)-1] != 4096 {
		t.Fatalf("chunk offsets %v: the resumed sender did not continue from the receiver's count", offsets)
	}
}

func TestDiskTransferResendsOnceOnAChecksumMismatch(t *testing.T) {
	for name, c := range map[string]struct {
		corrupt int32
		done    bool
	}{"once": {1, true}, "every time": {2, false}} {
		t.Run(name, func(t *testing.T) {
			var corrupt, starts atomic.Int32
			corrupt.Store(c.corrupt)
			l := newDiskTransferLab(t, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPut && r.URL.Query().Get("offset") == "0" {
						starts.Add(1)
						if corrupt.Add(-1) >= 0 {
							b, _ := io.ReadAll(r.Body)
							b[0] ^= 0xff
							r.Body = io.NopCloser(bytes.NewReader(b))
						}
					}
					next.ServeHTTP(w, r)
				})
			})
			source, data := l.source("disk.img", 3000)
			files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
			token := l.reserve("t1", files)
			if err := startDiskTransferSend(l.sender, l.job("t1", token, files)); err != nil {
				t.Fatal(err)
			}
			p := waitDiskTransfer(t, l.sender, "t1")
			if c.done {
				if p.State != "done" || starts.Load() != 2 {
					t.Fatalf("progress = %+v after %d sends", p, starts.Load())
				}
				requireFileContent(t, files[0].Target, data)
				return
			}
			if p.State != "failed" || p.Retryable || !strings.Contains(p.Error, "differs") || starts.Load() != 2 {
				t.Fatalf("progress = %+v after %d sends", p, starts.Load())
			}
			if _, err := os.Stat(files[0].Target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a file that never matched exists: %v", err)
			}
		})
	}
}

func TestDiskTransferReservationExpires(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, data := l.source("disk.img", 100)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 100, Format: "raw"}}
	for name, expires := range map[string]time.Time{"in the past": time.Now().Add(-time.Minute), "beyond 72 hours": time.Now().Add(73 * time.Hour)} {
		if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "bad", Files: files, ExpiresAt: expires}); err == nil {
			t.Errorf("a reservation expiring %s was accepted", name)
		}
	}
	token, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", Files: files})
	if err != nil {
		t.Fatalf("a reservation without an expiry: %v", err)
	}
	stored, err := loadDiskTransferReservation(l.receiver, "t1")
	if err != nil || time.Until(stored.Reservation.ExpiresAt) < 23*time.Hour {
		t.Fatalf("default expiry = %v, %v", stored.Reservation.ExpiresAt, err)
	}
	file := diskTransferPath + "t1/0"
	if status, _ := l.do(http.MethodPut, file+"?offset=0", token, data[:10]); status != http.StatusOK {
		t.Fatalf("a chunk answered %d", status)
	}
	setDiskTransferClock(t, time.Now().Add(25*time.Hour))
	if status, _ := l.do(http.MethodGet, file, token, nil); status != http.StatusUnauthorized {
		t.Fatalf("an expired reservation answered %d", status)
	}
	if p, err := diskTransferReceiveStatus(l.receiver, "t1"); err != nil || p.State != "failed" || !strings.Contains(p.Error, "stopped waiting") {
		t.Fatalf("expired receiver status = %+v, %v", p, err)
	}
}

// Expiry only stops the data plane. Nothing on the host sweeps an expired reservation: making
// another reservation removes nothing, reserving again renews it with the bytes it holds, and its
// owner's abort still removes everything it made.
func TestExpiredReservationKeepsItsArtifacts(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, data := l.source("disk.img", 100)
	files := []diskTransferFile{
		{Index: 0, Source: source, Target: l.target("done.img"), Size: 100, Format: "raw"},
		{Index: 1, Source: source, Target: l.target("partial.img"), Size: 100, Format: "raw"},
	}
	token := l.reserve("t1", files)
	sum, _ := json.Marshal(map[string]string{"sha256": diskTransferTestSum(data)})
	l.do(http.MethodPut, diskTransferPath+"t1/0?offset=0", token, data)
	if status, _ := l.do(http.MethodPost, diskTransferPath+"t1/0/complete", token, sum); status != http.StatusOK {
		t.Fatalf("complete answered %d", status)
	}
	l.do(http.MethodPut, diskTransferPath+"t1/1?offset=0", token, data[:10])
	setDiskTransferClock(t, time.Now().Add(25*time.Hour))
	l.reserve("t2", []diskTransferFile{{Index: 0, Source: "/s/a", Target: filepath.Join(l.receiverRoot, "nex/vms", "other-22222222-2222-4222-8222-222222222222", "disk.img"), Size: 10, Format: "raw"}})
	requireFileContent(t, files[0].Target, data)
	if _, err := os.Stat(files[1].Target + ".part"); err != nil {
		t.Fatalf("another reservation swept an expired one's partial file: %v", err)
	}
	renewed := l.reserve("t1", files)
	if status, p := l.do(http.MethodGet, diskTransferPath+"t1/1", renewed, nil); status != http.StatusOK || p.Received != 10 {
		t.Fatalf("the renewed reservation = %d %+v", status, p)
	}
	if status, p := l.do(http.MethodGet, diskTransferPath+"t1/0", renewed, nil); status != http.StatusOK || !p.Complete {
		t.Fatalf("the renewed reservation lost a received file: %d %+v", status, p)
	}
	setDiskTransferClock(t, time.Now().Add(50*time.Hour))
	if err := abortDiskTransfer(context.Background(), l.receiver, "t1"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{files[0].Target, files[1].Target + ".part", filepath.Dir(files[0].Target)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("abort after expiry left %s: %v", path, err)
		}
	}
}

func TestDiskTransferReservationRefusesTargetsOutsideRegisteredStorage(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	if err := os.MkdirAll(filepath.Dir(l.target("x")), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.target("exists.img"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	stage := diskTransferStageDir(l.receiver, "t1")
	outside := filepath.Join(t.TempDir(), "disk.img")
	one := func(f diskTransferFile) []diskTransferFile {
		f.Source, f.Size = "/source/disk.img", 100
		if f.Format == "" {
			f.Format = "raw"
		}
		return []diskTransferFile{f}
	}
	for name, files := range map[string][]diskTransferFile{
		"outside any repository": one(diskTransferFile{Target: outside}),
		"relative":               one(diskTransferFile{Target: "disk.img"}),
		"not in a VM directory":  one(diskTransferFile{Target: filepath.Join(l.receiverRoot, "nex/vms", "disk.img")}),
		"another VM's subdir":    one(diskTransferFile{Target: filepath.Join(l.receiverRoot, "nex/vms", diskTransferTestFolder, "snapshots", "disk.img")}),
		"already exists":         one(diskTransferFile{Target: l.target("exists.img")}),
		"unregistered volume":    one(diskTransferFile{Target: "/dev/nex_0123456789abcdef0123456789abcdef/nex-" + diskTransferTestVM + "-disk-0"}),
		"backing outside":        one(diskTransferFile{Target: l.target("a.img"), Format: "qcow2", BackingTarget: outside}),
		"stage subdirectory":     one(diskTransferFile{Target: filepath.Join(stage, "a", "fw")}),
		"stage as qcow2":         {{Index: 0, Source: "/s", Target: filepath.Join(stage, "fw"), Size: 10, Format: "qcow2"}},
		"stage with backing":     {{Index: 0, Source: "/s", Target: filepath.Join(stage, "fw"), Size: 10, Format: "raw", BackingTarget: l.target("b.img")}},
		"repeated target":        append(one(diskTransferFile{Target: l.target("a.img")}), diskTransferFile{Index: 1, Source: "/s", Target: l.target("a.img"), Size: 1, Format: "raw"}),
		"index gap":              one(diskTransferFile{Index: 1, Target: l.target("a.img")}),
		"no size":                {{Index: 0, Source: "/s", Target: l.target("a.img"), Format: "raw"}},
		"odd format":             one(diskTransferFile{Target: l.target("a.img"), Format: "unsupported"}),
	} {
		if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", Files: files, ExpiresAt: time.Now().Add(time.Hour)}); err == nil {
			t.Errorf("%s: the reservation was accepted", name)
		}
	}
	if _, err := diskTransferReceiveStatus(l.receiver, "t1"); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("a refused reservation left state behind: %v", err)
	}
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "../t1", Files: one(diskTransferFile{Target: l.target("a.img")}), ExpiresAt: time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("an unsafe transfer ID was accepted")
	}
	// A staged raw file directly in the staging directory is allowed.
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", Files: one(diskTransferFile{Target: filepath.Join(stage, "nvram.fd")}), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("a staged file was refused: %v", err)
	}
}

func TestDiskTransferReservationRotatesTheTokenAndReplacesUntouchedFiles(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, data := l.source("disk.img", 100)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 100, Format: "raw"}}
	first := l.reserve("t1", files)
	second := l.reserve("t1", files)
	file := diskTransferPath + "t1/0"
	if first == second {
		t.Fatal("rotating the reservation returned the same token")
	}
	if status, _ := l.do(http.MethodGet, file, first, nil); status != http.StatusUnauthorized {
		t.Fatalf("the replaced token answered %d", status)
	}
	if status, p := l.do(http.MethodGet, file, second, nil); status != http.StatusOK || p.Size != 100 {
		t.Fatalf("the new token = %d %+v", status, p)
	}
	stored, err := os.ReadFile(filepath.Join(diskTransferReceiverDir(l.receiver, "t1"), "reservation.json"))
	if err != nil || strings.Contains(string(stored), first) || strings.Contains(string(stored), second) {
		t.Fatalf("the reservation record keeps a token: %v", err)
	}
	// The final size may change while nothing has arrived.
	resized := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 120, Format: "raw"}}
	third := l.reserve("t1", resized)
	if status, p := l.do(http.MethodGet, file, third, nil); status != http.StatusOK || p.Size != 120 {
		t.Fatalf("the resized reservation = %d %+v", status, p)
	}
	if status, _ := l.do(http.MethodPut, file+"?offset=0", third, data[:10]); status != http.StatusOK {
		t.Fatalf("a chunk answered %d", status)
	}
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", Files: files, ExpiresAt: time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("the files changed after data arrived")
	}
	fourth := l.reserve("t1", resized)
	if status, p := l.do(http.MethodGet, file, fourth, nil); status != http.StatusOK || p.Received != 10 {
		t.Fatalf("rotating after data arrived = %d %+v", status, p)
	}
}

func TestDiskTransferAbortRemovesDataOnTheReceiver(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	_, data := l.source("disk.img", 100)
	files := []diskTransferFile{
		{Index: 0, Source: "/s/a", Target: l.target("done.img"), Size: 100, Format: "raw"},
		{Index: 1, Source: "/s/b", Target: l.target("partial.img"), Size: 100, Format: "raw"},
	}
	token := l.reserve("t1", files)
	sum, _ := json.Marshal(map[string]string{"sha256": diskTransferTestSum(data)})
	l.do(http.MethodPut, diskTransferPath+"t1/0?offset=0", token, data)
	if status, _ := l.do(http.MethodPost, diskTransferPath+"t1/0/complete", token, sum); status != http.StatusOK {
		t.Fatalf("complete answered %d", status)
	}
	l.do(http.MethodPut, diskTransferPath+"t1/1?offset=0", token, data[:10])
	stranger := l.target("keep.img")
	if err := os.WriteFile(stranger, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := abortDiskTransfer(context.Background(), l.receiver, "t1"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{files[0].Target, files[1].Target + ".part", diskTransferReceiverDir(l.receiver, "t1")} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s remains after abort: %v", p, err)
		}
	}
	if _, err := os.Stat(stranger); err != nil {
		t.Fatalf("abort removed a file the reservation did not name: %v", err)
	}
	if err := abortDiskTransfer(context.Background(), l.receiver, "t1"); err != nil {
		t.Fatalf("aborting twice: %v", err)
	}
	if err := abortDiskTransfer(context.Background(), l.receiver, "never-existed"); err != nil {
		t.Fatalf("aborting nothing: %v", err)
	}
	if status, _ := l.do(http.MethodGet, diskTransferPath+"t1/0", token, nil); status != http.StatusUnauthorized {
		t.Fatalf("an aborted reservation answered %d", status)
	}

	// A VM directory the reservation created goes with it once it is empty.
	other := filepath.Join(l.receiverRoot, "nex/vms", "other-22222222-2222-4222-8222-222222222222")
	l.reserve("t2", []diskTransferFile{{Index: 0, Source: "/s/a", Target: filepath.Join(other, "disk.img"), Size: 10, Format: "raw"}})
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("the reservation did not create the VM directory: %v", err)
	}
	if err := abortDiskTransfer(context.Background(), l.receiver, "t2"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the created VM directory remains: %v", err)
	}
}

func TestDiskTransferAbortNeverDeletesAPathTheReservationDidNotValidate(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("disk.img"), Size: 10, Format: "raw"}}
	l.reserve("t1", files)
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("precious"), 0600); err != nil {
		t.Fatal(err)
	}
	rec, err := loadDiskTransferReservation(l.receiver, "t1")
	if err != nil {
		t.Fatal(err)
	}
	rec.Reservation.Files[0].Target = victim
	if err = writeDiskTransferJSON(filepath.Join(diskTransferReceiverDir(l.receiver, "t1"), "reservation.json"), rec); err != nil {
		t.Fatal(err)
	}
	if err = abortDiskTransfer(context.Background(), l.receiver, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(victim); err != nil {
		t.Fatalf("abort deleted a path outside the reserved shape: %v", err)
	}
}

func TestDiskTransferAbortStopsARunningSender(t *testing.T) {
	held := make(chan struct{})
	l := newDiskTransferLab(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				select {
				case <-held:
				case <-r.Context().Done():
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	t.Cleanup(func() { close(held) })
	source, _ := l.source("disk.img", 3000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
	token := l.reserve("t1", files)
	if err := startDiskTransferSend(l.sender, l.job("t1", token, files)); err != nil {
		t.Fatal(err)
	}
	if p, err := diskTransferSendStatus(l.sender, "t1"); err != nil || p.State != "running" || p.Total != 3000 {
		t.Fatalf("running job = %+v, %v", p, err)
	}
	if err := startDiskTransferSend(l.sender, l.job("t1", token, files)); err != nil {
		t.Fatalf("starting a running job again: %v", err)
	}
	other := l.job("t1", token, files)
	other.Endpoint = "https://192.0.2.1:1"
	if err := startDiskTransferSend(l.sender, other); err == nil {
		t.Fatal("a running transfer accepted different details")
	}
	if err := abortDiskTransfer(context.Background(), l.sender, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err := diskTransferSendStatus(l.sender, "t1"); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("status after abort = %v", err)
	}
	if _, err := os.Stat(diskTransferSendPath(l.sender, "t1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the job file remains after abort: %v", err)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("aborting the sender touched the source: %v", err)
	}
}

func TestDiskTransferSendRefusesSourcesOutsideRegisteredStorage(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	good, _ := l.source("disk.img", 100)
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, make([]byte, 100), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(good), "link.img")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]diskTransferFile{
		"outside any repository": {Source: outside, Size: 100},
		"wrong size":             {Source: good, Size: 99},
		"missing":                {Source: filepath.Join(filepath.Dir(good), "gone.img"), Size: 100},
		"symlink":                {Source: link, Size: 100},
		"the state file":         {Source: filepath.Join(l.sender.dir, "state.json"), Size: 100},
		"unregistered volume":    {Source: "/dev/nex_0123456789abcdef0123456789abcdef/nex-" + diskTransferTestVM + "-disk-0", Size: 100},
	} {
		f.Target, f.Format = "/target/disk.img", "raw"
		if err := startDiskTransferSend(l.sender, l.job("t1", "token", []diskTransferFile{f})); err == nil {
			t.Errorf("%s: the job started", name)
		}
		if _, err := diskTransferSendStatus(l.sender, "t1"); !errors.Is(err, errDiskTransferUnknown) {
			t.Errorf("%s: a refused job left state behind: %v", name, err)
		}
	}
}

func TestDiskTransferMovesStagedFirmwareToTheStagingDirectory(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	staged := filepath.Join(l.sender.dir, "disk-transfer-source")
	if err := os.MkdirAll(staged, 0700); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("nvram"), 80)
	source := filepath.Join(staged, "nvram.fd")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(diskTransferStageDir(l.receiver, "fw"), "nvram.fd")
	files := []diskTransferFile{{Index: 0, Source: source, Target: target, Size: int64(len(data)), Format: "raw"}}
	token := l.reserve("fw", files)
	if err := startDiskTransferSend(l.sender, l.job("fw", token, files)); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "fw"); p.State != "done" {
		t.Fatalf("progress = %+v", p)
	}
	requireFileContent(t, target, data)
	if err := finishDiskTransfer(l.receiver, "fw"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(diskTransferStageDir(l.receiver, "fw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the staging directory remains after finish: %v", err)
	}
}

func TestDiskTransferSendInterruptedByARestartResumes(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, data := l.source("disk.img", 3000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
	token := l.reserve("t1", files)
	job := l.job("t1", token, files)
	// The process that was sending died: a running record and nothing running.
	if err := os.MkdirAll(diskTransferRoot(l.sender), 0700); err != nil {
		t.Fatal(err)
	}
	record := diskTransferSendRecord{Job: job, Progress: diskTransferProgress{State: "running", Bytes: 1024, Total: 3000}}
	if err := writeDiskTransferJSON(diskTransferSendPath(l.sender, "t1"), record); err != nil {
		t.Fatal(err)
	}
	if p, err := diskTransferSendStatus(l.sender, "t1"); err != nil || p.State != "failed" || p.Error != "interrupted" || !p.Retryable || p.Bytes != 1024 {
		t.Fatalf("status after a restart = %+v, %v", p, err)
	}
	different := job
	different.Endpoint = "https://192.0.2.1:1"
	if err := startDiskTransferSend(l.sender, different); err == nil {
		t.Fatal("a different job reused the transfer ID")
	}
	if err := startDiskTransferSend(l.sender, job); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t1"); p.State != "done" || p.Bytes != 3000 {
		t.Fatalf("progress after resuming = %+v", p)
	}
	requireFileContent(t, files[0].Target, data)
}

func TestDiskTransferRateReportsRecentThroughputAndStalls(t *testing.T) {
	t0 := time.Unix(1000, 0)
	samples := []diskTransferSample{{t0, 0}, {t0.Add(2 * time.Second), 2000}}
	if got := diskTransferRate(samples, t0.Add(3*time.Second)); got != 1000 {
		t.Fatalf("rate = %d, want 1000", got)
	}
	if got := diskTransferRate(samples, t0.Add(8*time.Second)); got != 0 {
		t.Fatalf("a stalled transfer reports %d bytes per second", got)
	}
	if got := diskTransferRate(samples[:1], t0); got != 0 {
		t.Fatalf("one sample reports %d bytes per second", got)
	}
	d := &diskTransferSender{}
	for i := range 5 {
		d.setBytes(int64(i)*100, t0.Add(time.Duration(i)*5*time.Second))
	}
	if len(d.samples) != 3 || d.samples[0].bytes != 200 {
		t.Fatalf("samples kept = %v, want only the last 10 seconds", d.samples)
	}
}

// The sender keeps the bearer token only in memory: its job file holds the token's hash.
func TestDiskTransferSenderNeverWritesItsToken(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, _ := l.source("disk.img", 3000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
	token := l.reserve("t1", files)
	if err := startDiskTransferSend(l.sender, l.job("t1", token, files)); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t1"); p.State != "done" {
		t.Fatalf("progress = %+v", p)
	}
	raw, err := os.ReadFile(diskTransferSendPath(l.sender, "t1"))
	if err != nil || strings.Contains(string(raw), token) || !strings.Contains(string(raw), diskTransferTokenHash(token)) {
		t.Fatalf("the sender's job file holds the token or lacks its hash: %v\n%s", err, raw)
	}
}

// A copy that outlasts one reservation lifetime keeps its reservation while bytes arrive.
func TestDiskTransferReservationSlidesWhileBytesArrive(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	source, data := l.source("disk.img", 3000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
	token := l.reserve("t1", files)
	before, err := loadDiskTransferReservation(l.receiver, "t1")
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(30 * time.Minute) // the lab reserves one hour; this is well inside it
	previous := diskTransferNow
	diskTransferNow = func() time.Time { return later }
	t.Cleanup(func() { diskTransferNow = previous })
	if err := startDiskTransferSend(l.sender, l.job("t1", token, files)); err != nil {
		t.Fatal(err)
	}
	if p := waitDiskTransfer(t, l.sender, "t1"); p.State != "done" {
		t.Fatalf("progress = %+v", p)
	}
	after, err := loadDiskTransferReservation(l.receiver, "t1")
	if err != nil || !after.Reservation.ExpiresAt.After(before.Reservation.ExpiresAt.Add(20*time.Hour)) || after.TokenSHA256 != before.TokenSHA256 {
		t.Fatalf("expiry %v -> %v (err %v)", before.Reservation.ExpiresAt, after.Reservation.ExpiresAt, err)
	}
	requireFileContent(t, files[0].Target, data)
}

// fakeTransferVolumes stands in for lvm in reservation tests: each volume has an lv_uuid, and one
// made again under the same name gets another.
type fakeTransferVolumes struct {
	uuids   map[string]string
	removed []string
	failOn  string
	made    int
}

func fakeDiskTransferVolumes(t *testing.T) *fakeTransferVolumes {
	t.Helper()
	f := &fakeTransferVolumes{uuids: map[string]string{}}
	oldTake, oldRemove := diskTransferTakeVolume, diskTransferRemoveOwned
	t.Cleanup(func() { diskTransferTakeVolume, diskTransferRemoveOwned = oldTake, oldRemove })
	diskTransferTakeVolume = func(_ context.Context, acquire vmhost.Acquisition, path string, virtualBytes uint64) error {
		if virtualBytes != 10<<30 {
			t.Errorf("volume %s asked for %d virtual bytes", path, virtualBytes)
		}
		if owned, recorded := acquire.Recorded(path); recorded {
			if f.uuids[path] != owned.VolumeUUID {
				return errors.New("volume " + path + " is no longer the one this operation made")
			}
			return nil
		}
		if path == f.failOn {
			return errors.New("volume group is full")
		}
		if _, taken := f.uuids[path]; taken {
			return errors.New("volume " + path + " already exists")
		}
		f.made++
		f.uuids[path] = "uuid-" + strconv.Itoa(f.made)
		*acquire.Owned = append(*acquire.Owned, vmhost.OwnedArtifact{Path: path, VolumeUUID: f.uuids[path]})
		return acquire.Save()
	}
	diskTransferRemoveOwned = func(ctx context.Context, a vmhost.OwnedArtifact) error {
		if a.VolumeUUID == "" {
			return vmhost.RemoveOwned(ctx, a)
		}
		if f.uuids[a.Path] == a.VolumeUUID {
			delete(f.uuids, a.Path)
			f.removed = append(f.removed, a.Path)
		}
		return nil
	}
	return f
}

const diskTransferTestVG = "nex_0123456789abcdef0123456789abcdef"

// sharedLVM registers a shared LVM repository on the receiver and returns its volume path for name.
func (l *diskTransferLab) sharedLVM() func(name string) string {
	san := protocol.StorageRegistration{ID: "san", ClusterID: "cluster-1", HostID: "host-1", Name: "San", Kind: protocol.StorageKindISCSI, Generation: 1, Path: "/dev/" + diskTransferTestVG,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: diskTransferTestVG}},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-10.test:shared", LUN: 1, WWID: "3600508b400105e210000900000490000", VolumeGroupUUID: "Xy3abc-1234"}}}
	writeAppliedClusterStorage(l.t, l.receiver, san)
	return func(name string) string {
		return "/dev/" + diskTransferTestVG + "/nex-" + diskTransferTestVM + "-" + name
	}
}

func ownedPaths(rec diskTransferStored) []string {
	var paths []string
	for _, owned := range rec.Owned {
		paths = append(paths, owned.Path)
	}
	return paths
}

// A reservation whose target is a shared LVM volume makes it, records it with its identity, holds it
// again when it is reserved again, and removes it when the transfer is undone. A failed first
// reservation is undone by the same abort and leaves what it did not make.
func TestDiskTransferReservationMakesAndUndoesVolumes(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	volume := l.sharedLVM()
	fake := fakeDiskTransferVolumes(t)
	top, base := volume("snap-abc-vda"), volume("disk0")
	source := func(name string) string { return filepath.Join(l.senderRoot, "nex/vms", diskTransferTestFolder, name) }
	files := []diskTransferFile{
		{Index: 0, Source: source("snapshot-abc-vda.qcow2"), Target: top, Size: 1000, Format: "qcow2", BackingTarget: base, VirtualBytes: 10 << 30},
		{Index: 1, Source: source("disk-0.qcow2"), Target: base, Size: 3000, Format: "qcow2", VirtualBytes: 10 << 30},
	}
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "v1", Files: files, ExpiresAt: diskTransferNow().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rec, err := loadDiskTransferReservation(l.receiver, "v1")
	if err != nil || !slices.Equal(ownedPaths(rec), []string{top, base}) || rec.Owned[0].VolumeUUID == "" {
		t.Fatalf("reservation = %+v, %v", rec, err)
	}
	// Reserving again, as a lost token or a restarted host asks, holds the same volumes again and makes none.
	if _, err = createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "v1", Files: files, ExpiresAt: diskTransferNow().Add(time.Hour)}); err != nil {
		t.Fatalf("a second reservation was refused: %v", err)
	}
	if again, _ := loadDiskTransferReservation(l.receiver, "v1"); !slices.Equal(again.Owned, rec.Owned) || fake.made != 2 || len(fake.removed) != 0 {
		t.Fatalf("after the second reservation: owned %+v, made %d, removed %v", again.Owned, fake.made, fake.removed)
	}
	if err = abortDiskTransfer(context.Background(), l.receiver, "v1"); err != nil || len(fake.uuids) != 0 || len(fake.removed) != 2 {
		t.Fatalf("abort = %v, volumes %v, removed %v", err, fake.uuids, fake.removed)
	}
	// A volume no record lists is refused, and the failed first reservation's abort removes what it
	// made and leaves the other. That includes one this transfer made before it stopped without
	// saving its record: an operator removes it.
	fake.removed = nil
	fake.uuids[base] = "found"
	if _, err = createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "v2", Files: files, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("a volume nobody recorded was taken over: %v", err)
	}
	if !slices.Equal(fake.removed, []string{top}) || fake.uuids[base] != "found" {
		t.Fatalf("the failed reservation left %v (removed %v); the foreign volume must stay", fake.uuids, fake.removed)
	}
	if _, err = loadDiskTransferReservation(l.receiver, "v2"); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("a failed reservation was kept: %v", err)
	}
	// Targets outside the registered volume group, or without the sizing a volume needs, are refused.
	for name, file := range map[string]diskTransferFile{
		"another group":  {Index: 0, Source: source("a"), Target: "/dev/other_group/nex-" + diskTransferTestVM + "-disk0", Size: 10, Format: "qcow2", VirtualBytes: 10 << 30},
		"raw volume":     {Index: 0, Source: source("a"), Target: base, Size: 10, Format: "raw", VirtualBytes: 10 << 30},
		"file with size": {Index: 0, Source: source("a"), Target: l.target("a"), Size: 10, Format: "qcow2", VirtualBytes: 10 << 30},
	} {
		if _, err = createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "v3", Files: []diskTransferFile{file}, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A VM folder the failed reservation made goes with it too; one it found empty stays.
	delete(fake.uuids, base)
	fake.failOn = base
	withFile := append(slices.Clone(files), diskTransferFile{Index: 2, Source: source("disk-1.img"), Target: l.target("disk-1.img"), Size: 10, Format: "raw"})
	if _, err = createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "v5", Files: withFile, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("a reservation into a full volume group = %v", err)
	}
	folder := filepath.Dir(l.target("disk-1.img"))
	if _, err = os.Lstat(folder); !errors.Is(err, os.ErrNotExist) || len(fake.uuids) != 0 {
		t.Fatalf("the failed reservation left the VM folder it made (%v) or volumes %v", err, fake.uuids)
	}
	if err = os.MkdirAll(folder, 0711); err != nil {
		t.Fatal(err)
	}
	if _, err = createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "v6", Files: withFile, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil {
		t.Fatal("a reservation into a full volume group was accepted")
	}
	if _, err = os.Lstat(folder); err != nil {
		t.Fatalf("the failed reservation removed a folder it found: %v", err)
	}
}

// A retry skips recorded volumes when charging space but must publish the full file list.
func TestUnpublishedReservationRetryPublishesItsWholeList(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	volume := l.sharedLVM()
	fake := fakeDiskTransferVolumes(t)
	top, base := volume("snap-abc-vda"), volume("disk0")
	files := []diskTransferFile{
		{Index: 0, Source: "/s/top", Target: top, Size: 1000, Format: "qcow2", BackingTarget: base, VirtualBytes: 10 << 30},
		{Index: 1, Source: "/s/base", Target: base, Size: 3000, Format: "qcow2", VirtualBytes: 10 << 30},
	}
	want := slices.Clone(files)
	l.reserve("v1", files)
	// The state a power loss leaves after the first volume was recorded: no token, no list yet.
	rec, err := loadDiskTransferReservation(l.receiver, "v1")
	if err != nil {
		t.Fatal(err)
	}
	rec.Reservation, rec.TokenSHA256, rec.Owned = diskTransferReservation{TransferID: "v1"}, "", rec.Owned[:1]
	delete(fake.uuids, base)
	if err = writeDiskTransferJSON(filepath.Join(diskTransferReceiverDir(l.receiver, "v1"), "reservation.json"), rec); err != nil {
		t.Fatal(err)
	}
	l.reserve("v1", files)
	if rec, err = loadDiskTransferReservation(l.receiver, "v1"); err != nil || !slices.Equal(rec.Reservation.Files, want) || !slices.Equal(files, want) {
		t.Fatalf("published %+v (asked %+v), %v", rec.Reservation.Files, files, err)
	}
	if !slices.Equal(ownedPaths(rec), []string{top, base}) {
		t.Fatalf("owned = %v", ownedPaths(rec))
	}
}

// Reserving a transfer again may only extend its list: sizes change while nothing has arrived and
// entries are appended, and nothing is removed for it. A list that drops or retargets an entry is
// refused.
func TestReservationReplacementIsAppendOnly(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	volume := l.sharedLVM()
	fake := fakeDiskTransferVolumes(t)
	files := []diskTransferFile{
		{Index: 0, Source: "/s/top", Target: volume("snap-abc-vda"), Size: 1000, Format: "qcow2", BackingTarget: volume("disk0"), VirtualBytes: 10 << 30},
		{Index: 1, Source: "/s/base", Target: volume("disk0"), Size: 3000, Format: "qcow2", VirtualBytes: 10 << 30},
	}
	l.reserve("v1", files)
	grown := slices.Clone(files)
	grown[1].Size = 3500
	grown = append(grown, diskTransferFile{Index: 2, Source: "/s/nvram", Target: filepath.Join(diskTransferStageDir(l.receiver, "v1"), "nvram"), Size: 10, Format: "raw"})
	l.reserve("v1", grown)
	if rec, err := loadDiskTransferReservation(l.receiver, "v1"); err != nil || len(fake.removed) != 0 || fake.made != 2 || len(rec.Reservation.Files) != 3 || len(rec.Owned) != 2 {
		t.Fatalf("after growing: %+v, %v; made %d, removed %v", rec, err, fake.made, fake.removed)
	}
	retargeted := slices.Clone(grown)
	retargeted[1].Target, retargeted[0].BackingTarget = volume("disk1"), volume("disk1")
	for name, list := range map[string][]diskTransferFile{"retargeted": retargeted, "dropped": grown[:2]} {
		if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "v1", Files: list, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil {
			t.Errorf("a %s list was accepted", name)
		}
	}
	if len(fake.removed) != 0 || len(fake.uuids) != 2 {
		t.Fatalf("a refused replacement removed %v", fake.removed)
	}
}

// When reserving again cannot say whether its record was published, the step is to be repeated:
// nothing is removed, the record still lists what the transfer owns, and the master waits rather
// than abort the move. A first reservation that fails the same way is undone, since no sender can
// hold its token.
func TestReservationUncertainPublishKeepsEverything(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	volume := l.sharedLVM()
	fake := fakeDiskTransferVolumes(t)
	files := []diskTransferFile{
		{Index: 0, Source: "/s/base", Target: volume("disk0"), Size: 3000, Format: "qcow2", VirtualBytes: 10 << 30},
		{Index: 1, Source: "/s/disk-1.img", Target: l.target("disk-1.img"), Size: 10, Format: "raw"},
	}
	plan := &clusterVMCopy{TransferID: "v9", Files: files}
	step := clusterVMMigrateStep{Step: "disk-reserve", OperationID: "move-9", VMID: diskTransferTestVM, Copy: plan}
	if reply, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, step); err != nil || reply.Token == "" {
		t.Fatalf("first reservation = %+v, %v", reply, err)
	}
	before, _ := loadDiskTransferReservation(l.receiver, "v9")
	oldWrite := diskTransferWrite
	t.Cleanup(func() { diskTransferWrite = oldWrite })
	writes := 0
	diskTransferWrite = func(path string, b []byte, mode os.FileMode) error {
		if writes++; writes < 2 {
			return vmhost.AtomicWrite(path, b, mode)
		}
		if err := vmhost.AtomicWrite(path, b, mode); err != nil {
			return err
		}
		return errors.New("cannot sync the reservation directory")
	}
	reply, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, step)
	if !errors.Is(err, errClusterVMMigrateRetry) || reply.Token != "" || len(fake.removed) != 0 {
		t.Fatalf("reserve step while the record is not durable = %+v, %v: removed %v", reply, err, fake.removed)
	}
	after, _ := loadDiskTransferReservation(l.receiver, "v9")
	if !slices.Equal(after.Owned, before.Owned) {
		t.Fatalf("the record's owned list changed: %+v, was %+v", after.Owned, before.Owned)
	}
	if _, statErr := os.Lstat(filepath.Dir(l.target("disk-1.img"))); statErr != nil {
		t.Fatalf("an uncertain reservation removed its folder: %v", statErr)
	}
	record := clusterVMRecord{VMID: diskTransferTestVM, PendingMigration: &clusterVMPendingMigration{OperationID: "move-9", TargetHostID: "target"}}
	if outcome := clusterVMCopyStepFailed(context.Background(), l.receiver, protocol.ClusterMembership{}, record, err, "target"); outcome == nil || outcome.Status != "running" {
		t.Fatalf("an uncertain reservation ended the move: %+v", outcome)
	}
	// A first reservation whose last write fails is undone: nobody holds its token.
	writes = 0
	plan.TransferID = "v10"
	files[0].Target, files[1].Target = volume("disk1"), l.target("disk-2.img")
	if _, err = (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, step); err == nil || errors.Is(err, errClusterVMMigrateRetry) {
		t.Fatalf("a first reservation's failed write = %v", err)
	}
	if _, taken := fake.uuids[volume("disk1")]; taken {
		t.Fatalf("the failed first reservation left its volume")
	}
	if _, err = loadDiskTransferReservation(l.receiver, "v10"); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("the failed first reservation was kept: %v", err)
	}
}

// Keep the published list and token until the new folder is ready. Publishing early
// would make a retry skip both folder creation and the space charge for the new file.
func TestReservationRenewalPublishesOnlyAPreparedList(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	var charged []uint64
	oldSpace, oldDir := diskTransferReserveSpace, diskTransferCreateDir
	t.Cleanup(func() { diskTransferReserveSpace = oldSpace })
	diskTransferReserveSpace = func(_ context.Context, _ *Store, _ string, bytes uint64) error {
		charged = append(charged, bytes)
		return nil
	}
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("disk-0.img"), Size: 100, Format: "raw"}}
	token := l.reserve("t1", files)
	other := filepath.Join(l.receiverRoot, "nex/vms", "second-"+diskTransferTestVM, "disk-1.img")
	grown := append(slices.Clone(files), diskTransferFile{Index: 1, Source: "/s/b", Target: other, Size: 40, Format: "raw"})
	diskTransferCreateDir = func(context.Context, *Store, string, string) (bool, error) {
		return false, errors.New("the share is read-only")
	}
	_, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", Files: grown, ExpiresAt: diskTransferNow().Add(time.Hour)})
	diskTransferCreateDir = oldDir
	if err == nil {
		t.Fatal("a renewal whose folder cannot be made succeeded")
	}
	if rec, _ := loadDiskTransferReservation(l.receiver, "t1"); len(rec.Reservation.Files) != 1 || !diskTransferAuthorized(rec, "Bearer "+token) {
		t.Fatalf("after a failed renewal the record lists %d files, old token valid %v", len(rec.Reservation.Files), diskTransferAuthorized(rec, "Bearer "+token))
	}
	l.reserve("t1", grown)
	if _, err = os.Stat(filepath.Dir(other)); err != nil || !slices.Equal(charged, []uint64{100, 40, 40}) {
		t.Fatalf("after the retry: folder %v, charges %v", err, charged)
	}
}

// The lock must outlive finish and abort so queued and new requests still exclude each other.
func TestDiskTransferLockIsStableAcrossFinishAndAbort(t *testing.T) {
	s := testStore(t)
	lock := diskTransferLockFor(s, "t1")
	abort := func(s *Store, id string) error { return abortDiskTransfer(context.Background(), s, id) }
	for _, end := range []func(*Store, string) error{finishDiskTransfer, abort} {
		if err := end(s, "t1"); err != nil {
			t.Fatal(err)
		}
		if diskTransferLockFor(s, "t1") != lock {
			t.Fatal("the transfer's lock was replaced")
		}
	}
}

// A renewal can invalidate the completion token between authorization and taking the lock.
func TestDiskTransferCompletionReloadsTheReservationUnderItsLock(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	_, data := l.source("disk.img", 100)
	files := []diskTransferFile{{Index: 0, Source: "/s/disk.img", Target: l.target("disk.img"), Size: 100, Format: "raw"}}
	token := l.reserve("t1", files)
	if status, _ := l.do(http.MethodPut, diskTransferPath+"t1/0?offset=0", token, data); status != http.StatusOK {
		t.Fatalf("chunk = %d", status)
	}
	seen, err := loadDiskTransferReservation(l.receiver, "t1")
	if err != nil {
		t.Fatal(err)
	}
	l.reserve("t1", files)
	body, _ := json.Marshal(map[string]string{"sha256": diskTransferTestSum(data)})
	w := httptest.NewRecorder()
	completeDiskTransferRequest(l.receiver, w, httptest.NewRequest(http.MethodPost, diskTransferPath+"t1/0/complete", bytes.NewReader(body)), seen, files[0])
	if w.Code != http.StatusConflict {
		t.Fatalf("a completion under a replaced token = %d %s", w.Code, w.Body)
	}
	if _, err = os.Lstat(l.target("disk.img")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file was finished: %v", err)
	}
}

// A retry after rename must still sync the directory before recording the receipt.
// Reservations also sync the parent of each new state directory.
func TestDiskTransferSyncsWhatItPublishes(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	var synced []string
	old := diskTransferSyncDir
	t.Cleanup(func() { diskTransferSyncDir = old })
	diskTransferSyncDir = func(dir string) error {
		synced = append(synced, dir)
		return old(dir)
	}
	files := []diskTransferFile{{Index: 0, Source: "/s/disk.img", Target: l.target("disk.img"), Size: 10, Format: "raw"}}
	l.reserve("t1", files)
	root := diskTransferRoot(l.receiver)
	if want := []string{filepath.Dir(root), root, diskTransferReceiverDir(l.receiver, "t1")}; !slices.Equal(synced, want) {
		t.Fatalf("the reservation synced %q, want %q", synced, want)
	}
	synced = nil
	if err := os.WriteFile(files[0].Target, make([]byte, 10), 0600); err != nil {
		t.Fatal(err)
	}
	part, err := vmhost.ArtifactIdentity(context.Background(), files[0].Target)
	if err != nil {
		t.Fatal(err)
	}
	part.Path += ".part"
	if err := finishDiskTransferFile(context.Background(), files[0], part); err != nil || !slices.Equal(synced, []string{filepath.Dir(files[0].Target)}) {
		t.Fatalf("a repeated finish = %v, synced %q", err, synced)
	}
	// The first chunk makes the partial file and syncs its folder before writing into it.
	fresh := newDiskTransferLab(t, nil)
	second := []diskTransferFile{{Index: 0, Source: "/s/disk.img", Target: fresh.target("disk.img"), Size: 10, Format: "raw"}}
	token := fresh.reserve("t2", second)
	synced = nil
	if status, p := fresh.do(http.MethodPut, diskTransferPath+"t2/0?offset=0", token, make([]byte, 4)); status != http.StatusOK || p.Received != 4 ||
		!slices.Contains(synced, filepath.Dir(second[0].Target)) {
		t.Fatalf("first chunk = %d %+v, synced %q", status, p, synced)
	}
}

// The reservation can place disk 1 beside disk 0 on the share. It owns neither
// the existing folder nor disk 0, so both must survive an abort.
func TestReservationWritesBesideADiskTheMoveKeeps(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	kept := l.target("disk-0.qcow2")
	if err := os.MkdirAll(filepath.Dir(kept), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kept, []byte("disk 0"), 0600); err != nil {
		t.Fatal(err)
	}
	plan := &clusterVMCopy{TransferID: "mixed-1", Kept: []string{filepath.Dir(kept)},
		Files: []diskTransferFile{{Index: 0, Source: "/s/disk-1.qcow2", Target: l.target("disk-1.qcow2"), Size: 10, Format: "qcow2"}}}
	step := clusterVMMigrateStep{Step: "disk-reserve", OperationID: "move-1", VMID: diskTransferTestVM, Copy: plan}
	if _, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, step); err != nil {
		t.Fatalf("the reservation beside a kept disk: %v", err)
	}
	if rec, _ := loadDiskTransferReservation(l.receiver, "mixed-1"); len(rec.Owned) != 0 {
		t.Fatalf("the reservation owns %q", ownedPaths(rec))
	}
	if err := (nativeClusterVMMigrate{}).abortCopiedDisks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	requireFileContent(t, kept, []byte("disk 0"))
}

// Finish and abort mark the transfer as ended until all earlier requests expire.
// Otherwise a delayed request could recreate a reservation with no owner to end it.
func TestEndedDiskTransferIsNeverReservedAgain(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	abort := func(s *Store, id string) error { return abortDiskTransfer(context.Background(), s, id) }
	for i, end := range []func(*Store, string) error{abort, finishDiskTransfer} {
		id := "t" + strconv.Itoa(i)
		l.reserve(id, []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target(id + "-a.qcow2"), Size: 10, Format: "raw"}})
		if err := end(l.receiver, id); err != nil {
			t.Fatal(err)
		}
		late := []diskTransferFile{{Index: 0, Source: "/s/b", Target: l.target(id + "-b.qcow2"), Size: 10, Format: "raw"}}
		if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: id, Files: late, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil {
			t.Fatalf("transfer %s was reserved again after it ended", id)
		}
		if _, err := os.Lstat(diskTransferReceiverDir(l.receiver, id)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("transfer %s has a reservation again: %v", id, err)
		}
	}
	setDiskTransferClock(t, time.Now().Add(diskTransferMaxLifetime+time.Hour))
	if err := abortDiskTransfer(context.Background(), l.receiver, "later"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(diskTransferEndedPath(l.receiver, "t0")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an old mark was kept: %v", err)
	}
}

// The owner's expiry is the receiver's decision: while its own deadline is valid, which a renewal the
// owner never saved may have moved, it keeps the reservation and answers the deadline; once that
// passed, or with no reservation, it aborts and ends the transfer.
func TestExpiredOnlyAbortKeepsAValidReservation(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	l.reserve("t1", []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("t1-a.qcow2"), Size: 10, Format: "raw"}})
	rec, err := loadDiskTransferReservation(l.receiver, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if deadline, err := abortExpiredDiskTransfer(l.receiver, "t1"); err == nil || !deadline.Equal(rec.Reservation.ExpiresAt) {
		t.Fatalf("a valid reservation = %v, %v", deadline, err)
	}
	if _, err = loadDiskTransferReservation(l.receiver, "t1"); err != nil {
		t.Fatalf("the valid reservation went: %v", err)
	}
	setDiskTransferClock(t, rec.Reservation.ExpiresAt.Add(time.Second))
	for _, id := range []string{"t1", "unknown"} {
		if deadline, err := abortExpiredDiskTransfer(l.receiver, id); err != nil || !deadline.IsZero() {
			t.Fatalf("expired-only abort of %s = %v, %v", id, deadline, err)
		}
		if _, err = os.Lstat(diskTransferEndedPath(l.receiver, id)); err != nil {
			t.Fatalf("transfer %s did not end: %v", id, err)
		}
	}
	if _, err = os.Lstat(diskTransferReceiverDir(l.receiver, "t1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the expired reservation is still there: %v", err)
	}
}

// Both peers sync each state directory's parent, even if the other peer created it,
// so an acknowledged reservation survives power loss. Finish and abort sync removal before replying.
func TestDiskTransferSyncsStateDirectoriesWhoeverMadeThem(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	var mu sync.Mutex
	var synced []string
	old := diskTransferSyncDir
	t.Cleanup(func() { diskTransferSyncDir = old })
	diskTransferSyncDir = func(dir string) error {
		mu.Lock()
		synced = append(synced, dir)
		mu.Unlock()
		return old(dir)
	}
	root := diskTransferRoot(l.receiver)
	if err := os.MkdirAll(root, 0700); err != nil { // as a sender's job does
		t.Fatal(err)
	}
	l.reserve("t1", []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("disk-0.qcow2"), Size: 10, Format: "raw"}})
	if want := []string{filepath.Dir(root), root, diskTransferReceiverDir(l.receiver, "t1")}; !slices.Equal(synced, want) {
		t.Fatalf("the reservation synced %q, want %q", synced, want)
	}
	abort := func(s *Store, id string) error { return abortDiskTransfer(context.Background(), s, id) }
	for _, end := range []func(*Store, string) error{finishDiskTransfer, abort} {
		synced = nil
		if err := end(l.receiver, "t1"); err != nil || len(synced) == 0 || synced[len(synced)-1] != root {
			t.Fatalf("ending the transfer = %v, synced %q", err, synced)
		}
	}
	synced = nil
	files := []diskTransferFile{{Index: 0, Source: "/elsewhere/disk.img", Target: "/t/disk.img", Size: 10, Format: "raw"}}
	_ = startDiskTransferSend(l.sender, l.job("t2", "token", files))
	if senderRoot := diskTransferRoot(l.sender); !slices.Contains(synced, filepath.Dir(senderRoot)) {
		t.Fatalf("the sender synced %q, not %s", synced, filepath.Dir(senderRoot))
	}
}

// In a shared folder, reservation and publication must both reject an occupied path.
// A repeated completion may accept only the file this transfer received.
func TestKeptFolderNeverPublishesOverAFile(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	kept, target := l.target("disk-0.qcow2"), l.target("disk-1.qcow2")
	if err := os.MkdirAll(filepath.Dir(kept), 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{kept, target} {
		if err := os.WriteFile(path, []byte("left"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, data := l.source("disk-1.qcow2", 100)
	files := []diskTransferFile{{Index: 0, Source: "/s/disk-1.qcow2", Target: target, Size: 100, Format: "raw"}}
	reserve := func() (string, error) {
		return createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "mixed-1", Files: files, Kept: []string{filepath.Dir(kept)}, ExpiresAt: diskTransferNow().Add(time.Hour)})
	}
	if _, err := reserve(); err == nil {
		t.Fatal("a new file that is already there was reserved")
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	token, err := reserve()
	if err != nil {
		t.Fatal(err)
	}
	file := diskTransferPath + "mixed-1/0"
	if status, p := l.do(http.MethodPut, file+"?offset=0", token, data); status != http.StatusOK || p.Received != 100 {
		t.Fatalf("chunk = %d %+v", status, p)
	}
	// Another operation of Nex puts a file at the name before the completion.
	if err = os.WriteFile(target, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, _ := json.Marshal(map[string]string{"sha256": diskTransferTestSum(data)})
	if status, _ := l.do(http.MethodPost, file+"/complete", token, sum); status == http.StatusOK {
		t.Fatal("the received file was published over another file")
	}
	requireFileContent(t, kept, []byte("left"))
	if got, _ := os.ReadFile(target); string(got) != "other" {
		t.Fatalf("the file at the target was replaced: %q", got)
	}
	if err = os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if status, p := l.do(http.MethodPost, file+"/complete", token, sum); status != http.StatusOK || !p.Complete {
		t.Fatalf("complete = %d %+v", status, p)
	}
	requireFileContent(t, target, data)
	// A completion repeated after a lost receipt accepts only the file this transfer received.
	if err = os.Remove(diskTransferReceiptPath(l.receiver, "mixed-1", 0)); err != nil {
		t.Fatal(err)
	}
	// The other file is made before the received one goes, so it cannot reuse its inode.
	if err = os.WriteFile(target+".other", data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(target+".other", target); err != nil {
		t.Fatal(err)
	}
	if status, _ := l.do(http.MethodPost, file+"/complete", token, sum); status == http.StatusOK {
		t.Fatal("a repeated completion accepted a file the transfer did not receive")
	}
}

// A reservation is charged once for each entry: reserving again charges only appended entries and
// the growth of resized ones.
func TestDiskTransferReserveChargesOnlyNewEntries(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	var charged []uint64
	old := diskTransferReserveSpace
	t.Cleanup(func() { diskTransferReserveSpace = old })
	diskTransferReserveSpace = func(_ context.Context, _ *Store, storageID string, bytes uint64) error {
		charged = append(charged, bytes)
		return nil
	}
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("disk-0.qcow2"), Size: 100, Format: "raw"}}
	l.reserve("t1", files)
	l.reserve("t1", files)
	grown := []diskTransferFile{files[0], {Index: 1, Source: "/s/b", Target: l.target("disk-1.qcow2"), Size: 40, Format: "raw"}}
	grown[0].Size = 130
	l.reserve("t1", grown)
	if !slices.Equal(charged, []uint64{100, 70}) {
		t.Fatalf("charges = %v, want the first list once, then only the growth and the new entry", charged)
	}
}

// A live move's abort removes what its reservation made and nothing it did not: a head volume that
// was already on the target is refused when the import would make it, and stays; a head the move
// made and recorded goes; one made again under the recorded name stays.
func TestLiveMoveAbortLeavesAHeadVolumeTheReservationDidNotMake(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	volume := l.sharedLVM()
	fake := fakeDiskTransferVolumes(t)
	head, base := volume("disk0"), volume("snap-abc-vda")
	fake.uuids[head] = "found"
	plan := &clusterVMCopy{TransferID: "live-1", Disks: []clusterVMCopyDisk{{Index: 0, TargetChain: []string{head, base}}},
		Files: []diskTransferFile{{Index: 0, Source: "/s/base", Target: base, Size: 3000, Format: "qcow2", VirtualBytes: 10 << 30}}}
	step := clusterVMMigrateStep{Step: "disk-reserve", OperationID: "move-1", VMID: diskTransferTestVM, Copy: plan}
	if _, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	// The import makes the head through the reservation, as PrecreateMigrationOverlays does.
	makeHead := func() error {
		return withDiskTransferAcquisition(l.receiver, plan.TransferID, func(acquire vmhost.Acquisition) error {
			return diskTransferTakeVolume(context.Background(), acquire, head, 10<<30)
		})
	}
	if err := makeHead(); err == nil {
		t.Fatal("the import took a head volume the move did not make")
	}
	if err := (nativeClusterVMMigrate{}).abortCopiedDisks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	if fake.uuids[head] != "found" || !slices.Equal(fake.removed, []string{base}) {
		t.Fatalf("abort removed %v and left %v", fake.removed, fake.uuids)
	}
	// A head the move made is removed with the rest, unless it was made again under its name. An
	// aborted transfer is never reserved again, so this is another move's.
	delete(fake.uuids, head)
	fake.removed = nil
	plan.TransferID = "live-2"
	if _, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	if err := makeHead(); err != nil {
		t.Fatal(err)
	}
	fake.uuids[base] = "another"
	if err := (nativeClusterVMMigrate{}).abortCopiedDisks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fake.removed, []string{head}) || fake.uuids[base] != "another" {
		t.Fatalf("abort removed %v and left %v", fake.removed, fake.uuids)
	}
}

// A live move with nothing to send (a flat BIOS VM) still reserves: the reservation takes the VM
// folder, the import records the head it makes there, and abort removes both. Without a reservation
// the import refuses.
func TestZeroFileLiveMoveReservesAndAbortRemovesItsHead(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	head := l.target("disk-0.qcow2")
	plan := &clusterVMCopy{TransferID: "flat-1", Disks: []clusterVMCopyDisk{{Index: 0, TargetChain: []string{head}}}}
	if err := clusterVMCopyReceived(l.receiver, plan); err == nil {
		t.Fatal("an import without a reservation was accepted")
	}
	step := clusterVMMigrateStep{Step: "disk-reserve", OperationID: "move-1", VMID: diskTransferTestVM, Copy: plan}
	if reply, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, step); err != nil || reply.Token == "" || len(reply.Files) != 0 {
		t.Fatalf("a reservation of no files = %+v, %v", reply, err)
	}
	if err := clusterVMCopyReceived(l.receiver, plan); err != nil {
		t.Fatalf("a reservation of no files is not complete: %v", err)
	}
	if err := withDiskTransferAcquisition(l.receiver, "flat-1", func(acquire vmhost.Acquisition) error {
		_, err := acquire.Take(context.Background(), head, func() error { return os.WriteFile(head, nil, 0600) })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := (nativeClusterVMMigrate{}).abortCopiedDisks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{head, filepath.Dir(head), diskTransferReceiverDir(l.receiver, "flat-1")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("abort left %s: %v", path, err)
		}
	}
}

// A copy never lands in a VM folder that already holds files: they belong to another VM with the
// same folder name, or are a leftover, and are not reused.
func TestDiskTransferRefusesAVMFolderThatHoldsFiles(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	target := l.target("disk.img")
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(target), "disk-0.qcow2"), []byte("another VM"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", ExpiresAt: diskTransferNow().Add(time.Hour),
		Files: []diskTransferFile{{Index: 0, Source: "/s/a", Target: target, Size: 10, Format: "raw"}}})
	if err == nil || !strings.Contains(err.Error(), "holds other files") {
		t.Fatalf("a reservation into a folder holding files = %v", err)
	}
	// A folder the create helper found already there that cannot be listed is never taken as empty.
	if err = os.RemoveAll(filepath.Dir(target)); err != nil {
		t.Fatal(err)
	}
	diskTransferCreateDir = func(_ context.Context, _ *Store, _, dir string) (bool, error) {
		return false, os.WriteFile(dir, nil, 0600)
	}
	_, err = createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t2", ExpiresAt: diskTransferNow().Add(time.Hour),
		Files: []diskTransferFile{{Index: 0, Source: "/s/a", Target: target, Size: 10, Format: "raw"}}})
	if !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("a folder that cannot be listed = %v", err)
	}
}

// A move whose copy the target refused, such as for a disk already at the target path, removes
// nothing it named when it is undone: the refused reservation made nothing there. One the target
// accepted is undone with the files it received.
func TestMoveAbortRemovesOnlyWhatAnAcceptedReservationMade(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	existing := l.target("disk-0.qcow2")
	if err := os.MkdirAll(filepath.Dir(existing), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existing, []byte("the VM's disk"), 0600); err != nil {
		t.Fatal(err)
	}
	file := diskTransferFile{Index: 0, Source: "/s/disk-0.qcow2", Target: existing, Size: 13, Format: "raw"}
	step := clusterVMMigrateStep{Step: "abort", OperationID: "move-1", VMID: diskTransferTestVM,
		Copy: &clusterVMCopy{TransferID: "t1", Disks: []clusterVMCopyDisk{{Index: 0, TargetChain: []string{existing}}}, Files: []diskTransferFile{file}}}
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "t1", Files: step.Copy.Files, ExpiresAt: diskTransferNow().Add(time.Hour)}); err == nil {
		t.Fatal("a reservation over an existing disk was accepted")
	}
	if err := (nativeClusterVMMigrate{}).abortCopiedDisks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	requireFileContent(t, existing, []byte("the VM's disk"))

	received := l.target("disk-1.qcow2")
	step.Copy.TransferID = "t2"
	step.Copy.Disks[0].TargetChain = []string{received}
	file.Target = received
	if err := os.Remove(existing); err != nil {
		t.Fatal(err)
	}
	file.Size = 6
	token := l.reserve("t2", []diskTransferFile{file})
	sum, _ := json.Marshal(map[string]string{"sha256": diskTransferTestSum([]byte("copied"))})
	l.do(http.MethodPut, diskTransferPath+"t2/0?offset=0", token, []byte("copied"))
	if status, _ := l.do(http.MethodPost, diskTransferPath+"t2/0/complete", token, sum); status != http.StatusOK {
		t.Fatalf("complete answered %d", status)
	}
	if err := (nativeClusterVMMigrate{}).abortCopiedDisks(context.Background(), l.receiver, step); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(received); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an accepted copy's file was left: %v", err)
	}
	if _, err := loadDiskTransferReservation(l.receiver, "t2"); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("the reservation was left: %v", err)
	}
}

// The imported VM may still use the disks even if the master loses track of it.
// The import mark survives renewal and blocks cleanup on abort or expiry until undo.
func TestDiskTransferImportMarkKeepsTheFiles(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("t1-a.img"), Size: 10, Format: "raw"}}
	l.reserve("t1", files)
	if err := markDiskTransferImport(l.receiver, "t1", "a1", true); err != nil {
		t.Fatal(err)
	}
	l.reserve("t1", files)
	if err := abortDiskTransfer(context.Background(), l.receiver, "t1"); !errors.Is(err, errDiskTransferImporting) {
		t.Fatalf("abort of an imported transfer = %v", err)
	}
	rec, err := loadDiskTransferReservation(l.receiver, "t1")
	if err != nil || rec.ImportAttempt != "a1" {
		t.Fatalf("reservation after the refused abort = %+v, %v", rec, err)
	}
	setDiskTransferClock(t, rec.Reservation.ExpiresAt.Add(time.Second))
	if _, err = abortExpiredDiskTransfer(l.receiver, "t1"); !errors.Is(err, errDiskTransferImporting) {
		t.Fatalf("expired-only abort of an imported transfer = %v", err)
	}
	if err = markDiskTransferImport(l.receiver, "t1", "a1", false); err != nil {
		t.Fatal(err)
	}
	if _, err = abortExpiredDiskTransfer(l.receiver, "t1"); err != nil {
		t.Fatalf("abort after the import was undone: %v", err)
	}
	if err = markDiskTransferImport(l.receiver, "t1", "a2", true); err == nil {
		t.Fatal("an ended transfer was marked imported")
	}
	if err = markDiskTransferImport(l.receiver, "t1", "a2", false); err != nil {
		t.Fatalf("clearing the mark of an ended transfer: %v", err)
	}
}

// Undo must clear only its own attempt's mark or a discard could delete the disks
// of a VM imported by a later master.
func TestDiskTransferEarlierImportUndoKeepsALaterMark(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("t1-a.img"), Size: 10, Format: "raw"}}
	l.reserve("t1", files)
	for _, attempt := range []string{"earlier", "later"} {
		if err := markDiskTransferImport(l.receiver, "t1", attempt, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := markDiskTransferImport(l.receiver, "t1", "earlier", false); !errors.Is(err, errDiskTransferImporting) {
		t.Fatalf("the earlier attempt's undo = %v", err)
	}
	if err := abortDiskTransfer(context.Background(), l.receiver, "t1"); !errors.Is(err, errDiskTransferImporting) {
		t.Fatalf("abort after the earlier attempt's undo = %v", err)
	}
	if err := markDiskTransferImport(l.receiver, "t1", "later", false); err != nil {
		t.Fatal(err)
	}
	if err := abortDiskTransfer(context.Background(), l.receiver, "t1"); err != nil {
		t.Fatalf("abort after the later attempt's undo: %v", err)
	}
}

// Undo retires attempt A, so its delayed import-begun request cannot replace B's mark.
func TestDiskTransferDelayedMarkOfAnUndoneAttemptIsRefused(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("t1-a.img"), Size: 10, Format: "raw"}}
	l.reserve("t1", files)
	if err := markDiskTransferImport(l.receiver, "t1", "attempt-a", false); err != nil {
		t.Fatalf("undo of an attempt not yet marked: %v", err)
	}
	if err := markDiskTransferImport(l.receiver, "t1", "attempt-b", true); err != nil {
		t.Fatal(err)
	}
	if err := markDiskTransferImport(l.receiver, "t1", "attempt-a", true); err == nil {
		t.Fatal("the delayed mark of the undone attempt was accepted")
	}
	if rec, err := loadDiskTransferReservation(l.receiver, "t1"); err != nil || rec.ImportAttempt != "attempt-b" {
		t.Fatalf("mark after the delayed request = %q, %v", rec.ImportAttempt, err)
	}
	for i := range diskTransferRetiredAttempts + 1 {
		if err := markDiskTransferImport(l.receiver, "t1", fmt.Sprintf("old-%d", i), false); !errors.Is(err, errDiskTransferImporting) {
			t.Fatalf("undo of another attempt = %v", err)
		}
	}
	if rec, _ := loadDiskTransferReservation(l.receiver, "t1"); len(rec.RetiredAttempts) != diskTransferRetiredAttempts || slices.Contains(rec.RetiredAttempts, "attempt-a") {
		t.Fatalf("retired attempts = %v", rec.RetiredAttempts)
	}
}

// Even after the end mark expires, renewal must never recreate an ownerless reservation.
func TestDiskTransferRenewalNeedsTheReservation(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	files := []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target("t1-a.img"), Size: 10, Format: "raw"}}
	renew := diskTransferReservation{TransferID: "t1", Files: files, ExpiresAt: diskTransferNow().Add(time.Hour), Renew: true}
	if _, err := createDiskTransferReservation(l.receiver, renew); err == nil {
		t.Fatal("a renewal made a reservation")
	}
	if _, err := os.Lstat(diskTransferReceiverDir(l.receiver, "t1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused renewal left state: %v", err)
	}
	l.reserve("t1", files)
	if _, err := createDiskTransferReservation(l.receiver, renew); err != nil {
		t.Fatalf("renewing a held reservation: %v", err)
	}
}

// A reserve queued behind the transfer stripe lock or stalled in storage checks its fixed
// caller deadline under the stripe lock (before preparing, after space check, and before
// publishing), refuses once past it, and leaves no published reservation or artifacts.
func TestDiskTransferReserveStalledPastDeadlineIsRefused(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	baseNow := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	curNow := baseNow
	oldNow := diskTransferNow
	t.Cleanup(func() { diskTransferNow = oldNow })
	setClock := func(ts time.Time) {
		clockMu.Lock()
		curNow = ts
		clockMu.Unlock()
	}
	diskTransferNow = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	// The space check can outlast the reservation.
	target1 := l.target("disk-0.qcow2")
	files1 := []diskTransferFile{{Index: 0, Source: "/s/disk-0.qcow2", Target: target1, Size: 100, Format: "raw"}}
	deadline := baseNow.Add(time.Hour)
	oldReserve := diskTransferReserveSpace
	t.Cleanup(func() { diskTransferReserveSpace = oldReserve })
	diskTransferReserveSpace = func(_ context.Context, _ *Store, _ string, _ uint64) error {
		setClock(deadline.Add(time.Second))
		return nil
	}
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "stalled-space", Files: files1, ExpiresAt: deadline}); err == nil {
		t.Fatal("a reserve stalled in diskTransferReserveSpace past ExpiresAt was accepted")
	}
	if _, err := loadDiskTransferReservation(l.receiver, "stalled-space"); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("stalled-space left a reservation: %v", err)
	}
	for _, path := range []string{diskTransferReceiverDir(l.receiver, "stalled-space"), filepath.Dir(target1)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stalled-space left %s: %v", path, err)
		}
	}

	// Expiry while waiting for the stripe lock must prevent even the space check.
	setClock(baseNow)
	reserveCalls := 0
	diskTransferReserveSpace = func(_ context.Context, _ *Store, _ string, _ uint64) error {
		reserveCalls++
		return nil
	}
	passedPreCheck := make(chan struct{})
	var preCheckOnce sync.Once
	diskTransferNow = func() time.Time {
		clockMu.Lock()
		ts := curNow
		clockMu.Unlock()
		preCheckOnce.Do(func() { close(passedPreCheck) })
		return ts
	}
	lock := diskTransferLockFor(l.receiver, "stalled-lock")
	lock.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "stalled-lock", Files: files1, ExpiresAt: deadline})
		done <- err
	}()
	<-passedPreCheck
	setClock(deadline.Add(time.Second))
	lock.Unlock()
	if err := <-done; err == nil {
		t.Fatal("a reserve queued behind the stripe lock past ExpiresAt was accepted")
	}
	if reserveCalls != 0 {
		t.Fatalf("queued expired reserve still called diskTransferReserveSpace %d times", reserveCalls)
	}
	if _, err := os.Lstat(diskTransferReceiverDir(l.receiver, "stalled-lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stalled-lock left receiver dir: %v", err)
	}

	// Expiry during directory creation requires cleanup before publication.
	diskTransferNow = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	setClock(baseNow)
	oldCreateDir := diskTransferCreateDir
	t.Cleanup(func() { diskTransferCreateDir = oldCreateDir })
	diskTransferCreateDir = func(ctx context.Context, s *Store, storageID, dir string) (bool, error) {
		made, err := oldCreateDir(ctx, s, storageID, dir)
		setClock(deadline.Add(time.Second))
		return made, err
	}
	if _, err := createDiskTransferReservation(l.receiver, diskTransferReservation{TransferID: "stalled-dir", Files: files1, ExpiresAt: deadline}); err == nil {
		t.Fatal("a reserve stalled in diskTransferCreateDir past ExpiresAt was accepted")
	}
	for _, path := range []string{diskTransferReceiverDir(l.receiver, "stalled-dir"), filepath.Dir(target1)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stalled-dir left %s: %v", path, err)
		}
	}

	// disk-reserve must preserve the caller's deadline.
	diskTransferCreateDir = oldCreateDir
	setClock(baseNow)
	plan := &clusterVMCopy{TransferID: "step-exp-1", Files: files1}
	expiredStep := clusterVMMigrateStep{Step: "disk-reserve", OperationID: "move-exp", VMID: diskTransferTestVM, Copy: plan, ExpiresAt: baseNow.Add(-time.Minute)}
	if _, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, expiredStep); err == nil {
		t.Fatal("disk-reserve accepted an already-expired caller deadline")
	}
	wantExp := baseNow.Add(2 * time.Hour)
	validStep := clusterVMMigrateStep{Step: "disk-reserve", OperationID: "move-exp", VMID: diskTransferTestVM, Copy: plan, ExpiresAt: wantExp}
	if _, err := (nativeClusterVMMigrate{}).disks(context.Background(), l.receiver, validStep); err != nil {
		t.Fatalf("disk-reserve with valid caller deadline: %v", err)
	}
	if rec, err := loadDiskTransferReservation(l.receiver, "step-exp-1"); err != nil || !rec.Reservation.ExpiresAt.Equal(wantExp) {
		t.Fatalf("stored reservation expiry = %v, %v; want %v", rec.Reservation.ExpiresAt, err, wantExp)
	}
}

// A durable receipt's fast path still verifies that the published target file exists and holds
// the device and inode recorded for the transfer's .part file; removing or replacing the target
// causes repeated completion, progress GET, receipt lookup and receive status to fail.
func TestDiskTransferReceiptFastPathVerifiesTargetIdentity(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	target := l.target("disk-0.qcow2")
	_, data := l.source("disk-0.qcow2", 128)
	files := []diskTransferFile{{Index: 0, Source: "/s/disk-0.qcow2", Target: target, Size: 128, Format: "raw"}}
	token := l.reserve("rcpt-1", files)
	fileURL := diskTransferPath + "rcpt-1/0"
	if status, p := l.do(http.MethodPut, fileURL+"?offset=0", token, data); status != http.StatusOK || p.Received != 128 {
		t.Fatalf("chunk = %d %+v", status, p)
	}
	sumHex := diskTransferTestSum(data)
	sumBody, _ := json.Marshal(map[string]string{"sha256": sumHex})
	if status, p := l.do(http.MethodPost, fileURL+"/complete", token, sumBody); status != http.StatusOK || !p.Complete {
		t.Fatalf("first complete = %d %+v", status, p)
	}
	// While the published target still holds its recorded identity, the receipt fast path succeeds.
	if status, p := l.do(http.MethodPost, fileURL+"/complete", token, sumBody); status != http.StatusOK || !p.Complete || p.SHA256 != sumHex {
		t.Fatalf("repeated complete with intact target = %d %+v", status, p)
	}
	if status, p := l.do(http.MethodGet, fileURL, token, nil); status != http.StatusOK || !p.Complete {
		t.Fatalf("GET with intact target = %d %+v", status, p)
	}
	if receipts, err := diskTransferReceipts(l.receiver, "rcpt-1"); err != nil || receipts[0] != sumHex {
		t.Fatalf("diskTransferReceipts with intact target = %v, %v", receipts, err)
	}
	if status, err := diskTransferReceiveStatus(l.receiver, "rcpt-1"); err != nil || status.State != "done" {
		t.Fatalf("diskTransferReceiveStatus with intact target = %+v, %v", status, err)
	}

	// Replace the published target with another file holding the same bytes (new inode; receipt stays).
	replacement := target + ".other"
	if err := os.WriteFile(replacement, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, target); err != nil {
		t.Fatal(err)
	}
	if status, p := l.do(http.MethodPost, fileURL+"/complete", token, sumBody); status == http.StatusOK || p.Complete {
		t.Fatalf("repeated complete accepted replaced target: %d %+v", status, p)
	}
	if status, p := l.do(http.MethodGet, fileURL, token, nil); status == http.StatusOK || p.Complete {
		t.Fatalf("GET accepted replaced target: %d %+v", status, p)
	}
	if receipts, err := diskTransferReceipts(l.receiver, "rcpt-1"); err == nil {
		t.Fatalf("diskTransferReceipts accepted replaced target: %v", receipts)
	}
	if status, err := diskTransferReceiveStatus(l.receiver, "rcpt-1"); err == nil {
		t.Fatalf("diskTransferReceiveStatus accepted replaced target: %+v", status)
	}

	// Remove the published target altogether (receipt still on disk).
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if status, p := l.do(http.MethodPost, fileURL+"/complete", token, sumBody); status == http.StatusOK || p.Complete {
		t.Fatalf("repeated complete accepted removed target: %d %+v", status, p)
	}
	if status, p := l.do(http.MethodGet, fileURL, token, nil); status == http.StatusOK || p.Complete {
		t.Fatalf("GET accepted removed target: %d %+v", status, p)
	}
	if receipts, err := diskTransferReceipts(l.receiver, "rcpt-1"); err == nil {
		t.Fatalf("diskTransferReceipts accepted removed target: %v", receipts)
	}
	if status, err := diskTransferReceiveStatus(l.receiver, "rcpt-1"); err == nil {
		t.Fatalf("diskTransferReceiveStatus accepted removed target: %+v", status)
	}
}

// Abort syncs affected parent repository directories (deduplicated) after removing owned
// artifacts and before deleting the reservation record; if syncing a repository directory fails,
// the reservation record is kept.
func TestDiskTransferAbortSyncsRepositoryDirsBeforeDeletingReservation(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	type syncEvent struct {
		dir            string
		reservationHad bool
	}
	var events []syncEvent
	var failDir string
	oldSync := diskTransferSyncDir
	t.Cleanup(func() { diskTransferSyncDir = oldSync })
	resPath := func(id string) string {
		return filepath.Join(diskTransferReceiverDir(l.receiver, id), "reservation.json")
	}
	hookSync := func(id string) {
		events = nil
		diskTransferSyncDir = func(dir string) error {
			_, statErr := os.Lstat(resPath(id))
			events = append(events, syncEvent{dir: dir, reservationHad: statErr == nil})
			if dir == failDir {
				return errors.New("simulated dir sync failure")
			}
			return oldSync(dir)
		}
	}

	// Removing an owned VM folder requires syncing its parent, nex/vms.
	// before deleting reservation.json.
	target0, target1 := l.target("disk-0.qcow2"), l.target("disk-1.qcow2")
	vmDir := filepath.Dir(target0)
	vmsRoot := filepath.Dir(vmDir)
	files := []diskTransferFile{
		{Index: 0, Source: "/s/disk-0.qcow2", Target: target0, Size: 10, Format: "raw"},
		{Index: 1, Source: "/s/disk-1.qcow2", Target: target1, Size: 10, Format: "raw"},
	}
	token := l.reserve("abort-sync-1", files)
	l.do(http.MethodPut, diskTransferPath+"abort-sync-1/0?offset=0", token, make([]byte, 10))
	l.do(http.MethodPut, diskTransferPath+"abort-sync-1/1?offset=0", token, make([]byte, 10))
	sumBody, _ := json.Marshal(map[string]string{"sha256": diskTransferTestSum(make([]byte, 10))})
	if status, _ := l.do(http.MethodPost, diskTransferPath+"abort-sync-1/0/complete", token, sumBody); status != http.StatusOK {
		t.Fatalf("complete answered %d", status)
	}
	hookSync("abort-sync-1")
	if err := abortDiskTransfer(context.Background(), l.receiver, "abort-sync-1"); err != nil {
		t.Fatal(err)
	}
	vmsRootCount := 0
	for _, ev := range events {
		if ev.dir == vmsRoot {
			vmsRootCount++
			if !ev.reservationHad {
				t.Fatalf("repository dir %s was synced after reservation.json was deleted: %+v", vmsRoot, events)
			}
		}
	}
	if vmsRootCount != 1 {
		t.Fatalf("repository dir %s synced %d times (want 1); events = %+v", vmsRoot, vmsRootCount, events)
	}

	// A retained VM folder needs one sync for both removals.
	// before reservation.json is deleted.
	if err := os.MkdirAll(vmDir, 0700); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(vmDir, "kept.qcow2")
	if err := os.WriteFile(kept, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	diskTransferSyncDir = oldSync
	token, err := createDiskTransferReservation(l.receiver, diskTransferReservation{
		TransferID: "abort-sync-2", Files: files, Kept: []string{vmDir}, ExpiresAt: diskTransferNow().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	l.do(http.MethodPut, diskTransferPath+"abort-sync-2/0?offset=0", token, make([]byte, 5))
	l.do(http.MethodPut, diskTransferPath+"abort-sync-2/1?offset=0", token, make([]byte, 5))
	hookSync("abort-sync-2")
	if err := abortDiskTransfer(context.Background(), l.receiver, "abort-sync-2"); err != nil {
		t.Fatal(err)
	}
	vmDirCount := 0
	for _, ev := range events {
		if ev.dir == vmDir {
			vmDirCount++
			if !ev.reservationHad {
				t.Fatalf("kept dir %s was synced after reservation.json was deleted: %+v", vmDir, events)
			}
		}
	}
	if vmDirCount != 1 {
		t.Fatalf("kept dir %s synced %d times (want 1, deduplicated); events = %+v", vmDir, vmDirCount, events)
	}
	requireFileContent(t, kept, []byte("keep"))

	// A failed directory sync must leave reservation.json intact for retry.
	diskTransferSyncDir = oldSync
	token, err = createDiskTransferReservation(l.receiver, diskTransferReservation{
		TransferID: "abort-sync-fail", Files: files[:1], Kept: []string{vmDir}, ExpiresAt: diskTransferNow().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	l.do(http.MethodPut, diskTransferPath+"abort-sync-fail/0?offset=0", token, make([]byte, 5))
	failDir = vmDir
	hookSync("abort-sync-fail")
	if err := abortDiskTransfer(context.Background(), l.receiver, "abort-sync-fail"); err == nil {
		t.Fatal("abort succeeded despite repository directory sync failure")
	}
	if _, err := loadDiskTransferReservation(l.receiver, "abort-sync-fail"); err != nil {
		t.Fatalf("reservation was deleted despite repository directory sync failure: %v", err)
	}
}

// A VM arriving from another site takes its NFS lease files for this cluster on import:
// the target recognises such an import only by a transfer of its own from another
// site whose import the master marked begun, never an in-cluster move's copy.
func TestCrossSiteImportingNeedsAMarkedTransferFromAnotherSite(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	for _, id := range []string{"xs-0123456789abcdef01234567", "mv-0123456789abcdef"} {
		l.reserve(id, []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target(id + ".img"), Size: 10, Format: "raw"}})
		if crossSiteImporting(l.receiver, id) {
			t.Fatalf("%s counted as an import before the master marked it", id)
		}
		if err := markDiskTransferImport(l.receiver, id, "a1", true); err != nil {
			t.Fatal(err)
		}
	}
	if !crossSiteImporting(l.receiver, "xs-0123456789abcdef01234567") {
		t.Fatal("the marked transfer from another site is not an import")
	}
	if crossSiteImporting(l.receiver, "mv-0123456789abcdef") || crossSiteImporting(l.receiver, "xs-unknown") || crossSiteImporting(l.receiver, "move-1") {
		t.Fatal("an in-cluster copy, an unknown transfer or a move counted as an import from another site")
	}
	if err := markDiskTransferImport(l.receiver, "xs-0123456789abcdef01234567", "a1", false); err != nil {
		t.Fatal(err)
	}
	if crossSiteImporting(l.receiver, "xs-0123456789abcdef01234567") {
		t.Fatal("an undone import still counts")
	}
}

// The import step itself gives a marked transfer from another site the imported-VM lease context,
// and nothing else gets it.
func TestImportStepGivesOnlyAMarkedCrossSiteTransferTheImportedLeaseContext(t *testing.T) {
	l := newDiskTransferLab(t, nil)
	marked := "xs-0123456789abcdef01234567"
	for _, id := range []string{marked, "xs-0123456789abcdef89abcdef", "mv-0123456789abcdef"} {
		l.reserve(id, []diskTransferFile{{Index: 0, Source: "/s/a", Target: l.target(id + ".img"), Size: 10, Format: "raw"}})
	}
	for _, id := range []string{marked, "mv-0123456789abcdef"} {
		if err := markDiskTransferImport(l.receiver, id, "a1", true); err != nil {
			t.Fatal(err)
		}
	}
	setAgentSeam(t, &joinClusterVMStorageLease, func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		return ctx, nil
	})
	type importedKey struct{}
	setAgentSeam(t, &importedVMSanlockResources, func(ctx context.Context) context.Context {
		return context.WithValue(ctx, importedKey{}, true)
	})
	spec := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111"}
	for id, want := range map[string]bool{marked: true, "xs-0123456789abcdef89abcdef": false, "mv-0123456789abcdef": false, "move-1": false} {
		ctx, err := importExecutionContext(context.Background(), l.receiver, clusterVMMigrateStep{Step: "import", OperationID: id, VMID: spec.ID, Spec: &spec})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if got := ctx.Value(importedKey{}) != nil; got != want {
			t.Fatalf("%s took the imported lease context: %v, want %v", id, got, want)
		}
	}
}

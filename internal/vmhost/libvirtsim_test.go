// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
)

// This file models, in one JSON file, the libvirt domain and the qcow2 images a snapshot merge
// touches, behind fake virsh and qemu-img commands: the test binary runs itself as the tool when
// NEX_SIM_TOOL is set (see TestMain). It follows what libvirt 12 and QEMU 10 were observed to do:
//   - a non-active block commit finishes by itself, copies the top layer into the base, points the
//     layer over the top at the base in its header and leaves the top file as it was;
//   - an active commit stays ready until its pivot, which also updates the persistent definition;
//   - snapshot-delete --metadata gives the point's children its parent;
//   - qemu-img refuses to write an image the running guest has open.
// It is a simulation: it proves Core's sequences and recovery, not libvirt's behavior.

type simImage struct {
	Backing  string         `json:"backing,omitempty"`
	Clusters map[string]int `json:"clusters"`
}

type simJob struct {
	Target string `json:"target"`
	Active bool   `json:"active"`
	Top    string `json:"top,omitempty"`
	Base   string `json:"base"`
	Cur    int    `json:"cur"`
}

// simFault makes the Skip+1st command whose line contains Match go wrong: "before" fails it
// without effect, "after" applies it and then fails it (Core or libvirt dying right after the
// effect), "stop-after" applies it and then stops the guest.
type simFault struct {
	Match string `json:"match"`
	Skip  int    `json:"skip"`
	Do    string `json:"do"`
}

type simHost struct {
	UUID       string               `json:"uuid"`
	State      string               `json:"state"`
	Persistent string               `json:"persistent"`
	LiveHeads  map[string]string    `json:"live_heads,omitempty"`
	Images     map[string]*simImage `json:"images"`
	Snapshots  map[string]string    `json:"snapshots"`
	Current    string               `json:"current,omitempty"`
	Jobs       map[string]*simJob   `json:"jobs,omitempty"`
	Mutations  []string             `json:"mutations,omitempty"`
	Faults     []simFault           `json:"faults,omitempty"`
	Seen       map[string]int       `json:"seen,omitempty"`

	CheckpointNames string `json:"checkpoint_names,omitempty"`
	// Undefined is a domain libvirt no longer holds: every command about it fails but list.
	Undefined bool `json:"undefined,omitempty"`
	// PivotRefusals is how many pivots of a job that has copied everything libvirt still refuses.
	PivotRefusals int `json:"pivot_refusals,omitempty"`
}

// simToolMain runs the fake host tool the environment names. It returns false for a normal test run.
func simToolMain() bool {
	tool := os.Getenv("NEX_SIM_TOOL")
	if tool == "" {
		return false
	}
	os.Exit(runSimTool(tool, os.Args[1:]))
	return true
}

func runSimTool(tool string, args []string) int {
	path := os.Getenv("NEX_SIM_STATE")
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	var host simHost
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &host)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: simulated host state unreadable:", err)
		return 1
	}
	code := host.run(tool, args, os.Stdout, os.Stderr)
	out, _ := json.Marshal(host)
	if err = os.WriteFile(path, out, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return code
}

func (h *simHost) chain(head string) []string {
	var chain []string
	for path := head; path != ""; {
		image := h.Images[path]
		if image == nil || slices.Contains(chain, path) {
			break
		}
		chain = append(chain, path)
		path = image.Backing
	}
	return chain
}

// locked is every image the running guest holds open.
func (h *simHost) locked() []string {
	var open []string
	if h.State == "running" {
		for _, head := range h.LiveHeads {
			open = append(open, h.chain(head)...)
		}
	}
	return open
}

func (h *simHost) persistentHeads() map[string]string {
	var domain managedDomain
	heads := map[string]string{}
	if xml.Unmarshal([]byte(h.Persistent), &domain) == nil {
		for _, disk := range domain.Devices.Disks {
			if disk.Readonly == nil && disk.Device != "cdrom" {
				heads[disk.Target.Dev] = diskFile(disk)
			}
		}
	}
	return heads
}

func (h *simHost) dumpXML(inactive bool) string {
	text := h.Persistent
	if inactive || h.State != "running" {
		return text
	}
	for target, head := range h.persistentHeads() {
		if live := h.LiveHeads[target]; live != "" && live != head {
			text = strings.Replace(text, `"`+head+`"`, `"`+live+`"`, 1)
		}
	}
	return text
}

func (h *simHost) fault(line string) string {
	if h.Seen == nil {
		h.Seen = map[string]int{}
	}
	for i, f := range h.Faults {
		if !strings.Contains(line, f.Match) {
			continue
		}
		key := fmt.Sprint(i)
		if h.Seen[key]++; h.Seen[key] == f.Skip+1 {
			return f.Do
		}
	}
	return ""
}

// run executes one command against the host. A failure "before" the effect undoes it; the fault
// counters are the one thing that outlives it.
func (h *simHost) run(tool string, args []string, stdout, stderr *os.File) int {
	if tool == "virsh" && len(args) >= 2 && args[0] == "--connect" {
		args = args[2:]
	}
	line := tool + " " + strings.Join(args, " ")
	before, _ := json.Marshal(h)
	var out strings.Builder
	var code int
	var mutating bool
	switch tool {
	case "qemu-img":
		code, mutating = h.qemuImg(args, &out, stderr)
	case "virsh":
		code, mutating = h.virsh(args, &out, stderr)
	default:
		fmt.Fprintf(stderr, "error: unsupported simulated tool %s\n", tool)
		return 1
	}
	mode := ""
	if mutating {
		mode = h.fault(line)
	}
	if mode == "before" {
		seen := h.Seen
		*h = simHost{}
		_ = json.Unmarshal(before, h)
		h.Seen = seen
		fmt.Fprintf(stderr, "error: simulated failure before %s\n", line)
		return 1
	}
	if mutating && code == 0 {
		h.Mutations = append(h.Mutations, line)
	}
	if mode == "stop-after" {
		h.State, h.Jobs = "shut off", nil
	}
	fmt.Fprint(stdout, out.String())
	if mode == "after" && code == 0 {
		fmt.Fprintln(stderr, "error: simulated failure after", line)
		return 1
	}
	return code
}

func (h *simHost) qemuImg(args []string, out *strings.Builder, stderr *os.File) (int, bool) {
	bad := func(format string, a ...any) (int, bool) {
		fmt.Fprintf(stderr, "qemu-img: "+format+"\n", a...)
		return 1, false
	}
	if len(args) == 0 {
		return bad("missing command")
	}
	last := args[len(args)-1]
	switch args[0] {
	case "create":
		if len(args) < 3 || !slices.Contains(args, "-b") {
			return bad("unsupported unbacked image create")
		}
		path, backing := args[len(args)-2], ""
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "-b" {
				backing = args[i+1]
			}
		}
		if h.Images[backing] == nil {
			return bad("Could not open backing file '%s'", backing)
		}
		if err := os.WriteFile(path, []byte("sim image"), 0600); err != nil {
			return bad("%v", err)
		}
		h.Images[path] = &simImage{Backing: backing, Clusters: map[string]int{}}
		return 0, true
	case "check":
		return 0, false
	case "info":
		chain := slices.Contains(args, "--backing-chain")
		images := h.chain(last)
		if len(images) == 0 || h.Images[last] == nil {
			return bad("Could not open '%s': No such file or directory", last)
		}
		if !chain {
			images = images[:1]
		}
		var list []map[string]any
		for _, path := range images {
			entry := map[string]any{"filename": path, "format": "qcow2"}
			if below := h.Images[path].Backing; below != "" {
				entry["backing-filename"], entry["full-backing-filename"] = below, below
			}
			list = append(list, entry)
		}
		var b []byte
		if chain {
			b, _ = json.Marshal(list)
		} else {
			b, _ = json.Marshal(list[0])
		}
		fmt.Fprintln(out, string(b))
		return 0, false
	case "commit":
		image := h.Images[last]
		if image == nil || image.Backing == "" {
			return bad("Could not open '%s'", last)
		}
		if open := h.locked(); slices.Contains(open, last) || slices.Contains(open, image.Backing) {
			return bad("Could not open '%s': Failed to get \"write\" lock", last)
		}
		below := h.Images[image.Backing]
		if below == nil {
			return bad("Could not open backing file")
		}
		for cluster, value := range image.Clusters {
			below.Clusters[cluster] = value
		}
		image.Clusters = map[string]int{}
		return 0, true
	case "rebase":
		image, below := h.Images[last], ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-b" {
				below = args[i+1]
			}
		}
		if image == nil || h.Images[below] == nil || !slices.Contains(args, "-u") {
			return bad("Could not rebase '%s'", last)
		}
		if slices.Contains(h.locked(), last) {
			return bad("Could not open '%s': Failed to get \"write\" lock", last)
		}
		image.Backing = below
		return 0, true
	}
	return bad("unsupported simulated command %s", args[0])
}

var errSimNoSnapshot = "Domain snapshot not found: no domain snapshot with matching name"

func (h *simHost) virsh(args []string, out *strings.Builder, stderr *os.File) (int, bool) {
	bad := func(format string, a ...any) (int, bool) {
		fmt.Fprintf(stderr, "error: "+format+"\n", a...)
		return 1, false
	}
	if len(args) == 0 {
		return bad("missing command")
	}
	if h.Undefined && args[0] != "list" {
		return bad("failed to get domain '%s'", h.UUID)
	}
	switch cmd := args[0]; cmd {
	case "domstate":
		fmt.Fprintln(out, h.State)
	case "dominfo":
		fmt.Fprintln(out, "Autostart:      disable")
	case "list":
		if !h.Undefined {
			fmt.Fprintln(out, h.UUID)
		}
	case "undefine":
		if len(h.Snapshots) > 0 {
			return bad("Requested operation is not valid: cannot delete inactive domain with %d snapshots", len(h.Snapshots))
		}
		h.Undefined = true
		return 0, true
	case "dumpxml":
		fmt.Fprint(out, h.dumpXML(slices.Contains(args, "--inactive")))
	case "define":
		raw, err := os.ReadFile(args[len(args)-1])
		if err != nil {
			return bad("%v", err)
		}
		h.Persistent = string(raw)
		return 0, true
	case "checkpoint-list":
		fmt.Fprintln(out, h.CheckpointNames)
	case "snapshot-list":
		names := make([]string, 0, len(h.Snapshots))
		for name := range h.Snapshots {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintln(out, name)
		}
	case "snapshot-dumpxml":
		text, ok := h.Snapshots[args[2]]
		if !ok {
			return bad(errSimNoSnapshot+" '%s'", args[2])
		}
		fmt.Fprint(out, text)
	case "snapshot-current":
		if slices.Contains(args, "--name") {
			if h.Current == "" {
				return bad("domain has no current snapshot")
			}
			fmt.Fprintln(out, h.Current)
			return 0, false
		}
		if _, ok := h.Snapshots[args[2]]; !ok {
			return bad(errSimNoSnapshot+" '%s'", args[2])
		}
		h.Current = args[2]
		return 0, true
	case "snapshot-create":
		raw, err := os.ReadFile(args[len(args)-1])
		if err != nil || !slices.Contains(args, "--redefine") {
			return bad("unsupported snapshot-create")
		}
		name := simTag(string(raw), "name")
		if name == "" {
			return bad("snapshot XML has no name")
		}
		h.Snapshots[name] = string(raw)
		return 0, true
	case "snapshot-delete":
		name := args[2]
		text, ok := h.Snapshots[name]
		if !ok || !slices.Contains(args, "--metadata") {
			return bad(errSimNoSnapshot+" '%s'", name)
		}
		parent := simParent(text)
		for other, otherText := range h.Snapshots {
			if other != name && simParent(otherText) == name {
				next, _ := rewriteSnapshotParent(otherText, name, parent)
				h.Snapshots[other] = next
			}
		}
		delete(h.Snapshots, name)
		if h.Current == name {
			h.Current = parent
		}
		return 0, true
	case "blockcommit":
		return h.blockCommit(args, stderr)
	case "blockjob":
		return h.blockJob(args, out, stderr)
	default:
		return bad("unsupported simulated command %s", cmd)
	}
	return 0, false
}

// blockCommit starts a commit job: virsh blockcommit VM TARGET --base BASE (--active | --top TOP).
func (h *simHost) blockCommit(args []string, stderr *os.File) (int, bool) {
	job := &simJob{Target: args[2]}
	for i := 3; i < len(args); i++ {
		switch args[i] {
		case "--active":
			job.Active = true
		case "--top":
			i++
			job.Top = args[i]
		case "--base":
			i++
			job.Base = args[i]
		}
	}
	fail := func(format string, a ...any) (int, bool) {
		fmt.Fprintf(stderr, "error: "+format+"\n", a...)
		return 1, false
	}
	if h.State != "running" {
		return fail("Requested operation is not valid: domain is not running")
	}
	if h.Jobs[job.Target] != nil {
		return fail("disk '%s' already in active block job", job.Target)
	}
	chain := h.chain(h.LiveHeads[job.Target])
	if job.Active {
		job.Top = h.LiveHeads[job.Target]
	}
	top, base := slices.Index(chain, job.Top), slices.Index(chain, job.Base)
	if top < 0 || base != top+1 {
		return fail("could not find top or base image in the chain of '%s'", job.Target)
	}
	if h.Jobs == nil {
		h.Jobs = map[string]*simJob{}
	}
	h.Jobs[job.Target] = job
	return 0, true
}

const simJobEnd = 100

// blockJob answers virsh blockjob as libvirt 12 does: --raw prints a job as key=value lines of its
// type and byte counts on stdout, and nothing at all without one. --info is not simulated: virsh
// prints a job's progress on stderr there, where Core reads nothing.
func (h *simHost) blockJob(args []string, out *strings.Builder, stderr *os.File) (int, bool) {
	target := args[2]
	job := h.Jobs[target]
	switch {
	case slices.Contains(args, "--raw"):
		if job == nil {
			out.WriteString("\n")
			return 0, false
		}
		label := "Block Commit"
		if job.Active {
			label = "Active Block Commit"
		}
		if job.Cur >= simJobEnd && !job.Active {
			h.finishCommit(job)
			out.WriteString("\n")
			return 0, false
		}
		if job.Cur < simJobEnd {
			job.Cur += 50
		}
		fmt.Fprintf(out, " type=%s\n bandwidth=0\n cur=%d\n end=%d\n\n", label, job.Cur, simJobEnd)
		return 0, false
	case slices.Contains(args, "--pivot"):
		if job == nil || !job.Active || job.Cur < simJobEnd {
			fmt.Fprintf(stderr, "error: block copy still active: block job 'commit-%s-libvirt-1-format' not ready for pivot yet\n", target)
			return 1, false
		}
		if h.PivotRefusals > 0 {
			// The copy is complete but libvirt has not seen QEMU call the job ready.
			h.PivotRefusals--
			fmt.Fprintf(stderr, "error: block copy still active: block job 'commit-%s-libvirt-1-format' not ready for pivot yet\n", target)
			return 1, false
		}
		h.finishCommit(job)
		return 0, true
	}
	fmt.Fprintln(stderr, "error: unsupported simulated blockjob")
	return 1, false
}

// finishCommit applies a commit job whose copy is complete, as QEMU does when it concludes.
func (h *simHost) finishCommit(job *simJob) {
	top, base := h.Images[job.Top], h.Images[job.Base]
	for cluster, value := range top.Clusters {
		base.Clusters[cluster] = value
	}
	if job.Active {
		h.LiveHeads[job.Target] = job.Base
		// libvirt updates the persistent definition when the pivot concludes.
		heads := h.persistentHeads()
		if old := heads[job.Target]; old == job.Top {
			h.Persistent = strings.Replace(h.Persistent, `"`+old+`"`, `"`+job.Base+`"`, 1)
		}
	} else {
		// QEMU points the layer over the top, which lies in the guest's chain, at the base.
		for _, path := range h.chain(h.LiveHeads[job.Target]) {
			if h.Images[path].Backing == job.Top {
				h.Images[path].Backing = job.Base
			}
		}
	}
	delete(h.Jobs, job.Target)
}

func simTag(text, tag string) string {
	start := strings.Index(text, "<"+tag+">")
	if start < 0 {
		return ""
	}
	start += len(tag) + 2
	end := strings.Index(text[start:], "</"+tag+">")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(text[start : start+end])
}

func simParent(text string) string {
	start := strings.Index(text, "<parent>")
	if start < 0 {
		return ""
	}
	end := strings.Index(text[start:], "</parent>")
	if end < 0 {
		return ""
	}
	return simTag(text[start:start+end+len("</parent>")], "name")
}

// simRead is the content of cluster as the guest sees it from the image at head.
func (h *simHost) read(head string, cluster int) int {
	for _, path := range h.chain(head) {
		if value, ok := h.Images[path].Clusters[fmt.Sprint(cluster)]; ok {
			return value
		}
	}
	return 0
}

// simLabHost is a simulated host a test drives: the state file, the fake tools on PATH and the
// real (empty) files the engine finds on the file system.
type simLabHost struct {
	t     *testing.T
	state string
}

func newSimLabHost(t *testing.T, uuid string) *simLabHost {
	t.Helper()
	dir := t.TempDir()
	lab := &simLabHost{t: t, state: filepath.Join(dir, "sim-state.json")}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A race-built binary sleeps a second before every exit (GORACE atexit_sleep_ms), which every
	// simulated tool call would pay.
	for _, tool := range []string{"virsh", "qemu-img"} {
		script := "#!/bin/sh\nGORACE=\"${GORACE:+$GORACE }atexit_sleep_ms=0\" NEX_SIM_TOOL=" + tool + " exec '" + strings.ReplaceAll(self, "'", `'\''`) + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("NEX_SIM_STATE", lab.state)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	lab.save(&simHost{UUID: uuid, State: "shut off", Images: map[string]*simImage{}, Snapshots: map[string]string{}})
	return lab
}

func (l *simLabHost) load() *simHost {
	l.t.Helper()
	raw, err := os.ReadFile(l.state)
	var host simHost
	if err == nil {
		err = json.Unmarshal(raw, &host)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	return &host
}

func (l *simLabHost) save(host *simHost) {
	l.t.Helper()
	raw, err := json.Marshal(host)
	if err == nil {
		err = os.WriteFile(l.state, raw, 0600)
	}
	if err != nil {
		l.t.Fatal(err)
	}
}

// update edits the simulated host and keeps it.
func (l *simLabHost) update(edit func(*simHost)) {
	l.t.Helper()
	host := l.load()
	edit(host)
	l.save(host)
}

// addImage creates an image of qcow2 clusters over backing, with a real file for the engine unless
// it is a volume under /dev, which the test models with fakeLVM.
func (l *simLabHost) addImage(path, backing string, clusters map[int]int) {
	l.t.Helper()
	if !strings.HasPrefix(path, "/dev/") {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			l.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("sim image"), 0600); err != nil {
			l.t.Fatal(err)
		}
	}
	l.update(func(h *simHost) {
		image := &simImage{Backing: backing, Clusters: map[string]int{}}
		for cluster, value := range clusters {
			image.Clusters[fmt.Sprint(cluster)] = value
		}
		h.Images[path] = image
	})
}

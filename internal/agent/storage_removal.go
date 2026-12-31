// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Removing or changing storage or a backup repository runs on one host, but every host writes to
// storage without asking: a restore as new, a clone, a VM or disk create, a backup. So before it
// removes or changes one, the cluster master asks each host to stop starting new work on it and to
// name the work it still has there (checkStorageRemoval), and goes ahead only when no host has any.
const clusterStorageRemovalPath = "/api/v1/cluster/storage-removal-check"

// storageRemovalBlockFor is how long a host refuses new work on storage being removed or changed,
// unless the master lifts the block first. It outlasts the change and the hosts' next storage
// pass, which picks it up, and still lets work resume when a master is lost part way.
const storageRemovalBlockFor = 10 * time.Minute

const storageRemovalRefused = "The storage or backup repository this task uses is being removed or changed. Try again in a few minutes."

// storageRemovalCheck is the master's request: block new work and report (Release false), or lift
// its block.
type storageRemovalCheck struct {
	ID          string `json:"id"`
	OperationID string `json:"operation_id"`
	// TasksOnly asks only for unfinished tasks: the storage is changing, or the host leaving, rather
	// than the storage going, so what merely keeps using it does not count.
	TasksOnly bool `json:"tasks_only,omitempty"`
	Release   bool `json:"release,omitempty"`
}

// storageRemovalReply names a host's work on the storage, one plain phrase each.
type storageRemovalReply struct {
	Busy []string `json:"busy,omitempty"`
}

// errStorageCheckUnavailable is a host's answer that it could not read its own tasks.
var errStorageCheckUnavailable = errors.New("the host could not check its tasks")

// storageRemovalConflict refuses a backup or restore on storage being removed or changed. It is an
// ErrBackupConflict.
type storageRemovalConflict struct{}

func (storageRemovalConflict) Error() string        { return storageRemovalRefused }
func (storageRemovalConflict) Is(target error) bool { return target == ErrBackupConflict }

// storageBlock is one check's block: when it lapses, and the generation of the storage this host
// had applied when it was set (0 for none), so its storage pass lifts the block once it applies
// the change or the removal.
type storageBlock struct {
	until      time.Time
	generation uint64
}

// storageRemovalBlocks holds each check's block by state directory and storage or repository ID.
// A restart forgets them: Core starts by reading the master's storage list, which no longer has
// storage a finished removal took away.
var storageRemovalBlocks = struct {
	sync.Mutex
	byKey map[string]map[string]storageBlock
}{byKey: map[string]map[string]storageBlock{}}

func blockStorageRemoval(s *Store, id, operation string) {
	block := storageBlock{until: time.Now().Add(storageRemovalBlockFor)}
	storage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if i := slices.IndexFunc(storage, func(r protocol.StorageRegistration) bool { return r.ID == id && !r.Tombstone }); i >= 0 {
		block.generation = storage[i].Generation
	}
	storageRemovalBlocks.Lock()
	defer storageRemovalBlocks.Unlock()
	key := s.dir + "\x00" + id
	if storageRemovalBlocks.byKey[key] == nil {
		storageRemovalBlocks.byKey[key] = map[string]storageBlock{}
	}
	storageRemovalBlocks.byKey[key][operation] = block
}

// liftChangedStorageBlocks lifts the blocks on storage this host has since changed or removed,
// once its storage pass applies what the master did: work then uses the current registration.
func liftChangedStorageBlocks(s *Store) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return
	}
	storageRemovalBlocks.Lock()
	defer storageRemovalBlocks.Unlock()
	for key, blocks := range storageRemovalBlocks.byKey {
		dir, id, _ := strings.Cut(key, "\x00")
		if dir != s.dir {
			continue
		}
		i := slices.IndexFunc(storage, func(r protocol.StorageRegistration) bool { return r.ID == id && !r.Tombstone })
		maps.DeleteFunc(blocks, func(_ string, block storageBlock) bool {
			return block.generation != 0 && (i < 0 || storage[i].Generation > block.generation)
		})
		if len(blocks) == 0 {
			delete(storageRemovalBlocks.byKey, key)
		}
	}
}

// unblockStorageRemoval lifts one check's block; other checks' blocks on the storage stay.
func unblockStorageRemoval(s *Store, id, operation string) {
	storageRemovalBlocks.Lock()
	defer storageRemovalBlocks.Unlock()
	key := s.dir + "\x00" + id
	delete(storageRemovalBlocks.byKey[key], operation)
	if len(storageRemovalBlocks.byKey[key]) == 0 {
		delete(storageRemovalBlocks.byKey, key)
	}
}

func blockedStorageIDs(s *Store) []string {
	storageRemovalBlocks.Lock()
	defer storageRemovalBlocks.Unlock()
	var ids []string
	for key, blocks := range storageRemovalBlocks.byKey {
		maps.DeleteFunc(blocks, func(_ string, block storageBlock) bool { return time.Now().After(block.until) })
		dir, id, _ := strings.Cut(key, "\x00")
		if len(blocks) == 0 {
			delete(storageRemovalBlocks.byKey, key)
		} else if dir == s.dir {
			ids = append(ids, id)
		}
	}
	return ids
}

// storageRemovalRefusal is why a command may not start: it uses storage being removed.
// Only the storage it resolves counts: an ISO not found yet does not refuse a task on other storage.
func storageRemovalRefusal(ctx context.Context, s *Store, cmd protocol.Command) string {
	if blocked := blockedStorageIDs(s); len(blocked) != 0 && commandUsesStorage(ctx, s, cmd, blocked, false) {
		return storageRemovalRefused
	}
	return ""
}

// commandUsesStorage reports whether a command reads or writes any of these storage or backup
// repository IDs: a storage or repository ID field of its payload names it (so every kind that
// names its storage, as a target or a source, is covered), it detaches a disk or attaches an ISO
// kept there, or its application maps the share. unfoundMedia counts an ISO not found yet as on
// every repository that can hold one. Commands that register, change or remove the storage itself
// do not count.
func commandUsesStorage(ctx context.Context, s *Store, cmd protocol.Command, ids []string, unfoundMedia bool) bool {
	switch cmd.Kind {
	case "storage-register", "cluster-storage-reconcile", "backup-repository-register", "backup-repository-test", "backup-repository-forget":
		return false
	}
	if cmd.StorageLifecycle != nil || cmd.CredentialRetire != nil {
		return false
	}
	raw, _ := json.Marshal(cmd)
	var payload any
	_ = json.Unmarshal(raw, &payload)
	used := clusterStorageCommandIDs(ctx, s, cmd, unfoundMedia)
	return slices.ContainsFunc(ids, func(id string) bool { return namesStorage(payload, id) || slices.Contains(used, id) })
}

// namesStorage finds id under a key ending in storage_id or repository_id, in a storage_ids list or
// as a storage_map value, anywhere in a decoded JSON payload.
func namesStorage(value any, id string) bool {
	switch value := value.(type) {
	case map[string]any:
		for key, field := range value {
			switch {
			case strings.HasSuffix(key, "storage_id") || strings.HasSuffix(key, "repository_id"):
				if field == id {
					return true
				}
			case key == "storage_ids":
				if list, ok := field.([]any); ok && slices.Contains(list, any(id)) {
					return true
				}
			case key == "storage_map":
				if targets, ok := field.(map[string]any); ok && slices.Contains(slices.Collect(maps.Values(targets)), any(id)) {
					return true
				}
			}
			if namesStorage(field, id) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(value, func(item any) bool { return namesStorage(item, id) })
	}
	return false
}

// storageRemovalBusy blocks new work on storage or backup repository id on this host, then names
// the work still on it: every unsettled command in Core's journal or the VM engine's that uses it,
// and unless the check asks for tasks only, what keeps using it (VM disks, ISOs, retained
// snapshots and originals). The block comes first and the journal is read on Core's main loop,
// which admits every new command, so a command admitted after the answer is refused instead.
func storageRemovalBusy(ctx context.Context, s *Store, check storageRemovalCheck) ([]string, error) {
	blockStorageRemoval(s, check.ID, check.OperationID)
	var tasks []vmhost.UnsettledCommand
	err := RunOnStore(ctx, s, func(st *Store) {
		for _, entry := range st.State.Journal {
			if entry.Command != nil && (entry.Status == "pending" || entry.Status == "running" || entry.Status == "needs_attention") {
				tasks = append(tasks, vmhost.UnsettledCommand{Command: *entry.Command, Status: entry.Status})
			}
		}
	})
	if err != nil {
		return nil, err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	unsettled, err := engine.UnsettledCommands()
	if err != nil {
		return nil, err
	}
	host := memberHostName(s, s.State.HostID)
	var busy []string
	seen := map[string]bool{check.OperationID: true}
	for _, task := range append(tasks, unsettled...) {
		if !seen[task.Command.OperationID] && commandUsesStorage(ctx, s, task.Command, []string{check.ID}, true) {
			seen[task.Command.OperationID] = true
			busy = append(busy, storageTask(engine, task)+" on "+host)
		}
	}
	if check.TasksOnly {
		return busy, nil
	}
	users, err := engine.StorageDependencies(check.ID)
	if err != nil {
		return nil, err
	}
	if len(users) != 0 {
		busy = append(busy, host+" still uses it for "+vmIDPattern.ReplaceAllStringFunc(strings.Join(users, ", "), func(id string) string { return vmName(engine, id) }))
	}
	return busy, nil
}

var vmIDPattern = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// vmName is a VM's name on this host, or its ID when this host does not know it.
func vmName(engine *vmhost.ManagedEngine, id string) string {
	if spec, err := engine.VMDefinition(id); err == nil && spec.Name != "" {
		return spec.Name
	}
	return id
}

// storageTask names an unfinished task in a refusal.
func storageTask(engine *vmhost.ManagedEngine, task vmhost.UnsettledCommand) string {
	cmd := task.Command
	subject, doing := "", "has an unfinished task"
	switch {
	case cmd.Restore != nil:
		subject, doing = "VM "+cmd.Restore.NewVMName, "is still being restored"
	case cmd.RestoreReplace != nil:
		subject, doing = "VM "+vmName(engine, cmd.RestoreReplace.OriginalVMID), "is still being restored"
	case cmd.Kind == "snapshot-clone" && cmd.VM != nil:
		subject, doing = "VM "+cmd.VM.Name, "is still being cloned"
	case backupCommand(cmd.Kind) && cmd.VM != nil:
		subject, doing = "VM "+cmd.VM.Name, "is still being backed up"
	case cmd.VM != nil:
		subject = "VM " + cmp.Or(cmd.VM.Name, vmName(engine, cmd.VM.ID))
	case cmd.DiskDetach != nil:
		subject = "VM " + vmName(engine, cmd.DiskDetach.VMID)
	case cmd.DiskAttach != nil:
		subject = "VM " + vmName(engine, cmd.DiskAttach.VMID)
	case cmd.VMMedia != nil:
		subject = "VM " + vmName(engine, cmd.VMMedia.VMID)
	case cmd.Media != nil:
		subject = "ISO " + cmd.Media.Name
	}
	switch {
	case task.Status == "needs_attention" && subject != "":
		return "a task on " + subject + " needs attention"
	case task.Status == "needs_attention":
		return "a task needs attention"
	case subject != "":
		return subject + " " + doing
	}
	return "a task is still running"
}

// checkStorageRemoval asks this host, and every other host that is not ejected, to block new work
// on storage or backup repository id and to name the work they have on it. While any host has work
// there, or cannot say, it lifts the blocks and refuses with every reason. Otherwise it returns the
// call that lifts them for a removal that does not go ahead. A host confirmed powered off refuses
// it without being asked: it would come back to storage gone from under its VMs.
func checkStorageRemoval(ctx context.Context, s *Store, check storageRemovalCheck) (func(), error) {
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	what := "This cannot be removed yet"
	if check.TasksOnly {
		what = "This cannot be changed yet"
	}
	poweredOff := clusterHostsPoweredOff(s)
	var hosts []protocol.ClusterMember
	var off []string
	for _, member := range membership.Members {
		if _, isOff := poweredOff[member.HostID]; isOff && member.Status != "ejected" {
			off = append(off, cmp.Or(member.Hostname, member.HostID))
		} else if member.HostID != s.State.HostID && member.Status != "ejected" {
			hosts = append(hosts, member)
		}
	}
	if len(off) != 0 {
		var b strings.Builder
		b.WriteString(what + ".")
		for _, host := range off {
			fmt.Fprintf(&b, " Host %s is powered off. Start it or eject it, then try again.", host)
		}
		return nil, errors.New(b.String())
	}
	return checkStorageWork(ctx, s, check, hosts, what)
}

// checkStorageWork is checkStorageRemoval over this host and the given ones; what starts the refusal.
func checkStorageWork(ctx context.Context, s *Store, check storageRemovalCheck, hosts []protocol.ClusterMember, what string) (func(), error) {
	busy := make([][]string, len(hosts))
	failures := make([]error, len(hosts))
	var wg sync.WaitGroup
	for i, member := range hosts {
		wg.Go(func() { busy[i], failures[i] = askStorageRemoval(ctx, s, member, check) })
	}
	work, err := storageRemovalBusy(ctx, s, check)
	wg.Wait()
	var silent, unchecked []string
	if err != nil {
		log.Printf("storage removal check of %s on this host failed: %v", check.ID, err)
		unchecked = append(unchecked, memberHostName(s, s.State.HostID))
	}
	for i, member := range hosts {
		host := cmp.Or(member.Hostname, member.HostID)
		if failures[i] != nil {
			log.Printf("storage removal check of %s on host %s failed: %v", check.ID, host, failures[i])
		}
		if errors.Is(failures[i], errStorageCheckUnavailable) {
			unchecked = append(unchecked, host)
		} else if failures[i] != nil {
			silent = append(silent, host)
		}
		work = append(work, busy[i]...)
	}
	release := func() {
		unblockStorageRemoval(s, check.ID, check.OperationID)
		liftStorageBlocks(ctx, s, hosts, check)
	}
	if len(work) == 0 && len(silent) == 0 && len(unchecked) == 0 {
		return release, nil
	}
	release()
	return nil, storageWorkRefusal(what, work, silent, unchecked)
}

// liftStorageBlocks asks the hosts to lift one check's block without waiting for them: a host that
// does not answer keeps its block until it lapses.
func liftStorageBlocks(ctx context.Context, s *Store, hosts []protocol.ClusterMember, check storageRemovalCheck) {
	check.Release = true
	ask := askStorageRemoval
	for _, member := range hosts {
		go func() { _, _ = ask(context.WithoutCancel(ctx), s, member, check) }()
	}
}

// storageWorkRefusal is the plain refusal: what cannot happen, the work in the way, and each host
// that did not say what it has.
func storageWorkRefusal(what string, work, silent, unchecked []string) error {
	var b strings.Builder
	b.WriteString(what)
	if len(work) != 0 {
		b.WriteString(": " + strings.Join(work, "; ") + ". Try again when that is done.")
	} else {
		b.WriteString(".")
	}
	for _, host := range silent {
		fmt.Fprintf(&b, " Host %s is not answering. Start host %s or eject it, then try again.", host, host)
	}
	for _, host := range unchecked {
		fmt.Fprintf(&b, " Host %s could not check its tasks. Try again in a minute.", host)
	}
	return errors.New(b.String())
}

// storageEjectRefusal refuses to eject a host that still has unfinished tasks on storage the
// cluster shares, which the host is about to lose. A host that does not answer is left to the
// eject's other checks. The host's blocks, under the transfer's operation ID, stay while the eject
// goes ahead; liftEjectStorageBlocks lifts them if it does not.
func storageEjectRefusal(s *Store, target protocol.ClusterMember, operation string) error {
	ids, err := sharedStorageIDs(s)
	if err != nil {
		return err
	}
	busy := make([][]string, len(ids))
	failures := make([]error, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			busy[i], failures[i] = askStorageRemoval(context.Background(), s, target, storageRemovalCheck{ID: id, OperationID: operation, TasksOnly: true})
		})
	}
	wg.Wait()
	var work []string
	unchecked := false
	for i := range ids {
		unchecked = unchecked || errors.Is(failures[i], errStorageCheckUnavailable)
		work = append(work, busy[i]...)
	}
	if len(work) == 0 && !unchecked {
		return nil
	}
	liftEjectStorageBlocks(s, target, operation)
	host := cmp.Or(target.Hostname, target.HostID)
	var hosts []string
	if unchecked {
		hosts = []string{host}
	}
	slices.Sort(work)
	return storageWorkRefusal("Host "+host+" cannot be ejected yet", slices.Compact(work), nil, hosts)
}

// liftEjectStorageBlocks lifts the blocks an eject's check put on the host's shared storage.
func liftEjectStorageBlocks(s *Store, target protocol.ClusterMember, operation string) {
	ids, _ := sharedStorageIDs(s)
	for _, id := range ids {
		liftStorageBlocks(context.Background(), s, []protocol.ClusterMember{target}, storageRemovalCheck{ID: id, OperationID: operation})
	}
}

// sharedStorageIDs lists the cluster-shared storage this host has applied.
func sharedStorageIDs(s *Store) ([]string, error) {
	storage, err := clusterPeerStorageList(s)
	if err != nil {
		return nil, errors.New("cluster storage state is unavailable")
	}
	var ids []string
	for _, registration := range storage {
		if protocol.IsClusterSharedStorage(registration) {
			ids = append(ids, registration.ID)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// askStorageRemoval posts a check to one host over the cluster peer channel. Tests replace it.
var askStorageRemoval = func(ctx context.Context, s *Store, member protocol.ClusterMember, check storageRemovalCheck) ([]string, error) {
	if member.PeerOrigin == "" {
		return nil, errors.New("it has no peer address yet")
	}
	client, err := clusterTransferClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(check)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterStorageRemovalPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent && check.Release {
		return nil, nil
	}
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		err = fmt.Errorf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(message)))
		if response.StatusCode == http.StatusServiceUnavailable {
			err = fmt.Errorf("%w: %v", errStorageCheckUnavailable, err)
		}
		return nil, err
	}
	var reply storageRemovalReply
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&reply)
	return reply.Busy, err
}

// serveStorageRemovalCheck answers the cluster master's check before it removes or changes storage
// or ejects this host.
func serveStorageRemovalCheck(s *Store, w http.ResponseWriter, r *http.Request) {
	member, err := authenticateClusterMember(s, r)
	if err != nil {
		http.Error(w, "storage removal check peer rejected", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if membership, err := Membership(s); err != nil || membership.MasterHostID != member.HostID {
		http.Error(w, "only the cluster master removes storage", http.StatusForbidden)
		return
	}
	var check storageRemovalCheck
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&check) != nil || check.ID == "" || len(check.ID) > 128 || check.OperationID == "" || len(check.OperationID) > 256 {
		http.Error(w, "invalid storage removal check", http.StatusBadRequest)
		return
	}
	if check.Release {
		unblockStorageRemoval(s, check.ID, check.OperationID)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	busy, err := storageRemovalBusy(r.Context(), s, check)
	if err != nil {
		http.Error(w, "this host could not check its work on the storage: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(storageRemovalReply{Busy: busy})
}

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	defaultCoreSocket = "/run/nex/core-local.sock"
	offerPrefix       = "nex-offer:"
)

const clusterCheatSheet = `nex cluster                 show this host's cluster
nex cluster add HOST_ID     (on the master) print the offer that lets a host join
nex cluster join [OFFER]    (on the new host) join; paste the offer when asked
nex cluster eject HOST      (on the master) remove a host from the cluster
nex cluster master HOST     (on the master) make another member the master
nex cluster promote         (on a survivor) take over when the master is lost`

// clusterAPI is Nex Core's host-local cluster API, spoken over the root-only socket. The CLI queues the
// same Core commands a Controller would; Core executes and keeps every result.
type clusterAPI interface {
	Status(context.Context) (json.RawMessage, error)
	Preflight(context.Context) (json.RawMessage, error)
	Submit(ctx context.Context, path string, body any) (clusterOperation, error)
	Operation(context.Context, string) (clusterOperation, error)
	Invite(ctx context.Context, memberHostID, masterURL string) (clusterOffer, error)
}

type clusterOperation struct {
	OperationID string `json:"operation_id"`
	Kind        string `json:"kind,omitempty"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

type clusterOffer struct {
	MasterURL    string    `json:"master_url"`
	ClusterCAPEM string    `json:"cluster_ca_pem"`
	Invitation   string    `json:"invitation"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type clusterProgress struct {
	Action string `json:"action"`
	Stage  string `json:"stage"`
	Status string `json:"status"`
}

type clusterMember struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
}

type clusterStatus struct {
	HostID       string           `json:"host_id"`
	ClusterID    string           `json:"cluster_id"`
	ClusterName  string           `json:"cluster_name"`
	MasterHostID string           `json:"master_host_id"`
	Members      []clusterMember  `json:"members"`
	Transfer     *clusterProgress `json:"transfer"`
	Promotion    *clusterProgress `json:"promotion"`
}

type clusterVerdict struct {
	ReadyToFence bool     `json:"ready_to_fence"`
	FenceHostIDs []string `json:"fence_host_ids"`
	Blocking     []string `json:"blocking"`
}

// name is the hostname the operator knows a host by, or its ID when it reported none.
func (s clusterStatus) name(id string) string {
	for _, m := range s.Members {
		if m.HostID == id && m.Hostname != "" {
			return m.Hostname
		}
	}
	return id
}

// find resolves a hostname or host ID to a member.
func (s clusterStatus) find(arg string) (clusterMember, error) {
	var found []clusterMember
	for _, m := range s.Members {
		if m.HostID == arg || m.Hostname == arg {
			found = append(found, m)
		}
	}
	switch len(found) {
	case 0:
		return clusterMember{}, fmt.Errorf("nex: no cluster member named %q; run nex cluster to list the members", arg)
	case 1:
		return found[0], nil
	}
	return clusterMember{}, fmt.Errorf("nex: more than one member matches %q; use its host ID", arg)
}

func writeStatus(w io.Writer, s clusterStatus) {
	if s.ClusterID == "" {
		fmt.Fprintf(w, "This host is not in a cluster.\nHost ID: %s\nTo add it, run on the cluster master: nex cluster add %s\n", s.HostID, s.HostID)
		return
	}
	fmt.Fprintf(w, "Host:    %s (host ID %s)\nCluster:    %s\nMaster:  %s\nMembers:\n", s.name(s.HostID), s.HostID, s.ClusterName, s.name(s.MasterHostID))
	for _, m := range s.Members {
		var marks []string
		if m.HostID == s.HostID {
			marks = append(marks, "this host")
		}
		if m.HostID == s.MasterHostID {
			marks = append(marks, "master")
		}
		line := fmt.Sprintf("  %s  %s", s.name(m.HostID), m.Status)
		if len(marks) > 0 {
			line += "  (" + strings.Join(marks, ", ") + ")"
		}
		fmt.Fprintln(w, line)
	}
	if p := s.Promotion; p != nil && p.Status != "" && p.Status != "succeeded" {
		fmt.Fprintf(w, "Promotion: %s (%s)\n", p.Status, p.Stage)
	}
	if p := s.Transfer; p != nil && p.Status != "" && p.Status != "succeeded" {
		fmt.Fprintf(w, "Transfer (%s): %s (%s)\n", p.Action, p.Status, p.Stage)
	}
}

type clusterCmd struct {
	api   clusterAPI
	in    *bufio.Reader
	out   io.Writer
	err   io.Writer
	tty   bool
	every time.Duration
}

// clusterMain runs `nex cluster ...` and returns the exit code.
func clusterMain(ctx context.Context, api clusterAPI, args []string, in io.Reader, out, errOut io.Writer, tty bool) int {
	c := &clusterCmd{api: api, in: bufio.NewReader(in), out: out, err: errOut, tty: tty, every: time.Second}
	verb, rest := "status", args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, rest = args[0], args[1:]
	}
	if verb == "help" || (len(args) > 0 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help")) {
		fmt.Fprintln(out, clusterCheatSheet)
		return 0
	}
	run := map[string]func(context.Context, []string) error{
		"status": c.status, "add": c.add, "join": c.join, "eject": c.eject, "master": c.master, "promote": c.promote,
	}[verb]
	if run == nil {
		fmt.Fprintf(errOut, "nex: unknown cluster command %q\n%s\n", verb, clusterCheatSheet)
		return 1
	}
	if err := run(ctx, rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

func (c *clusterCmd) flags(verb string) *flag.FlagSet {
	fs := flag.NewFlagSet("cluster "+verb, flag.ContinueOnError)
	fs.SetOutput(c.err)
	return fs
}

// parse accepts flags before and after positional arguments, so the printed Retry line can
// put them in any order.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func (c *clusterCmd) writeJSON(raw json.RawMessage) {
	var b bytes.Buffer
	if json.Indent(&b, raw, "", " ") != nil {
		b.Reset()
		b.Write(raw)
	}
	fmt.Fprintln(c.out, b.String())
}

func (c *clusterCmd) fetchStatus(ctx context.Context) (clusterStatus, json.RawMessage, error) {
	raw, err := c.api.Status(ctx)
	var s clusterStatus
	if err == nil {
		err = json.Unmarshal(raw, &s)
	}
	return s, raw, err
}

func (c *clusterCmd) status(ctx context.Context, args []string) error {
	fs := c.flags("status")
	asJSON := fs.Bool("json", false, "print the raw JSON")
	pos, err := parse(fs, args)
	if err != nil || len(pos) > 0 {
		return orUsage(err, "nex cluster [-json]")
	}
	s, raw, err := c.fetchStatus(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		c.writeJSON(raw)
	} else {
		writeStatus(c.out, s)
	}
	return nil
}

// typed asks the operator to type want exactly; anything else, including an unfinished line, is refusal.
func (c *clusterCmd) typed(prompt, want string) error {
	fmt.Fprint(c.err, prompt)
	line, err := c.in.ReadString('\n')
	if errors.Is(err, io.EOF) {
		fmt.Fprintln(c.err)
	} else if err != nil {
		return fmt.Errorf("read confirmation: %w", err)
	}
	if err != nil || strings.TrimSpace(line) != want {
		return errors.New("nex: what you typed did not match; nothing was changed")
	}
	return nil
}

// confirmation returns the typed or flagged confirmation after checking it equals want.
func (c *clusterCmd) confirmation(fs *flag.FlagSet, given string, prompt, want string) error {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == "confirm" })
	switch {
	case set:
		if given != want {
			return fmt.Errorf("nex: -confirm must be %q; nothing was changed", want)
		}
		return nil
	case c.tty:
		if err := c.typed(prompt, want); err != nil {
			return err
		}
		return fs.Set("confirm", want)
	}
	return fmt.Errorf("nex: no terminal to ask on; pass -confirm %s", shellArg(want))
}

// finish waits for the journalled operation and reports its outcome in one sentence.
func (c *clusterCmd) finish(ctx context.Context, op clusterOperation, wait time.Duration, asJSON bool, done string) error {
	deadline := time.Now().Add(wait)
	for op.Status == "pending" || op.Status == "queued" || op.Status == "running" || op.Status == "needs_attention" {
		if !time.Now().Before(deadline) {
			msg := "nex: not failed: still finishing on Nex Core, which continues without this command. Check with: nex cluster"
			if op.Error != "" {
				msg += " (" + op.Error + ")"
			}
			return errors.New(msg)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.every):
		}
		next, err := c.api.Operation(ctx, op.OperationID)
		if err != nil {
			return err
		}
		op = next
	}
	if asJSON {
		b, _ := json.Marshal(op)
		c.writeJSON(b)
	}
	if op.Status != "succeeded" {
		return fmt.Errorf("%s: %s", op.Status, op.Error)
	}
	if !asJSON {
		fmt.Fprintln(c.out, done)
	}
	return nil
}

// submit prints the Request ID/Retry lines, then queues the command and follows it.
func (c *clusterCmd) submit(ctx context.Context, fs *flag.FlagSet, id *string, command, route string, body func(id string) any, wait time.Duration, asJSON bool, done string) error {
	if err := prepareRequestID(id, c.err, command, retryArgs(fs)); err != nil {
		return err
	}
	op, err := c.api.Submit(ctx, route, body(*id))
	if err != nil {
		return err
	}
	return c.finish(ctx, op, wait, asJSON, done)
}

func (c *clusterCmd) eject(ctx context.Context, args []string) error {
	fs := c.flags("eject")
	asJSON := fs.Bool("json", false, "print the operation as JSON")
	id := fs.String("request-id", "", "operation ID; generated and printed when omitted")
	confirm := fs.String("confirm", "", "the member's hostname, for scripts")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the result")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return orUsage(err, "nex cluster eject HOST [-confirm HOSTNAME]")
	}
	s, _, err := c.fetchStatus(ctx)
	if err != nil {
		return err
	}
	m, err := s.find(pos[0])
	if err != nil {
		return err
	}
	want := m.Hostname
	if want == "" {
		want = m.HostID
	}
	prompt := fmt.Sprintf("Type the hostname (%s) to remove %s from cluster %s: ", want, want, s.ClusterName)
	if err := c.confirmation(fs, *confirm, prompt, want); err != nil {
		return err
	}
	return c.submit(ctx, fs, id, "cluster eject "+shellArg(pos[0]), "/api/local/v1/cluster/members/"+url.PathEscape(m.HostID)+"/eject",
		func(id string) any {
			return map[string]string{"request_id": id, "confirmation": *confirm}
		}, *wait, *asJSON, want+" was removed from the cluster.")
}

func (c *clusterCmd) master(ctx context.Context, args []string) error {
	fs := c.flags("master")
	asJSON := fs.Bool("json", false, "print the operation as JSON")
	id := fs.String("request-id", "", "operation ID; generated and printed when omitted")
	confirm := fs.String("confirm", "", "the cluster name, for scripts")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the result")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return orUsage(err, "nex cluster master HOST [-confirm CLUSTERNAME]")
	}
	s, _, err := c.fetchStatus(ctx)
	if err != nil {
		return err
	}
	m, err := s.find(pos[0])
	if err != nil {
		return err
	}
	name := s.name(m.HostID)
	prompt := fmt.Sprintf("Type the cluster name (%s) to make %s the cluster master: ", s.ClusterName, name)
	if err := c.confirmation(fs, *confirm, prompt, s.ClusterName); err != nil {
		return err
	}
	return c.submit(ctx, fs, id, "cluster master "+shellArg(pos[0]), "/api/local/v1/cluster/master",
		func(id string) any {
			return map[string]string{"request_id": id, "host_id": m.HostID, "confirmation": *confirm}
		}, *wait, *asJSON, name+" is now the cluster master.")
}

func (c *clusterCmd) promote(ctx context.Context, args []string) error {
	fs := c.flags("promote")
	asJSON := fs.Bool("json", false, "print the operation as JSON")
	id := fs.String("request-id", "", "operation ID; generated and printed when omitted")
	confirm := fs.String("confirm", "", "the cluster name, for scripts")
	fence := fs.String("fence-host-ids", "", "comma-separated host IDs confirmed powered off, for scripts")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the result")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 0 {
		return orUsage(err, "nex cluster promote [-confirm CLUSTERNAME -fence-host-ids a,b]")
	}
	s, _, err := c.fetchStatus(ctx)
	if err != nil {
		return err
	}
	given := fenceList(*fence)
	// A retry repeats the confirmed command, so the verdict is not asked for again.
	retry := *id != "" && *confirm != "" && len(given) > 0
	if !retry {
		raw, err := c.api.Preflight(ctx)
		if err != nil {
			return err
		}
		var v clusterVerdict
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		if !v.ReadyToFence || len(v.FenceHostIDs) == 0 {
			c.writeJSON(raw)
			return fmt.Errorf("nex: this host cannot be promoted yet: %s", strings.Join(v.Blocking, "; "))
		}
		fenced := fenceList(strings.Join(v.FenceHostIDs, ","))
		set := false
		fs.Visit(func(f *flag.Flag) { set = set || f.Name == "confirm" })
		switch {
		case set:
			if strings.Join(given, ",") != strings.Join(fenced, ",") {
				return fmt.Errorf("nex: -fence-host-ids must be exactly %s; nothing was changed", strings.Join(fenced, ","))
			}
		case c.tty:
			fmt.Fprintln(c.err, "Make sure these hosts are powered off and stay off:")
			for _, h := range fenced {
				fmt.Fprintf(c.err, "  %s\n", s.name(h))
			}
			if err := fs.Set("fence-host-ids", strings.Join(fenced, ",")); err != nil {
				return err
			}
		default:
			return fmt.Errorf("nex: no terminal to ask on; pass -confirm %s -fence-host-ids %s", shellArg(s.ClusterName), strings.Join(fenced, ","))
		}
		given = fenced
	}
	self := s.name(s.HostID)
	prompt := fmt.Sprintf("Type the cluster name (%s) to promote %s: ", s.ClusterName, self)
	if err := c.confirmation(fs, *confirm, prompt, s.ClusterName); err != nil {
		return err
	}
	return c.submit(ctx, fs, id, "cluster promote", "/api/local/v1/cluster/promote",
		func(id string) any {
			return map[string]any{"request_id": id, "confirmation": *confirm, "fence_host_ids": given}
		}, *wait, *asJSON, self+" is now the cluster master. Eject hosts you want to move with: nex cluster eject HOST")
}

// fenceList splits, sorts and dedupes a comma-separated host ID list.
func fenceList(list string) []string {
	var ids []string
	for _, id := range strings.Split(list, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	out := ids[:0]
	for i, id := range ids {
		if i == 0 || id != ids[i-1] {
			out = append(out, id)
		}
	}
	return out
}

func orUsage(err error, usage string) error {
	if err != nil {
		return err
	}
	return errors.New("usage: " + usage)
}

func (c *clusterCmd) add(ctx context.Context, args []string) error {
	fs := c.flags("add")
	asJSON := fs.Bool("json", false, "print the offer as JSON")
	masterURL := fs.String("master-url", "", "address the joining host uses to reach this master")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		return orUsage(err, "nex cluster add HOST_ID [-master-url URL]")
	}
	offer, err := c.api.Invite(ctx, pos[0], *masterURL)
	if err != nil {
		return err
	}
	// The offer holds a one-time invitation: it goes to stdout only.
	if *asJSON {
		b, _ := json.Marshal(offer)
		c.writeJSON(b)
		return nil
	}
	minutes := int(time.Until(offer.ExpiresAt).Minutes()) + 1
	if minutes < 1 {
		minutes = 1
	}
	fmt.Fprintf(c.err, "Run nex cluster join on the joining host within %d minutes and paste this offer when asked:\n", minutes)
	b, _ := json.Marshal(offer)
	fmt.Fprintf(c.out, "%s%s\n", offerPrefix, base64.RawURLEncoding.EncodeToString(b))
	return nil
}

// decodeOffer reads an offer from a `nex-offer:` token or the whole line `nex cluster add` printed.
func decodeOffer(text string) (clusterOffer, error) {
	fields := strings.Fields(text)
	var offer clusterOffer
	if len(fields) == 0 {
		return offer, errors.New("nex: no offer given; run nex cluster add HOST_ID on the master and paste its output")
	}
	token := strings.TrimSuffix(strings.TrimPrefix(fields[len(fields)-1], offerPrefix), "=")
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err == nil {
		err = json.Unmarshal(b, &offer)
	}
	if err != nil || offer.Invitation == "" {
		return clusterOffer{}, errors.New("nex: the offer is not valid; copy the whole line printed by nex cluster add")
	}
	return offer, nil
}

func (c *clusterCmd) join(ctx context.Context, args []string) error {
	fs := c.flags("join")
	asJSON := fs.Bool("json", false, "print the operation as JSON")
	id := fs.String("request-id", "", "operation ID; generated and printed when omitted")
	peerOrigin := fs.String("peer-origin", "", "address other members use to reach this host")
	wait := fs.Duration("wait", 5*time.Minute, "how long to wait for the result")
	pos, err := parse(fs, args)
	if err != nil || len(pos) > 1 {
		return orUsage(err, "nex cluster join [OFFER|-]")
	}
	text := ""
	switch {
	case len(pos) == 1 && pos[0] != "-":
		text = pos[0]
	case c.tty:
		fmt.Fprint(c.err, "Paste the offer printed by nex cluster add, then press Enter: ")
		line, err := bufio.NewReader(c.in).ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		text = line
	default:
		b, err := io.ReadAll(c.in)
		if err != nil {
			return err
		}
		text = string(b)
	}
	offer, err := decodeOffer(text)
	if err != nil {
		return err
	}
	// The offer is a secret: the Retry line names a placeholder instead of printing it.
	if err := prepareRequestID(id, c.err, "cluster join", append(retryArgs(fs), "OFFER")); err != nil {
		return err
	}
	body := map[string]string{"request_id": *id, "master_url": offer.MasterURL, "cluster_ca_pem": offer.ClusterCAPEM, "invitation": offer.Invitation}
	if *peerOrigin != "" {
		body["peer_origin"] = *peerOrigin
	}
	op, err := c.api.Submit(ctx, "/api/local/v1/cluster/join-invitation", body)
	if err != nil {
		return err
	}
	return c.finish(ctx, op, *wait, *asJSON, "This host joined the cluster. Run nex cluster to see its members.")
}

// clusterClient speaks plain HTTP to nex-core-local over its root-only unix socket.
type clusterClient struct {
	http   *http.Client
	socket string
}

func newClusterClient() *clusterClient {
	socket := os.Getenv("NEX_CORE_SOCKET")
	if socket == "" {
		socket = defaultCoreSocket
	}
	return &clusterClient{socket: socket, http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

func (p *clusterClient) do(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://nex-core"+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("nex: cannot reach Nex Core at %s (run as root on a Nex Core host): %w", p.socket, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = resp.Status
		}
		return errors.New(e.Error)
	}
	return json.Unmarshal(data, out)
}

func (p *clusterClient) Status(ctx context.Context) (json.RawMessage, error) {
	var raw json.RawMessage
	return raw, p.do(ctx, "GET", "/api/local/v1/cluster", nil, &raw)
}

func (p *clusterClient) Preflight(ctx context.Context) (json.RawMessage, error) {
	var raw json.RawMessage
	return raw, p.do(ctx, "POST", "/api/local/v1/cluster/promotion-preflight", struct{}{}, &raw)
}

func (p *clusterClient) Submit(ctx context.Context, path string, body any) (clusterOperation, error) {
	var op clusterOperation
	return op, p.do(ctx, "POST", path, body, &op)
}

func (p *clusterClient) Operation(ctx context.Context, id string) (clusterOperation, error) {
	var op clusterOperation
	return op, p.do(ctx, "GET", "/api/local/v1/cluster/operations/"+url.PathEscape(id), nil, &op)
}

func (p *clusterClient) Invite(ctx context.Context, memberHostID, masterURL string) (clusterOffer, error) {
	var offer clusterOffer
	body := map[string]string{"member_host_id": memberHostID}
	if masterURL != "" {
		body["master_url"] = masterURL
	}
	return offer, p.do(ctx, "POST", "/api/local/v1/cluster/invitations", body, &offer)
}

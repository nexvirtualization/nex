// SPDX-License-Identifier: AGPL-3.0-only

// nex drives the host image update engine also served by nex-core-local.
// check and status print JSON; update stages first and asks before rebooting.
// Explicit -activate stage_only|reboot selects noninteractive automation.
// Engine refusals and unsuccessful operations exit non-zero with the refusal code.
//
//	nex check
//	nex status
//	nex update [-sequence N] [-request-id ID]
//	nex update -activate stage_only|reboot [-running-vms refuse|shutdown] [-request-id ID]
//	nex settings -channel NAME [-base-url URL]
//	nex media
//	nex import -media ID [-channel NAME] [-sequence N] [-activate stage_only|reboot] [-request-id ID]
//	nex fetch -component ID [-media ID] [-channel NAME] [-request-id ID]
//	nex activate|rollback|cancel [-request-id ID]
//	nex state-guard
//	nex cluster [add HOST_ID|join OFFER|eject HOST|master HOST|promote] [-json]
//	nex console [-tty1]
//
// state-guard is nex-state-guard.service: it fails when the host's retained state needs a newer
// state_format than this image reads, which keeps libvirtd and nex-core-local from starting over it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/nexupdate/cmd/nex/console"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(1)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		usage(os.Stdout)
		return
	}
	if cmd == "state-guard" {
		stateGuard()
		return
	}
	if cmd == "console" {
		os.Exit(console.Main(args))
	}
	if cmd == "cluster" {
		info, err := os.Stdin.Stat()
		os.Exit(clusterMain(context.Background(), newClusterClient(), args, os.Stdin, os.Stdout, os.Stderr, err == nil && info.Mode()&os.ModeCharDevice != 0))
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fs.Usage = func() {
		usage(fs.Output())
		fs.PrintDefaults()
	}
	requestID := fs.String("request-id", "", "operation ID; generated and printed when omitted; repeat it with identical options to retry")
	sequence := fs.Int("sequence", 0, "update/import release sequence; activate: require this staged sequence")
	activate := fs.String("activate", "stage_only", "update: omit to ask after staging; stage_only or reboot for automation (import defaults to stage_only)")
	vms := fs.String("running-vms", "refuse", "refuse or shutdown; shutdown explicitly accepts graceful VM shutdown and downtime")
	wait := fs.Duration("wait", 20*time.Minute, "update, import or fetch: how long to wait for staging to finish")
	media := fs.String("media", "", "import and fetch: media id (inbox, inbox/NAME or label)")
	channel := fs.String("channel", "", "settings, import and fetch: channel name")
	baseURL := fs.String("base-url", "", "settings: update server URL (leave out to keep the current one; an empty value clears it, so the server the image ships with, else the built-in one, is used)")
	component := fs.String("component", "", "fetch: on_demand component id, or a layer of the running release")
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		fail("unexpected arguments: " + fmt.Sprint(fs.Args()))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg := nexupdate.HostConfig()
	cfg.Platform = nexupdate.HostPlatform()
	cfg.Reboot = nexupdate.SystemReboot
	cfg.RebootDelay = time.Second
	e := nexupdate.NewEngine(cfg)
	defer e.Close()
	ctx := context.Background()

	switch cmd {
	case "status":
		print(e.Status(ctx))
	case "check":
		print(e.Check(ctx))
	case "update", "import", "fetch":
		if cmd == "update" && !set["activate"] {
			info, err := os.Stdin.Stat()
			interactive := err == nil && info.Mode()&os.ModeCharDevice != 0
			rebooting, err := interactiveUpdate(ctx, e, nexupdate.ApplyRequest{
				RequestID: *requestID, Sequence: *sequence, Activate: "stage_only", RunningVMs: *vms,
			}, *wait, os.Stdin, os.Stderr, interactive)
			if err != nil {
				refused(err)
			}
			if rebooting {
				time.Sleep(30 * time.Second)
			}
			print(e.Status(ctx))
			break
		}
		if err := prepareRequestID(requestID, os.Stderr, cmd, retryArgs(fs)); err != nil {
			refused(err)
		}
		var op nexupdate.Operation
		var err error
		switch cmd {
		case "update":
			op, _, err = e.Apply(ctx, nexupdate.ApplyRequest{RequestID: *requestID, Sequence: *sequence, Activate: *activate, RunningVMs: *vms})
		case "import":
			op, _, err = e.Import(ctx, nexupdate.ImportRequest{RequestID: *requestID, Media: *media, Channel: *channel, Sequence: *sequence, Activate: *activate, RunningVMs: *vms})
		default:
			op, _, err = e.FetchComponent(ctx, *component, nexupdate.FetchRequest{RequestID: *requestID, Media: *media, Channel: *channel})
		}
		if err != nil {
			refused(err)
		}
		_, err = waitForOperation(ctx, e, op, *wait)
		if err == nil && cmd != "fetch" && *activate == "reboot" {
			// The engine reboots a moment after arming; keep the process alive until it does.
			time.Sleep(30 * time.Second)
		}
		print(e.Status(ctx))
		if err != nil {
			refused(err)
		}
	case "settings":
		s := nexupdate.Settings{Channel: *channel, BaseURL: *baseURL}
		if !set["base-url"] {
			// Switching the channel must not drop the update server; `-base-url ""` clears it on purpose.
			s.BaseURL, _ = nexupdate.ImageSettings()
		}
		print(e.UpdateSettings(ctx, s))
	case "media":
		print(e.Media(ctx))
	case "activate", "rollback", "cancel":
		if err := prepareRequestID(requestID, os.Stderr, cmd, retryArgs(fs)); err != nil {
			refused(err)
		}
		call := map[string]func(context.Context, nexupdate.ActionRequest) (nexupdate.Operation, bool, error){
			"activate": e.Activate, "rollback": e.Rollback, "cancel": e.Cancel}[cmd]
		if _, _, err := call(ctx, nexupdate.ActionRequest{RequestID: *requestID, RunningVMs: *vms, ExpectedSequence: *sequence}); err != nil {
			refused(err)
		}
		if cmd != "cancel" {
			time.Sleep(30 * time.Second)
		}
		print(e.Status(ctx))
	default:
		fail("unknown command " + cmd)
	}
}

// stateGuard exits 1 when the host keeps state in the layout before StorageLayoutStateFormat, or
// when RequiredStateFormat exceeds the format this image reads, which os-release records as
// NEX_STATE_FORMAT. An os-release without the key reads nothing and passes the format check.
func stateGuard() {
	if nexupdate.HasPreLayoutState("/") {
		fail("nex-state-guard: this host's state comes from an earlier Nex Core layout (/var/lib/nex-core-agent) that this image does not read; the host boots back into its previous image and must be reinstalled to run this version")
	}
	var supported int
	if _, err := fmt.Sscan(nexupdate.OSReleaseValue("NEX_STATE_FORMAT"), &supported); err != nil {
		return
	}
	if required := nexupdate.RequiredStateFormat("/"); required > supported {
		fail(fmt.Sprintf("nex-state-guard: the retained state needs state_format %d but this image reads %d; boot the previous image", required, supported))
	}
}

// outcome says why an operation the shell waited for did not succeed: it is still running when -wait ran
// out (the engine stops with this process; repeating the request ID resumes it), it was abandoned, or it
// failed with a code. An empty result is success.
func outcome(op nexupdate.Operation, stillRunning bool) string {
	switch {
	case stillRunning:
		return "nex: the operation is still running after -wait; repeat the request ID to resume it"
	case op.Error != nil:
		return op.Error.Code + ": " + op.Error.Message
	case op.Phase == "cancelled":
		return "nex: the operation was cancelled"
	case op.FinishedAt == nil:
		return "nex: the operation stopped before it finished; repeat the request ID to resume it"
	}
	return ""
}

func print(v any, err error) {
	if err != nil {
		refused(err)
	}
	b, _ := json.MarshalIndent(v, "", " ")
	fmt.Println(string(b))
}

func refused(err error) {
	var re *nexupdate.Error
	if errors.As(err, &re) {
		fail(re.Code + ": " + re.Message)
	}
	fail(err.Error())
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

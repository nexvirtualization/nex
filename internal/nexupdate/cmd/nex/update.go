// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
)

func usage(w io.Writer) {
	fmt.Fprintln(w, `Usage: nex check|update|status

  check    Check the configured release channel (JSON).
  update   Download and stage the update, then ask before rebooting (default: no).
           Running VMs require separate consent to graceful shutdown and downtime.
           Without terminal input, the update is left staged without rebooting.
  status   Show host update state and operations (JSON).

Automation: nex update -activate stage_only|reboot [-running-vms refuse|shutdown]
            [-sequence N] [-request-id ID] [-wait 20m]
Request IDs are generated when omitted and printed before execution with a retry command.
Repeat the same request ID and options to resume or replay an operation safely.

Advanced commands:
  settings -channel NAME [-base-url URL]   Configure the release source.
  media                                   List offline update media.
  import -media ID                         Stage an offline release.
  fetch -component ID [-media ID]          Fetch an optional component.
  activate                                Reboot into the staged release.
  rollback                                Reboot into the previous release.
  cancel                                  Cancel the current operation.
  state-guard                             Internal retained-state compatibility gate.

Cluster commands (as root; no Nex Controller needed):
  nex cluster                 show this host's cluster
  nex cluster add HOST_ID     (on the master) print the offer that lets a host join
  nex cluster join [OFFER]    (on the new host) join; paste the offer when asked
  nex cluster eject HOST      (on the master) remove a host from the cluster
  nex cluster master HOST     (on the master) make another member the master
  nex cluster promote         (on a survivor) take over when the master is lost

Host console (as root; no Nex Controller needed):
  nex console              full-screen menu for this host (-tty1 on the host's own screen)

activate and rollback explicitly request a reboot; -running-vms shutdown explicitly
accepts graceful VM shutdown and downtime. Their default is to refuse running VMs.
Use nex COMMAND -help for options. No update is installed by check or status.`)
}

// updateEngine is the existing Core engine, not a second store or update implementation.
type updateEngine interface {
	Apply(context.Context, nexupdate.ApplyRequest) (nexupdate.Operation, bool, error)
	Activate(context.Context, nexupdate.ActionRequest) (nexupdate.Operation, bool, error)
	Status(context.Context) (nexupdate.ImageStatus, error)
	Operation(string) (nexupdate.Operation, bool, error)
}

func retryArgs(fs *flag.FlagSet) []string {
	var args []string
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "request-id" {
			args = append(args, "-"+f.Name+"="+f.Value.String())
		}
	})
	return args
}

func prepareRequestID(id *string, out io.Writer, command string, args []string) error {
	if *id == "" {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return fmt.Errorf("generate request ID: %w", err)
		}
		*id = fmt.Sprintf("nex-%x", random)
	}
	if !nexupdate.ValidRequestID(*id) {
		return errors.New("invalid_request: request ID must be 8 to 64 letters, digits, - or _, starting with a letter or digit")
	}
	fmt.Fprintln(out, "Request ID:", *id)
	fmt.Fprint(out, "Retry: nex ", command, " -request-id ", *id)
	for _, arg := range args {
		fmt.Fprint(out, " ", shellArg(arg))
	}
	fmt.Fprintln(out)
	return nil
}

func shellArg(arg string) string {
	if arg != "" && !strings.ContainsAny(arg, " \t\r\n'\"\\$`;&|<>()*?[]{}!#~") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", "'\"'\"'") + "'"
}

func waitForOperation(ctx context.Context, e updateEngine, op nexupdate.Operation, wait time.Duration) (nexupdate.ImageStatus, error) {
	deadline := time.Now().Add(wait)
	var st nexupdate.ImageStatus
	for {
		var err error
		if st, err = e.Status(ctx); err != nil {
			return st, err
		}
		if !st.Running || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	final, found, err := e.Operation(op.ID)
	if err != nil {
		return st, err
	}
	if !found {
		return st, errors.New("nex: the operation is no longer recorded; inspect nex status before retrying")
	}
	if failure := outcome(final, st.Running); failure != "" {
		return st, errors.New(failure)
	}
	return st, nil
}

// interactiveUpdate never sends reboot with Apply. Only successful staging and explicit
// consent can reach Activate; a separate engine refusal guards running-VM downtime.
func interactiveUpdate(ctx context.Context, e updateEngine, req nexupdate.ApplyRequest, wait time.Duration, input io.Reader, out io.Writer, interactive bool) (bool, error) {
	st, err := e.Status(ctx)
	if err != nil {
		return false, err
	}
	if req.Sequence < 0 || (req.RunningVMs != "refuse" && req.RunningVMs != "shutdown") {
		return false, errors.New("invalid_request: sequence or running-vms has an invalid value")
	}
	// An explicit ID must reach the engine unchanged: it may name an interrupted or
	// failed request, and must not silently become a fresh activation of another stage.
	if req.RequestID != "" || !stagedRelease(st, req.Sequence) {
		req.Activate = "stage_only"
		args := []string{"-activate", "stage_only", "-sequence", fmt.Sprint(req.Sequence), "-running-vms", req.RunningVMs, "-wait", wait.String()}
		if err := prepareRequestID(&req.RequestID, out, "update", args); err != nil {
			return false, err
		}
		op, _, err := e.Apply(ctx, req)
		if err != nil {
			return false, err
		}
		if st, err = waitForOperation(ctx, e, op, wait); err != nil {
			return false, err
		}
	}
	if !stagedRelease(st, req.Sequence) {
		fmt.Fprintln(out, "No staged update is awaiting activation. See nex status.")
		return false, nil
	}
	reader := bufio.NewReader(input)
	if !interactive {
		fmt.Fprintln(out, "Update left staged; no interactive terminal. Run nex update to choose when to reboot.")
		return false, nil
	}
	var sequence int
	for _, slot := range st.Slots {
		if slot.Role == "staged" {
			sequence = slot.Sequence
			break
		}
	}
	yes, err := confirm(reader, out, fmt.Sprintf("Update sequence %d staged. Reboot into it now? [y/N] ", sequence))
	if err != nil || !yes {
		fmt.Fprintln(out, "Update left staged; no reboot requested. Run nex update when ready.")
		return false, err
	}
	activate := func(policy string) error {
		req := nexupdate.ActionRequest{RunningVMs: policy, ExpectedSequence: sequence}
		if err := prepareRequestID(&req.RequestID, out, "activate", []string{"-sequence", fmt.Sprint(sequence), "-running-vms", policy}); err != nil {
			return err
		}
		_, _, err := e.Activate(ctx, req)
		return err
	}
	err = activate("refuse")
	var refusal *nexupdate.Error
	if errors.As(err, &refusal) && refusal.Code == "running_vms" {
		yes, promptErr := confirm(reader, out, "Running VMs block reboot. Gracefully shut them down and accept their downtime? [y/N] ")
		if promptErr != nil || !yes {
			fmt.Fprintln(out, "Update left staged; running VMs were not shut down.")
			return false, promptErr
		}
		// The policy changed: never reuse an idempotency key for different inputs.
		err = activate("shutdown")
	}
	return err == nil, err
}

func stagedRelease(st nexupdate.ImageStatus, sequence int) bool {
	if st.Running || st.Phase != nexupdate.PhaseStaged {
		return false
	}
	for _, slot := range st.Slots {
		if slot.Role == "staged" && (sequence == 0 || slot.Sequence == sequence) {
			return true
		}
	}
	return false
}

func confirm(input *bufio.Reader, out io.Writer, prompt string) (bool, error) {
	fmt.Fprint(out, prompt)
	line, err := input.ReadString('\n')
	if errors.Is(err, io.EOF) {
		// An incomplete answer is not consent, even if its text happens to be "yes".
		fmt.Fprintln(out)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

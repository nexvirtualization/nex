// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// QEMU refuses to live-migrate a guest with a qemu-vdagent chardev ("The vdagent chardev
// doesn't yet support migration"), and every Nex VM has one for the console clipboard
// (consoleDevices). A live move therefore unplugs it from the running guest just before the
// migration and plugs it back wherever the guest runs afterwards; the persistent definition
// keeps it throughout, so RestoreConsoleChannel can always rebuild the live device from it.
const consoleChannelType = "qemu-vdagent"

// consoleChannelXML is the qemu-vdagent channel element of domain, or nil when it has none.
func consoleChannelXML(domain []byte) ([]byte, error) {
	var d struct {
		Devices struct {
			Channels []struct {
				Type  string `xml:"type,attr"`
				Inner []byte `xml:",innerxml"`
			} `xml:"channel"`
		} `xml:"devices"`
	}
	if err := xml.Unmarshal(domain, &d); err != nil {
		return nil, errors.New("invalid VM definition")
	}
	for _, c := range d.Devices.Channels {
		if c.Type == consoleChannelType {
			return append(append([]byte(`<channel type="`+consoleChannelType+`">`), c.Inner...), "</channel>"...), nil
		}
	}
	return nil, nil
}

// withoutConsoleChannel keeps the target definition intact except for the clipboard
// channel QEMU cannot migrate. Its persistent definition still includes that channel.
func withoutConsoleChannel(domain []byte) ([]byte, error) {
	decoder := xml.NewDecoder(bytes.NewReader(domain))
	var parents []string
	var live []byte
	var copied int64
	for {
		start := decoder.InputOffset()
		token, err := decoder.Token()
		if err == io.EOF {
			if copied == 0 {
				return domain, nil
			}
			return append(live, domain[copied:]...), nil
		}
		if err != nil {
			return nil, errors.New("invalid VM definition")
		}
		switch element := token.(type) {
		case xml.StartElement:
			if len(parents) == 2 && parents[0] == "domain" && parents[1] == "devices" && element.Name.Local == "channel" {
				remove := false
				for _, attr := range element.Attr {
					if attr.Name.Local == "type" && attr.Value == consoleChannelType {
						remove = true
					}
				}
				if remove {
					if err := decoder.Skip(); err != nil {
						return nil, errors.New("invalid VM definition")
					}
					live = append(live, domain[copied:start]...)
					copied = decoder.InputOffset()
					continue
				}
			}
			parents = append(parents, element.Name.Local)
		case xml.EndElement:
			parents = parents[:len(parents)-1]
		}
	}
}

// consoleChannelDevice applies action ("attach-device" or "detach-device") to the running
// guest only, with channel as the device.
func (e *ManagedEngine) consoleChannelDevice(ctx context.Context, action, vmID string, channel []byte) error {
	path := filepath.Join(e.stateDir, vmID+".console.xml")
	if err := atomicWrite(path, channel); err != nil {
		return err
	}
	defer os.Remove(path)
	_, err := managedVirsh(ctx, action, vmID, path, "--live")
	return err
}

// liveConsoleChannel is the running guest's qemu-vdagent channel, or nil when it has none.
func liveConsoleChannel(ctx context.Context, vmID string) ([]byte, error) {
	live, err := managedVirsh(ctx, "dumpxml", vmID)
	if err != nil {
		return nil, errors.New("cannot read the running VM's devices")
	}
	return consoleChannelXML(live)
}

// detachConsoleChannel unplugs the running guest's qemu-vdagent channel so QEMU accepts its
// live migration, and confirms libvirt no longer shows it.
func (e *ManagedEngine) detachConsoleChannel(ctx context.Context, vmID string) error {
	channel, err := liveConsoleChannel(ctx, vmID)
	if err != nil || channel == nil {
		return err
	}
	if err = e.consoleChannelDevice(ctx, "detach-device", vmID, channel); err != nil {
		return fmt.Errorf("libvirt refused to unplug the console clipboard channel before the live migration (%v)", err)
	}
	if channel, err = liveConsoleChannel(ctx, vmID); err == nil && channel != nil {
		err = errors.New("the console clipboard channel is still plugged in after its unplug; retry the move")
	}
	return err
}

// RestoreConsoleChannel plugs the qemu-vdagent channel of vmID's persistent definition back
// into the guest running here after a live move unplugged it. It does nothing when the guest
// does not run here, already has the channel, or was defined without one, so a repeated or
// resumed move step converges. A domain job (a migration still in flight) refuses it.
func (e *ManagedEngine) RestoreConsoleChannel(ctx context.Context, vmID string) error {
	state, err := MigrationDomainState(ctx, vmID)
	if err != nil || state != "running" {
		return err
	}
	info, err := managedVirsh(ctx, "domjobinfo", vmID)
	if err != nil {
		return errors.New("cannot rule out a migration in flight before restoring the console clipboard channel")
	}
	if !strings.Contains(string(info), "None") {
		return errors.New("VM " + vmID + " has an active domain job; its console clipboard channel is restored once the job ends")
	}
	persistent, err := managedVirsh(ctx, "dumpxml", vmID, "--inactive")
	if err != nil {
		return errors.New("cannot read the VM's persistent definition")
	}
	channel, err := consoleChannelXML(persistent)
	if err != nil || channel == nil {
		return err
	}
	if live, err := liveConsoleChannel(ctx, vmID); err != nil || live != nil {
		return err
	}
	if err = e.consoleChannelDevice(ctx, "attach-device", vmID, channel); err != nil {
		return fmt.Errorf("libvirt refused to restore the console clipboard channel (%v)", err)
	}
	return nil
}

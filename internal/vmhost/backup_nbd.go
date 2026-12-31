// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// qemuNBD is a private qemu-nbd serving one qcow2 image on a unix socket. It serves one client
// and exits once that client disconnects.
type qemuNBD struct {
	dir     string
	socket  string
	process *os.Process
	exited  chan error
	stderr  cappedOutput
}

// startQemuNBD serves the frozen image and its backing chain read-only.
func startQemuNBD(ctx context.Context, disk BackupDiskSource) (*qemuNBD, error) {
	dir, err := os.MkdirTemp("", "nex-nbd-")
	if err != nil {
		return nil, err
	}
	n := &qemuNBD{dir: dir, socket: filepath.Join(dir, "nbd.sock"), exited: make(chan error, 1)}
	pidFile := filepath.Join(dir, "pid")
	cmd := exec.CommandContext(ctx, "qemu-nbd", "-r", "-f", "qcow2", "-k", n.socket, "--pid-file", pidFile, disk.Source)
	if disk.lock != nil {
		cmd.ExtraFiles = []*os.File{disk.lock}
	}
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	cmd.Stderr = &n.stderr
	// If Core dies before connecting, the server would wait forever with
	// the snapshot lock. Linux ties the death signal to the starting thread.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	started := make(chan error)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			n.exited <- cmd.Wait()
		}
	}()
	if err := <-started; err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	n.process = cmd.Process
	// qemu-nbd writes its pid file once it accepts connections.
	for deadline := time.Now().Add(10 * time.Second); ; {
		if info, err := os.Stat(pidFile); err == nil && info.Size() > 0 {
			return n, nil
		}
		select {
		case err := <-n.exited:
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("qemu-nbd: %v: %s", err, n.stderr.String())
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			<-n.exited
			_ = os.RemoveAll(dir)
			return nil, errors.New("qemu-nbd did not start")
		}
	}
}

// wait waits for qemu-nbd to exit after its client left.
func (n *qemuNBD) wait() error {
	var err error
	select {
	case err = <-n.exited:
		if err != nil {
			err = fmt.Errorf("qemu-nbd: %v: %s", err, n.stderr.String())
		}
	case <-time.After(30 * time.Second):
		// Never release a snapshot to a merge with its reader still open.
		_ = n.process.Kill()
		<-n.exited
		err = errors.New("qemu-nbd did not exit")
	}
	return errors.Join(err, os.RemoveAll(n.dir))
}

// nbdExport is Core's read-only connection to a private qemu-nbd.
type nbdExport struct {
	server *qemuNBD
	conn   net.Conn
	stop   func() bool
	size   int64
	handle uint64
}

const (
	nbdCmdRead       = 0
	nbdCmdDisconnect = 2
)

func openNBDExport(ctx context.Context, disk BackupDiskSource) (*nbdExport, error) {
	server, err := startQemuNBD(ctx, disk)
	if err != nil {
		return nil, err
	}
	e := &nbdExport{server: server}
	if e.conn, err = net.Dial("unix", server.socket); err == nil {
		// A cancelled context ends any request in flight.
		e.stop = context.AfterFunc(ctx, func() { e.conn.Close() })
		if err = e.handshake(); err != nil {
			e.stop()
			e.conn.Close()
		}
	} else {
		// qemu-nbd waits for its first client until killed.
		_ = server.process.Kill()
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("NBD connection: %w", err), server.wait())
	}
	return e, nil
}

// handshake is the fixed newstyle negotiation of the default export by NBD_OPT_EXPORT_NAME.
func (e *nbdExport) handshake() error {
	var greeting [18]byte
	if _, err := io.ReadFull(e.conn, greeting[:]); err != nil {
		return err
	}
	serverFlags := binary.BigEndian.Uint16(greeting[16:])
	if string(greeting[:16]) != "NBDMAGICIHAVEOPT" || serverFlags&1 == 0 {
		return errors.New("server is not fixed newstyle")
	}
	noZeroes := serverFlags&2 != 0
	clientFlags := uint32(1)
	if noZeroes {
		clientFlags |= 2
	}
	option := binary.BigEndian.AppendUint32(nil, clientFlags)
	option = append(option, "IHAVEOPT"...)
	option = binary.BigEndian.AppendUint32(option, 1) // NBD_OPT_EXPORT_NAME
	option = binary.BigEndian.AppendUint32(option, 0) // the default export
	if _, err := e.conn.Write(option); err != nil {
		return err
	}
	reply := make([]byte, 134)
	if noZeroes {
		reply = reply[:10]
	}
	if _, err := io.ReadFull(e.conn, reply); err != nil {
		return err
	}
	e.size = int64(binary.BigEndian.Uint64(reply))
	if e.size <= 0 || binary.BigEndian.Uint16(reply[8:])&3 != 3 { // has flags, read-only
		return errors.New("invalid export")
	}
	return nil
}

func (e *nbdExport) request(kind uint16, offset int64, into []byte) error {
	e.handle++
	header := binary.BigEndian.AppendUint32(make([]byte, 0, 28), 0x25609513)
	header = binary.BigEndian.AppendUint16(header, 0)
	header = binary.BigEndian.AppendUint16(header, kind)
	header = binary.BigEndian.AppendUint64(header, e.handle)
	header = binary.BigEndian.AppendUint64(header, uint64(offset))
	header = binary.BigEndian.AppendUint32(header, uint32(len(into)))
	if _, err := e.conn.Write(header); err != nil || kind == nbdCmdDisconnect {
		return err
	}
	var reply [16]byte
	if _, err := io.ReadFull(e.conn, reply[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(reply[:]) != 0x67446698 || binary.BigEndian.Uint64(reply[8:]) != e.handle {
		return errors.New("unexpected NBD reply")
	}
	if code := binary.BigEndian.Uint32(reply[4:]); code != 0 {
		return fmt.Errorf("NBD request failed with error %d", code)
	}
	_, err := io.ReadFull(e.conn, into)
	return err
}

func (e *nbdExport) ReadAt(p []byte, offset int64) error {
	return e.request(nbdCmdRead, offset, p)
}

func (e *nbdExport) close() error {
	err := e.request(nbdCmdDisconnect, 0, nil)
	e.stop()
	e.conn.Close()
	return errors.Join(err, e.server.wait())
}

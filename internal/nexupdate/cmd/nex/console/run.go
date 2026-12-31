// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"unsafe"

	"github.com/gdamore/tcell/v2"
)

// Main runs `nex console [-tty1]` and returns the exit code.
func Main(args []string) int {
	fs := flag.NewFlagSet("console", flag.ContinueOnError)
	tty1 := fs.Bool("tty1", false, "run on the host's own screen: locked until the root password is entered")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// The Linux console has 8 colours but lets a program choose what they look like: load the
	// brand colours for as long as the console runs, then put the defaults back.
	linux := false
	if os.Getenv("TERM") == "linux" {
		if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
			_, err = tty.WriteString(linuxPalette())
			linux = err == nil
			defer func() {
				_, _ = tty.WriteString("\x1b]R")
				_ = tty.Close()
			}()
		}
	}
	if *tty1 {
		signals := make(chan os.Signal, 1)
		done := make(chan struct{})
		signal.Notify(signals, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
		restore := sync.OnceFunc(redirectKernelMessages())
		defer func() {
			restore()
			signal.Stop(signals)
			close(done)
		}()
		go func() {
			select {
			case received := <-signals:
				restore()
				signal.Reset(received)
				_ = syscall.Kill(os.Getpid(), received.(syscall.Signal))
			case <-done:
			}
		}()
	}
	screen, err := tcell.NewScreen()
	if err != nil {
		fmt.Fprintln(os.Stderr, "nex console: no terminal:", err)
		return 1
	}
	client := NewClient("")
	app := New(Options{API: client, Screen: screen, Socket: client.socket, TTY1: *tty1, ViaSSH: os.Getenv("SSH_CONNECTION") != "", LinuxPalette: linux})
	if err := app.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "nex console:", err)
		return 1
	}
	return 0
}

// kernelMessageVT is the spare virtual console that kernel messages are printed on while the
// console runs. The screen draws only what changed, so a kernel line printed over it would
// scroll it and leave ghost copies of every row until the console restarts.
const kernelMessageVT = 12

// redirectKernelMessages prints kernel messages on kernelMessageVT instead of the screen being
// shown, and returns the function that puts the previous setting back. Serial output and the
// journal are unaffected. It does nothing when the host refuses.
func redirectKernelMessages() (restore func()) {
	// Opening the console allocates it; the kernel ignores a redirect to one that is not.
	vt, err := os.OpenFile(fmt.Sprintf("/dev/tty%d", kernelMessageVT), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return func() {}
	}
	tioclinux := func(arg *[2]byte) syscall.Errno {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, vt.Fd(), syscall.TIOCLINUX, uintptr(unsafe.Pointer(arg)))
		return errno
	}
	return setKernelMessageVT(tioclinux, func() { _ = vt.Close() })
}

func setKernelMessageVT(ioctl func(*[2]byte) syscall.Errno, closeVT func()) func() {
	const getRedirect, setRedirect = 17, 11 // TIOCL_GETKMSGREDIRECT, TIOCL_SETKMSGREDIRECT
	previous := [2]byte{getRedirect}
	if ioctl(&previous) != 0 || ioctl(&[2]byte{setRedirect, kernelMessageVT}) != 0 {
		closeVT()
		return func() {}
	}
	return func() {
		// GET writes byte zero, while SET reads byte one.
		ioctl(&[2]byte{setRedirect, previous[0]})
		closeVT()
	}
}

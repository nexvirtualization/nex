// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/controllerrecovery"
	"github.com/nexvirtualization/nex/internal/version"
)

func runRecovery(ctx context.Context, arguments []string, output io.Writer) (bool, error) {
	if len(arguments) == 0 || (arguments[0] != "backup" && arguments[0] != "restore") {
		return false, nil
	}
	flags := flag.NewFlagSet(arguments[0], flag.ContinueOnError)
	flags.SetOutput(output)
	updateDir := flags.String("update-dir", controllerbundle.UpdateDir, "bundle updater state directory; default is the installed helper directory")
	var backup controllerrecovery.BackupOptions
	var restore controllerrecovery.RestoreOptions
	if arguments[0] == "backup" {
		flags.StringVar(&backup.DataDir, "data-dir", "", "absolute offline Controller data directory")
		flags.StringVar(&backup.Destination, "destination", "", "absolute nonexistent backup directory under a private parent")
		flags.StringVar(&backup.TLSCert, "tls-cert", "", "absolute private listener certificate file")
		flags.StringVar(&backup.TLSKey, "tls-key", "", "absolute private listener key file")
		flags.StringVar(&backup.Configuration, "config", "", "absolute private file containing the effective startup configuration; retained, never executed")
	} else {
		flags.StringVar(&restore.Backup, "backup", "", "absolute private backup directory")
		flags.StringVar(&restore.Target, "target", "", "absolute nonexistent restored data directory under a private parent")
		flags.StringVar(&restore.AdminUsername, "recovery-admin", "", "explicit account to create/reset as the only enabled administrator")
		flags.StringVar(&restore.PasswordFile, "recovery-password-file", "", "absolute private password file; 1-1024 UTF-8 bytes, no newline or NUL")
		flags.BoolVar(&restore.OldControllerExcluded, "confirm-old-controller-stopped-and-excluded", false, "confirm old Controller is stopped and cannot restart or issue requests")
	}
	if err := flags.Parse(arguments[1:]); err != nil {
		return true, err
	}
	if flags.NArg() != 0 {
		return true, errors.New("unexpected positional arguments")
	}
	build, err := controllerrecovery.ExecutableBuild(version.Version)
	if err != nil {
		return true, err
	}
	if arguments[0] == "backup" {
		backup.Build, backup.UpdateDir = build, *updateDir
		err = controllerrecovery.Backup(ctx, backup)
	} else {
		restore.Build, restore.UpdateDir = build, *updateDir
		err = controllerrecovery.Restore(ctx, restore)
	}
	if err == nil {
		_, err = fmt.Fprintln(output, arguments[0]+" complete; private offline output published; no service started")
	}
	return true, err
}

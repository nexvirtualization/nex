// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"strings"
)

// BackupKindKnown reports whether kind is a backup repository kind.
func BackupKindKnown(kind string) bool {
	switch kind {
	case BackupRepoKindNFS, BackupRepoKindSMB3, BackupRepoKindS3, BackupRepoKindSFTP, BackupRepoKindGDrive:
		return true
	}
	return false
}

// BackupKindHasCredential reports whether a repository of this kind needs a credential.
func BackupKindHasCredential(kind string) bool {
	return BackupKindKnown(kind) && kind != BackupRepoKindNFS
}

// BackupKindIsRemote reports whether Core reaches this kind over its own connection, without a mount.
func BackupKindIsRemote(kind string) bool {
	return kind == BackupRepoKindS3 || kind == BackupRepoKindSFTP || kind == BackupRepoKindGDrive
}

// ValidateBackupCredential checks that c holds what a repository of this kind signs in with, and
// nothing else. Its errors never contain the credential.
func ValidateBackupCredential(kind string, c StorageCredentials) error {
	if !BackupKindHasCredential(kind) || c.Username == "" || len(c.Username) > 4096 || len(c.Secret) > 65536 || len(c.SSHPrivateKey) > 65536 ||
		!ValidSMBDomain(c.Domain) || c.SSHKnownHosts != "" ||
		strings.ContainsAny(c.Username+c.Secret+c.SSHPrivateKey, "\x00") || strings.ContainsAny(c.Username+c.Secret, "\r\n") {
		return errors.New("invalid backup credential material")
	}
	// The SMB mount credential file cannot hold a username with "=".
	if kind == BackupRepoKindSMB3 && strings.Contains(c.Username, "=") || kind != BackupRepoKindSMB3 && c.Domain != "" {
		return errors.New("invalid backup credential username or domain")
	}
	if kind == BackupRepoKindSFTP {
		if c.SSHPrivateKey == "" || c.Secret != "" {
			return errors.New("invalid SFTP backup credential")
		}
	} else if c.Secret == "" || c.SSHPrivateKey != "" {
		return errors.New("invalid backup credential material")
	}
	return nil
}

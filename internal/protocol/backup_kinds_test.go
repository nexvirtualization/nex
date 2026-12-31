// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"strings"
	"testing"
)

func TestBackupKindHelpers(t *testing.T) {
	for _, tc := range []struct {
		kind                      string
		known, credential, remote bool
	}{
		{BackupRepoKindNFS, true, false, false},
		{BackupRepoKindSMB3, true, true, false},
		{BackupRepoKindS3, true, true, true},
		{BackupRepoKindSFTP, true, true, true},
		{BackupRepoKindGDrive, true, true, true},
		{"", false, false, false},
		{"local", false, false, false},
		{"S3", false, false, false},
	} {
		if BackupKindKnown(tc.kind) != tc.known || BackupKindHasCredential(tc.kind) != tc.credential || BackupKindIsRemote(tc.kind) != tc.remote {
			t.Errorf("%q: known=%v credential=%v remote=%v", tc.kind, BackupKindKnown(tc.kind), BackupKindHasCredential(tc.kind), BackupKindIsRemote(tc.kind))
		}
	}
}

func TestValidateBackupCredential(t *testing.T) {
	password := StorageCredentials{Username: "user", Secret: "secret"}
	key := StorageCredentials{Username: "user", SSHPrivateKey: "private\nkey\n"}
	with := func(c StorageCredentials, change func(*StorageCredentials)) StorageCredentials {
		change(&c)
		return c
	}
	username := func(v string) func(*StorageCredentials) { return func(c *StorageCredentials) { c.Username = v } }
	secret := func(v string) func(*StorageCredentials) { return func(c *StorageCredentials) { c.Secret = v } }
	sshKey := func(v string) func(*StorageCredentials) { return func(c *StorageCredentials) { c.SSHPrivateKey = v } }
	domain := func(v string) func(*StorageCredentials) { return func(c *StorageCredentials) { c.Domain = v } }
	knownHosts := func(c *StorageCredentials) { c.SSHKnownHosts = "host key" }

	for _, tc := range []struct {
		name, kind string
		c          StorageCredentials
		ok         bool
	}{
		{"smb3", BackupRepoKindSMB3, password, true},
		{"smb3 domain", BackupRepoKindSMB3, with(password, domain("corp.example.test")), true},
		{"smb3 bad domain", BackupRepoKindSMB3, with(password, domain("EX=AMPLE")), false},
		{"smb3 domain newline", BackupRepoKindSMB3, with(password, domain("EX\nAMPLE")), false},
		{"smb3 domain NUL", BackupRepoKindSMB3, with(password, domain("EX\x00AMPLE")), false},
		{"smb3 username equals", BackupRepoKindSMB3, with(password, username("user=admin")), false},
		{"smb3 no secret", BackupRepoKindSMB3, with(password, secret("")), false},
		{"smb3 key", BackupRepoKindSMB3, with(password, sshKey("key")), false},
		{"s3", BackupRepoKindS3, password, true},
		{"s3 username equals", BackupRepoKindS3, with(password, username("key=")), true},
		{"s3 domain", BackupRepoKindS3, with(password, domain("EXAMPLE")), false},
		{"s3 no secret", BackupRepoKindS3, with(password, secret("")), false},
		{"s3 key", BackupRepoKindS3, with(password, sshKey("key")), false},
		{"sftp", BackupRepoKindSFTP, key, true},
		{"sftp username equals", BackupRepoKindSFTP, with(key, username("user=")), true},
		{"sftp domain", BackupRepoKindSFTP, with(key, domain("EXAMPLE")), false},
		{"sftp no key", BackupRepoKindSFTP, with(key, sshKey("")), false},
		{"sftp secret", BackupRepoKindSFTP, with(key, secret("password")), false},
		{"sftp key NUL", BackupRepoKindSFTP, with(key, sshKey("private\x00key")), false},
		{"gdrive", BackupRepoKindGDrive, password, true},
		{"gdrive domain", BackupRepoKindGDrive, with(password, domain("EXAMPLE")), false},
		{"gdrive no username", BackupRepoKindGDrive, with(password, username("")), false},
		{"gdrive no secret", BackupRepoKindGDrive, with(password, secret("")), false},
		{"gdrive key", BackupRepoKindGDrive, with(password, sshKey("key")), false},
		{"longest", BackupRepoKindS3, StorageCredentials{Username: strings.Repeat("u", 4096), Secret: strings.Repeat("s", 65536)}, true},
		{"username too long", BackupRepoKindS3, with(password, username(strings.Repeat("u", 4097))), false},
		{"secret too long", BackupRepoKindS3, with(password, secret(strings.Repeat("s", 65537))), false},
		{"longest key", BackupRepoKindSFTP, with(key, sshKey(strings.Repeat("k", 65536))), true},
		{"key too long", BackupRepoKindSFTP, with(key, sshKey(strings.Repeat("k", 65537))), false},
		{"nfs", BackupRepoKindNFS, password, false},
		{"unknown kind", "local", password, false},
	} {
		if err := ValidateBackupCredential(tc.kind, tc.c); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	for kind, valid := range map[string]StorageCredentials{BackupRepoKindSMB3: password, BackupRepoKindS3: password, BackupRepoKindSFTP: key} {
		for name, change := range map[string]func(*StorageCredentials){
			"no username":       username(""),
			"username NUL":      username("us\x00er"),
			"username newline":  username("us\ner"),
			"username return":   username("us\rer"),
			"known hosts given": knownHosts,
		} {
			if ValidateBackupCredential(kind, with(valid, change)) == nil {
				t.Errorf("%s: %s accepted", kind, name)
			}
		}
	}
	for _, kind := range []string{BackupRepoKindSMB3, BackupRepoKindS3} {
		for _, bad := range []string{"se\x00cret", "se\ncret", "se\rcret"} {
			if ValidateBackupCredential(kind, with(password, secret(bad))) == nil {
				t.Errorf("%s: secret %q accepted", kind, bad)
			}
		}
	}
}

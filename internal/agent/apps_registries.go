// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Private image registries. The
// cluster's sign-ins live in its applications record on the master (ClusterApps.Registries), carried
// in the authority replica like password answers, so a promoted master signs in with them too.
// Their passwords are never reported. Each deploy writes them to a temporary Docker client
// configuration only Core can read and deploys with --with-registry-auth, so Swarm hands them to
// the hosts that pull; each image check sends Docker the sign-in for the image's registry. A change
// reaches an application when it is next deployed, not before.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var errAppsGenerationChanged = errors.New("the applications settings changed since you loaded them; reload and try again")

// appsSetRegistry records a registry sign-in, or changes the one recorded for its address; a blank
// password keeps the recorded one.
func appsSetRegistry(a *protocol.ClusterApps, v protocol.AppsCommand) error {
	r := *v.Registry
	i := slices.IndexFunc(a.Registries, func(x protocol.AppRegistry) bool { return x.Server == r.Server })
	if i >= 0 && r.Password == "" {
		r.Password = a.Registries[i].Password
	}
	switch {
	case i >= 0 && a.Registries[i] == r:
		return errAppsUnchanged
	case a.Generation != v.ExpectedGeneration:
		return errAppsGenerationChanged
	case i >= 0:
		a.Registries[i] = r
	case r.Password == "":
		return errors.New("a new registry needs its password or token")
	case len(a.Registries) >= protocol.AppMaxRegistries:
		return fmt.Errorf("a cluster signs in to at most %d registries", protocol.AppMaxRegistries)
	default:
		a.Registries = append(a.Registries, r)
	}
	return nil
}

func appsRemoveRegistry(a *protocol.ClusterApps, v protocol.AppsCommand) error {
	i := slices.IndexFunc(a.Registries, func(x protocol.AppRegistry) bool { return x.Server == v.Registry.Server })
	switch {
	case i < 0:
		return errAppsUnchanged
	case a.Generation != v.ExpectedGeneration:
		return errAppsGenerationChanged
	}
	a.Registries = slices.Delete(a.Registries, i, i+1)
	return nil
}

func appsRegistries(m protocol.ClusterMembership) []protocol.AppRegistry {
	if m.Apps == nil {
		return nil
	}
	return m.Apps.Registries
}

// appsRegistriesReported are the sign-ins as the master reports them: without their passwords.
func appsRegistriesReported(registries []protocol.AppRegistry) []protocol.AppRegistry {
	var out []protocol.AppRegistry
	for _, r := range registries {
		out = append(out, protocol.AppRegistry{Server: r.Server, Username: r.Username})
	}
	return out
}

// appsRegistryKey is the name Docker files a registry's sign-in under.
func appsRegistryKey(server string) string {
	if server == "docker.io" {
		return "https://index.docker.io/v1/"
	}
	return server
}

// appsImageRegistry is the registry an image reference names, as Docker reads it: the first part
// when it looks like a host (it has a dot, a colon or a capital letter, or is localhost),
// otherwise Docker Hub.
func appsImageRegistry(ref string) string {
	first, _, found := strings.Cut(ref, "/")
	if !found || !strings.ContainsAny(first, ".:") && first != "localhost" && first == strings.ToLower(first) {
		return "docker.io"
	}
	return protocol.AppRegistryServer(first)
}

// appsRegistryAuth is Docker's X-Registry-Auth value for the image's registry, or "" when the
// cluster has no sign-in for it.
func appsRegistryAuth(registries []protocol.AppRegistry, ref string) string {
	server := appsImageRegistry(ref)
	i := slices.IndexFunc(registries, func(r protocol.AppRegistry) bool { return r.Server == server })
	if i < 0 {
		return ""
	}
	b, _ := json.Marshal(map[string]string{"username": registries[i].Username, "password": registries[i].Password, "serveraddress": appsRegistryKey(server)})
	return base64.URLEncoding.EncodeToString(b)
}

// appsStackDeploy deploys a rendered stack. The docker client reads the cluster's sign-ins from a
// configuration only Core can read, removed once the deploy returns, and passes them to Swarm on
// every deploy: Swarm keeps a service's last sign-in when a deploy sends none, so with no sign-ins
// left the empty configuration is what takes a removed one away.
func appsStackDeploy(ctx context.Context, registries []protocol.AppRegistry, rendered, stack string) error {
	auths := map[string]map[string]string{}
	for _, r := range registries {
		auths[appsRegistryKey(r.Server)] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(r.Username + ":" + r.Password))}
	}
	config, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "nex-registries-") // 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err = os.WriteFile(filepath.Join(dir, "config.json"), config, 0600); err != nil {
		return err
	}
	_, err = appsDocker(ctx, []byte(rendered), "--config", dir, "stack", "deploy", "--with-registry-auth", "--prune", "--resolve-image", "always", "--detach=true", "--compose-file", "-", stack)
	return err
}

// appsPullRefusedHint names the registry of an image Swarm could not pull, and where to sign in to
// it. Swarm reports a pull the registry refused only as the image missing, and Core cannot tell a
// registry that needs a sign-in from a missing image, so the hint says "if".
func appsPullRefusedHint(message string) string {
	ref, ok := strings.CutPrefix(message, "No such image: ")
	if !ok {
		return message
	}
	return message + ". If " + appsImageRegistry(ref) + " needs a sign-in, sign in to it on the Application hosts page for this cluster, or check the one recorded there."
}

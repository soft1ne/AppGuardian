//go:build gitlab

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/policy"
)

// Qualification sur un vrai GitLab CE, peuplé par tests/gitlab/seed.sh. Seul le lanceur de scanners est imité.
type lab struct {
	App, Other    int64
	Path, Version string
	Many          string // groupe de 120 projets, sur deux pages
	dir, host, ca string
}

func openLab(t *testing.T) lab {
	t.Helper()
	l := lab{dir: os.Getenv("LAB_DIR"), host: strings.TrimPrefix(os.Getenv("GITLAB_URL"), "https://"), ca: os.Getenv("GITLAB_CA")}
	raw, err := os.ReadFile(filepath.Join(l.dir, "lab.json"))
	if err != nil {
		t.Fatal("laboratoire absent : voir tests/gitlab/README.md :", err)
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l lab) config(t *testing.T, tokenFile, host, socket string, projects string) config.Config {
	t.Helper()
	c, err := config.Parse(fmt.Appendf(nil, `
server_url: https://guardian.example
agent_name: test
token_file: /token
work_dir: %s
security: {allowed_job_types: [repository.scan, connection.verify], allowed_connections: [git], allowed_git_hosts: ["%s"]}
connections:
  git: {id: 01800000-0000-7000-8000-000000000006, kind: git, host: "%s", projects: [%s], ca_file: %s}
credentials: {git: %s}
sandbox: {socket: %s}
`, t.TempDir(), host, host, projects, l.ca, filepath.Join(l.dir, "tokens", tokenFile), socket), false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func verify(t *testing.T, c config.Config) (v verification, err error) {
	t.Helper()
	j, refused := policy.Apply(c, contracts.Job{Type: "connection.verify", Limits: contracts.Limits{MaxInputBytes: 1 << 20, MaxArtifactBytes: 1 << 20, CPUSeconds: 30},
		Parameters: json.RawMessage(`{"connection_id":"01800000-0000-7000-8000-000000000006"}`)})
	if refused != nil {
		t.Fatal(refused)
	}
	out, err := Connection{c}.Execute(context.Background(), j)
	if err == nil {
		err = json.Unmarshal(out.(json.RawMessage), &v)
	}
	return v, err
}

func code(err error) string {
	var e *policy.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return fmt.Sprint(err)
}

func TestRealGitLab(t *testing.T) {
	l := openLab(t)
	app := l.Path + "/app"
	launch := newLauncher(t)
	t.Logf("GitLab %s", l.Version)
	scan := func(t *testing.T, file, projects, locator string) (Result, error) {
		t.Helper()
		c := l.config(t, file, l.host, launch.socket, projects)
		out, err := Repository{c, uploads{}}.Execute(context.Background(), job(t, c, locator))
		if err != nil {
			return Result{}, err
		}
		r, _ := decode(t, out)
		return r, nil
	}
	main := fmt.Sprintf(`{"project_key":"%d","ref":"refs/heads/main"}`, l.App)

	t.Run("jeton de lecture", func(t *testing.T) {
		v, err := verify(t, l.config(t, "read", l.host, launch.socket, app+", "+l.Path+"/absent, "+l.Path+"/**"))
		if err != nil {
			t.Fatal(err)
		}
		if v.Token.WriteAccess != "none" || v.Token.ExpiresAt == nil || v.ProviderVersion == nil || *v.ProviderVersion != l.Version {
			t.Errorf("jeton ou version : %+v", v)
		}
		if len(v.Projects) != 1 || v.Projects[0].Path != app || v.Projects[0].DefaultBranch == nil || *v.Projects[0].DefaultBranch != "main" || !slices.Contains(v.Warnings, "project_unavailable") {
			t.Errorf("projets : %+v", v)
		}
	})
	t.Run("branche, dernière page de branches, étiquette et commit", func(t *testing.T) {
		first, err := scan(t, "read", app, main)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"package-lock.json", "api/composer.lock", "modele.bin", ".gitmodules"} {
			if launch.entries[name] == "" {
				t.Error("fichier absent :", name)
			}
		}
		if _, sent := launch.entries["modules/prive"]; sent {
			t.Error("sous-module transmis")
		}
		// Non couverts, donc signalés : jamais un silence.
		for _, want := range []string{"lfs_content_skipped", "submodule_skipped"} {
			if !slices.ContainsFunc(first.Warnings, func(w string) bool { return strings.Contains(w, want) }) {
				t.Errorf("avertissement %s absent : %v", want, first.Warnings)
			}
		}
		for _, locator := range []string{
			fmt.Sprintf(`{"project_key":%q,"ref":"refs/heads/lot/9"}`, app),
			fmt.Sprintf(`{"project_key":"%d","ref":"refs/tags/v1.0.0"}`, l.App),
			fmt.Sprintf(`{"project_key":"%d","commit":%q}`, l.App, first.Snapshot.ImmutableRef),
		} {
			if r, err := scan(t, "read", app, locator); err != nil || r.Snapshot.ImmutableRef != first.Snapshot.ImmutableRef {
				t.Errorf("%s : %v %v", locator, r.Snapshot, err)
			}
		}
	})
	t.Run("découverte sur plusieurs pages, sous-groupes compris", func(t *testing.T) {
		v, err := verify(t, l.config(t, "group", l.host, launch.socket, l.Many+"/**"))
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Projects) != 120 || !slices.ContainsFunc(v.Projects, func(p verifiedProject) bool { return p.Path == l.Many+"/sous/profond" }) || len(v.Warnings) != 0 {
			t.Errorf("%d projets, %v", len(v.Projects), v.Warnings)
		}
	})
	t.Run("jeton trop puissant signalé", func(t *testing.T) {
		v, err := verify(t, l.config(t, "write", l.host, launch.socket, app))
		if err != nil || v.Token.WriteAccess != "present" || !slices.Contains(v.Warnings, "token_can_write") {
			t.Errorf("%+v %v", v, err)
		}
	})
	t.Run("read_api suffit à lire le code", func(t *testing.T) {
		// Constaté sur GitLab 19.6.4, à revoir à chaque version qualifiée : le droit read_repository n'y restreint rien de plus.
		if _, err := scan(t, "api-only", app, main); err != nil {
			t.Error(err)
		}
	})
	t.Run("vrais scanners", func(t *testing.T) {
		socket := os.Getenv("GUARDIAN_TEST_SOCKET")
		if socket == "" {
			t.Skip("GUARDIAN_TEST_SOCKET absent : voir scripts/test-sandbox.sh")
		}
		c, up := l.config(t, "read", l.host, socket, app), uploads{}
		out, err := Repository{c, up}.Execute(context.Background(), job(t, c, main))
		if err != nil {
			t.Fatal(err)
		}
		r, ids := decode(t, out)
		vulnerable := map[string]bool{}
		for _, f := range up.findings(t) {
			if f.Class == "cve" && f.Component != nil {
				vulnerable[f.Component.PURL] = true
			}
		}
		t.Log(vulnerable, r.Counts, r.Warnings)
		if len(ids) != 2 || !vulnerable["pkg:npm/lodash@4.17.15"] || !vulnerable["pkg:composer/guzzlehttp/psr7@1.8.0"] {
			t.Error("vulnérabilités connues non relevées", r.Counts)
		}
	})
	t.Run("refus", func(t *testing.T) {
		for name, c := range map[string]struct{ file, projects, locator, want string }{
			"jeton révoqué":             {"revoked", app, main, "AUTH_INVALID"},
			"jeton sans API":            {"git-only", app, main, "AUTH_INVALID"},
			"invité sans accès au code": {"guest", app, main, "AUTH_INVALID"},
			"branche absente":           {"read", app, fmt.Sprintf(`{"project_key":"%d","ref":"refs/heads/absente"}`, l.App), "INVALID_INPUT"},
			"commit absent":             {"read", app, fmt.Sprintf(`{"project_key":"%d","commit":"%040d"}`, l.App, 7), "INVALID_INPUT"},
			"projet invisible du jeton": {"read", l.Path + "/**", fmt.Sprintf(`{"project_key":"%d","ref":"refs/heads/main"}`, l.Other), "INVALID_INPUT"},
			"projet hors liste locale":  {"read", l.Path + "/autre", main, "TARGET_FORBIDDEN"},
		} {
			_, err := scan(t, c.file, c.projects, c.locator)
			if got := code(err); got != c.want {
				t.Errorf("%s : %s (%v), attendu %s", name, got, err, c.want)
			}
			if raw, _ := os.ReadFile(filepath.Join(l.dir, "tokens", c.file)); err != nil && strings.Contains(err.Error(), strings.TrimSpace(string(raw))) {
				t.Error("jeton divulgué dans l'erreur")
			}
		}
		if _, err := verify(t, l.config(t, "revoked", l.host, launch.socket, app)); code(err) != "AUTH_INVALID" {
			t.Errorf("vérification avec un jeton révoqué : %v", err)
		}
	})
	t.Run("panne et certificat", func(t *testing.T) {
		name, _, _ := strings.Cut(l.host, ":")
		c := l.config(t, "read", name+":1", launch.socket, app)
		_, err := Repository{c, uploads{}}.Execute(context.Background(), job(t, c, main))
		var e *policy.Error
		if !errors.As(err, &e) || e.Code != "NETWORK_TIMEOUT" || !e.Retryable {
			t.Errorf("hôte arrêté : %v", err)
		}
		other := newForge(t, func(dir string) { write(dir, "a", "b") })
		l.ca = filepath.Join(filepath.Dir(other.config(t, launch.socket).Credentials["git"]), "ca.pem")
		if _, err := verify(t, l.config(t, "read", l.host, launch.socket, app)); code(err) != "AUTH_INVALID" {
			t.Errorf("autorité inconnue : %v", err)
		}
	})
}

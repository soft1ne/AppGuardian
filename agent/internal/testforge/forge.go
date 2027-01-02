// Package testforge imite GitLab et GitHub devant un vrai serveur Git, pour les tests. Données SYNTHETIC. Aucun programme ne l'importe.
package testforge

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/soft1ne/appguardian/agent/internal/config"
)

const (
	Token = "SYNTHETIC-git-token"
	Path  = "groupe/app"
)

type Forge struct {
	*httptest.Server
	Kind, Bare, Commit, work string

	mu sync.Mutex
	// Protected, NoDraft et BeforePush règlent le comportement de l'hôte.
	Protected, NoDraft bool
	FailPulls          bool // l'ouverture d'une demande GitHub échoue
	BeforePush         func()
	Requests           []map[string]any // demandes ouvertes
	Writes             []string         // toute requête d'écriture reçue par l'API
	AppDemand          map[string]any   // corps reçu lors de l'échange d'une clé d'application
	AppGrant           map[string]string
	t                  *testing.T
}

func (f *Forge) Git(dir string, args ...string) string {
	f.t.Helper()
	c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=SYNTHETIC", "-c", "user.email=synthetic@example.invalid", "-c", "protocol.file.allow=always"}, args...)...)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := c.CombinedOutput()
	if err != nil {
		f.t.Fatalf("git %v : %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// New crée un hôte dont la branche main contient files.
func New(t *testing.T, kind string, files map[string]string) *Forge {
	t.Helper()
	f := &Forge{Kind: kind, t: t, Protected: true, work: t.TempDir()}
	f.Git(f.work, "init", "-q", "-b", "main")
	root := t.TempDir()
	f.Bare = filepath.Join(root, Path+".git")
	f.Commit = f.write(files)
	f.Git(root, "clone", "-q", "--bare", f.work, Path+".git")
	for k, v := range map[string]string{"uploadpack.allowReachableSHA1InWant": "true", "http.receivepack": "true", "receive.advertisePushOptions": "true"} {
		f.Git(f.Bare, "config", k, v)
	}
	hook := "#!/bin/sh\ncat > \"$GIT_DIR/updates\"\ni=0; : > \"$GIT_DIR/options\"\nwhile [ $i -lt ${GIT_PUSH_OPTION_COUNT:-0} ]; do eval \"printf '%s\\n' \\\"\\$GIT_PUSH_OPTION_$i\\\"\" >> \"$GIT_DIR/options\"; i=$((i+1)); done\n"
	_ = os.WriteFile(filepath.Join(f.Bare, "hooks/post-receive"), []byte(hook), 0o755)
	backend := f.Git(f.work, "--exec-path") + "/git-http-backend"
	prefix := map[string]string{"gitlab": "/api/v4", "github": "/api/v3"}[kind]
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix) {
			if _, password, _ := r.BasicAuth(); password != Token {
				w.WriteHeader(401)
				return
			}
			push := strings.HasSuffix(r.URL.Path, "/git-receive-pack")
			if push && f.BeforePush != nil {
				f.BeforePush()
			}
			(&cgi.Handler{Stderr: io.Discard, Path: backend, Root: "/", Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*"}}).ServeHTTP(w, r)
			if push {
				f.pushed()
			}
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != http.MethodGet {
			f.Writes = append(f.Writes, r.Method+" "+r.URL.Path)
		}
		f.api(w, r, strings.TrimPrefix(r.URL.EscapedPath(), prefix))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *Forge) write(files map[string]string) string {
	for p, content := range files {
		_ = os.MkdirAll(filepath.Join(f.work, filepath.Dir(p)), 0o755)
		if err := os.WriteFile(filepath.Join(f.work, p), []byte(content), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	f.Git(f.work, "add", "-A", "-f")
	f.Git(f.work, "commit", "-q", "--allow-empty", "-m", "SYNTHETIC")
	return f.Git(f.work, "rev-parse", "HEAD")
}

// Advance ajoute un commit sur main, comme le ferait une autre personne.
func (f *Forge) Advance(files map[string]string) string {
	commit := f.write(files)
	f.Git(f.work, "push", "-q", f.Bare, "main")
	return commit
}

// Refs rend toutes les références de l'hôte.
func (f *Forge) Refs() map[string]string {
	out := map[string]string{}
	for l := range strings.Lines(f.Git(f.Bare, "for-each-ref", "--format=%(refname) %(objectname)")) {
		name, id, _ := strings.Cut(strings.TrimSpace(l), " ")
		out[name] = id
	}
	return out
}

func (f *Forge) pushed() {
	raw, err := os.ReadFile(filepath.Join(f.Bare, "options"))
	if err != nil || f.Kind != "gitlab" {
		return
	}
	request := map[string]any{}
	for l := range strings.Lines(string(raw)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		request[strings.TrimPrefix(k, "merge_request.")] = v
	}
	if _, ok := request["create"]; !ok {
		return
	}
	updates, _ := os.ReadFile(filepath.Join(f.Bare, "updates"))
	fields := strings.Fields(string(updates))
	request["branch"], request["commit"] = strings.TrimPrefix(fields[2], "refs/heads/"), fields[1]
	f.mu.Lock()
	f.Requests = append(f.Requests, request)
	f.mu.Unlock()
}

func (f *Forge) api(w http.ResponseWriter, r *http.Request, path string) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	if strings.HasSuffix(path, "/access_tokens") {
		if strings.Count(r.Header.Get("Authorization"), ".") != 2 {
			w.WriteHeader(401)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&f.AppDemand)
		w.WriteHeader(201)
		grant := f.AppGrant
		if grant == nil {
			grant = map[string]string{}
			for k, v := range f.AppDemand["permissions"].(map[string]any) {
				grant[k] = v.(string)
			}
		}
		reply(map[string]any{"token": Token, "permissions": grant})
		return
	}
	if sent := r.Header.Get("Private-Token") + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); sent != Token {
		w.WriteHeader(401)
		return
	}
	const gl, gh = "/projects/42/", "/repos/" + Path + "/"
	branch := ""
	for _, p := range []string{gl + "repository/branches/", gh + "branches/"} {
		if rest, ok := strings.CutPrefix(path, p); ok {
			branch = strings.ReplaceAll(rest, "%2F", "/")
		}
	}
	switch {
	case branch != "":
		id := f.Refs()["refs/heads/"+branch]
		if id == "" {
			w.WriteHeader(404)
			return
		}
		reply(map[string]any{"commit": map[string]any{"id": id, "sha": id}, "protected": f.Protected && branch == "main"})
	case strings.HasPrefix(path, gh+"rules/branches/"):
		reply([]any{})
	case path == "/projects/42", path == "/projects/groupe%2Fapp", path == "/repositories/42", path == strings.TrimSuffix(gh, "/"):
		reply(map[string]any{"id": 42, "path_with_namespace": Path, "full_name": Path, "default_branch": "main"})
	case path == gl+"merge_requests":
		out := []any{}
		for i, q := range f.Requests {
			if q["branch"] == r.URL.Query().Get("source_branch") {
				_, draft := q["draft"]
				out = append(out, map[string]any{"iid": i + 1, "state": "opened", "draft": draft, "source_branch": q["branch"], "source_project_id": 42, "sha": q["commit"]})
			}
		}
		reply(out)
	case path == gh+"pulls" && r.Method == http.MethodPost:
		if f.FailPulls {
			w.WriteHeader(502)
			return
		}
		var q map[string]any
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q["draft"] == true && f.NoDraft {
			w.WriteHeader(422)
			_, _ = io.WriteString(w, `{"message":"Draft pull requests are not supported in this repository."}`)
			return
		}
		f.Requests = append(f.Requests, q)
		w.WriteHeader(201)
		reply(map[string]any{"number": len(f.Requests)})
	case path == gh+"pulls":
		out := []any{}
		for i, q := range f.Requests {
			if "groupe:"+fmt.Sprint(q["head"]) == r.URL.Query().Get("head") {
				out = append(out, map[string]any{"number": i + 1, "state": "open", "draft": q["draft"], "merge_commit_sha": f.Commit, "head": map[string]any{"ref": q["head"], "sha": f.Refs()["refs/heads/"+fmt.Sprint(q["head"])], "repo": map[string]any{"id": 42}}})
			}
		}
		reply(out)
	default:
		w.WriteHeader(404)
	}
}

// Connection décrit cet hôte à un programme. app remplace le jeton par une clé de GitHub App.
func (f *Forge) Connection(id string, app bool) config.Connection {
	dir := f.t.TempDir()
	ca, credential := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "credential")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw}), 0o600)
	c := config.Connection{ID: id, Kind: config.Git, Host: strings.TrimPrefix(f.URL, "https://"), Provider: f.Kind, Projects: []string{Path}, CAFile: ca, CredentialFile: credential}
	secret := []byte(Token)
	if app {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			f.t.Fatal(err)
		}
		secret = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		c.App = config.App{ID: 7, InstallationID: 9}
	}
	_ = os.WriteFile(credential, secret, 0o600)
	return c
}

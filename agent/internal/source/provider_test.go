package source

import (
	"archive/tar"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/policy"
)

const testToken = "SYNTHETIC-jeton"

// forgeDialect imite l'API d'un fournisseur devant un vrai serveur Git. Données SYNTHETIC.
type forgeDialect struct {
	name, api, user string
	project         func(id int, path string) string
	// route traduit une adresse de l'API en opération commune : project, commit, access, page.
	route func(r *http.Request) (op, arg string)
}

var dialects = []forgeDialect{
	{"gitlab", "/api/v4", "oauth2",
		func(id int, path string) string {
			return fmt.Sprintf(`{"id":%d,"path_with_namespace":%q,"default_branch":"main"}`, id, path)
		},
		func(r *http.Request) (string, string) {
			path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v4")
			if rest, ok := strings.CutPrefix(path, "/projects/"); ok {
				id, ref, branch := strings.Cut(rest, "/repository/")
				if branch {
					return "commit", ref
				}
				return "project", strings.ReplaceAll(id, "%2F", "/")
			}
			if rest, ok := strings.CutPrefix(path, "/groups/"); ok {
				return "page", strings.TrimSuffix(rest, "/projects")
			}
			return strings.TrimPrefix(path, "/"), ""
		}},
	{"github", "/api/v3", "x-access-token",
		func(id int, path string) string {
			return fmt.Sprintf(`{"id":%d,"full_name":%q,"default_branch":"main"}`, id, path)
		},
		func(r *http.Request) (string, string) {
			path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v3")
			if id, ok := strings.CutPrefix(path, "/repositories/"); ok {
				return "project", id
			}
			if rest, ok := strings.CutPrefix(path, "/repos/"); ok {
				if _, ref, commit := strings.Cut(rest, "/commits/"); commit {
					return "commit", ref
				}
				return "project", rest
			}
			if path == "/user/repos" {
				return "page", "groupe"
			}
			if rest, ok := strings.CutPrefix(path, "/users/"); ok {
				return "page", strings.TrimSuffix(rest, "/repos")
			}
			return strings.TrimPrefix(path, "/"), ""
		}},
}

type testForge struct {
	*httptest.Server
	commit          string
	code, count     atomic.Int64
	renamed         atomic.Bool
	scopes          atomic.Value
	limited, public atomic.Bool
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v : %s", args, out)
	}
	return strings.TrimSpace(string(out))
}

func newTestForge(t *testing.T, d forgeDialect) *testForge {
	t.Helper()
	work, bare := t.TempDir(), t.TempDir()
	git(t, work, "init", "-q", "-b", "main")
	_ = os.WriteFile(filepath.Join(work, "package.json"), []byte(`{"name":"SYNTHETIC"}`), 0o644)
	git(t, work, "add", "-A")
	git(t, work, "commit", "-q", "-m", "SYNTHETIC")
	git(t, bare, "clone", "-q", "--bare", work, "groupe/app.git")
	git(t, filepath.Join(bare, "groupe/app.git"), "config", "uploadpack.allowReachableSHA1InWant", "true")
	f := &testForge{commit: git(t, work, "rev-parse", "HEAD")}
	f.code.Store(200)
	f.count.Store(3)
	f.scopes.Store("")
	backend := git(t, work, "--exec-path") + "/git-http-backend"
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, d.api) {
			if user, password, _ := r.BasicAuth(); !f.public.Load() && (user != d.user || password != testToken) {
				w.WriteHeader(401)
				return
			}
			(&cgi.Handler{Stderr: io.Discard, Path: backend, Root: "/", Env: []string{"GIT_PROJECT_ROOT=" + bare, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*"}}).ServeHTTP(w, r)
			return
		}
		if sent := r.Header.Get("Private-Token") + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); sent != testToken && (sent != "" || !f.public.Load()) {
			w.WriteHeader(401)
			return
		}
		if f.limited.Load() {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(map[string]int{"gitlab": 429, "github": 403}[d.name])
			return
		}
		if code := int(f.code.Load()); code != 200 {
			w.Header().Set("Location", "https://evil.example/")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, "détail interne "+testToken)
			return
		}
		path := "groupe/app"
		if f.renamed.Load() {
			path = "ailleurs/app"
		}
		switch op, arg := d.route(r); {
		case op == "project" && (arg == "1" || arg == "groupe/app"):
			_, _ = io.WriteString(w, d.project(1, path))
		case op == "commit" && slices.Contains([]string{"branches/main", "heads/main", "branches/lot%2F1", "heads/lot%2F1", "tags/v1"}, arg):
			if d.name == "github" {
				_, _ = io.WriteString(w, f.commit)
			} else {
				_, _ = fmt.Fprintf(w, `{"commit":{"id":%q}}`, f.commit)
			}
		case op == "page" && arg == "groupe":
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			size, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
			w.Header().Set("Link", `<https://evil.example/?page=2>; rel="next"`)
			var list []string
			for i := (page-1)*size + 1; i <= min(page*size, int(f.count.Load())); i++ {
				list = append(list, d.project(i, fmt.Sprintf("groupe/app-%d", i)))
			}
			if page == 1 && len(list) > 2 { // l'hôte rend aussi ce qui n'est pas demandé
				list[0], list[1] = d.project(900, "voisin/secret"), d.project(901, "groupe-bis/app")
			}
			_, _ = io.WriteString(w, "["+strings.Join(list, ",")+"]")
		case op == "personal_access_tokens/self":
			_, _ = io.WriteString(w, `{"scopes":["read_api"],"expires_at":"2027-06-01"}`)
		case op == "version":
			_, _ = io.WriteString(w, `{"version":"18.0.0"}`)
		case op == "rate_limit":
			w.Header().Set("X-OAuth-Scopes", f.scopes.Load().(string))
			w.Header().Set("GitHub-Authentication-Token-Expiration", "2027-06-01 10:00:00 UTC")
			w.Header().Set("X-GitHub-Enterprise-Version", "3.18.0")
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *testForge) open(t *testing.T, d forgeDialect, credential bool, projects ...string) (*Host, error) {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "token"), []byte(testToken), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw}), 0o600)
	conn := config.Connection{Kind: config.Git, Provider: d.name, Host: f.Listener.Addr().String(), Projects: projects, CAFile: filepath.Join(dir, "ca.pem")}
	if credential {
		conn.CredentialFile = filepath.Join(dir, "token")
	}
	h, err := Open(conn)
	if err == nil {
		t.Cleanup(h.Close)
	}
	return h, err
}

func errorCode(err error) string {
	var e *policy.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return fmt.Sprint(err)
}

// TestProviderContract : la même suite s'applique à chaque fournisseur (ADR-043).
func TestProviderContract(t *testing.T) {
	ctx := context.Background()
	for _, d := range dialects {
		t.Run(d.name, func(t *testing.T) {
			f := newTestForge(t, d)
			h, err := f.open(t, d, true, "groupe/**")
			if err != nil {
				t.Fatal(err)
			}
			t.Run("projet, références et lecture du commit", func(t *testing.T) {
				for _, key := range []string{"1", "groupe/app"} {
					p, err := h.Project(ctx, key)
					if err != nil || p != (Project{1, "groupe/app", "main"}) {
						t.Fatal(key, p, err)
					}
				}
				p, _ := h.Project(ctx, "1")
				for _, ref := range []string{"refs/heads/main", "refs/heads/lot/1", "refs/tags/v1"} {
					if id, err := h.Commit(ctx, p, ref); err != nil || id != f.commit {
						t.Error(ref, id, err)
					}
				}
				for _, ref := range []string{"refs/heads/absente", "refs/heads/", "refs/pull/1", "main", "heads/main"} {
					if _, err := h.Commit(ctx, p, ref); errorCode(err) != "INVALID_INPUT" {
						t.Error(ref, err)
					}
				}
				s, err := h.Fetch(ctx, p, f.commit, t.TempDir(), 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				r, w := io.Pipe()
				go func() { _, err := s.WriteTar(ctx, w, nobody{}); _ = w.CloseWithError(err) }()
				if head, err := tar.NewReader(r).Next(); err != nil || head.Name != "package.json" {
					t.Error(head, err)
				}
				_, _ = io.Copy(io.Discard, r)
				if _, err := h.Fetch(ctx, p, strings.Repeat("7", 40), t.TempDir(), 1<<20); errorCode(err) != "INVALID_INPUT" {
					t.Error("commit absent", err)
				}
			})
			t.Run("liste locale, même après un renommage", func(t *testing.T) {
				other, _ := f.open(t, d, true, "groupe/autre")
				if _, err := other.Project(ctx, "1"); errorCode(err) != "TARGET_FORBIDDEN" {
					t.Error(err)
				}
				f.renamed.Store(true)
				defer f.renamed.Store(false)
				if _, err := h.Project(ctx, "1"); errorCode(err) != "TARGET_FORBIDDEN" {
					t.Error("dépôt déplacé", err)
				}
			})
			t.Run("découverte paginée, filtrée et bornée", func(t *testing.T) {
				for _, c := range []struct {
					count, limit, want int
					complete           bool
				}{{1, 200, 1, true}, {3, 200, 1, true}, {100, 200, 98, true}, {150, 200, 148, true}, {250, 200, 200, false}, {5000, 1_000_000, 1998, false}} {
					f.count.Store(int64(c.count))
					found, complete, err := h.Discover(ctx, "groupe/**", c.limit)
					if err != nil || len(found) != c.want || complete != c.complete {
						t.Errorf("%+v : %d %v %v", c, len(found), complete, err)
					}
					if slices.ContainsFunc(found, func(p Project) bool { return !strings.HasPrefix(p.Path, "groupe/") }) {
						t.Error("dépôt hors du motif", found[:2])
					}
				}
			})
			t.Run("erreurs classées, jamais recopiées", func(t *testing.T) {
				defer f.code.Store(200)
				for code, want := range map[int64]string{401: "AUTH_INVALID", 403: "AUTH_INVALID", 404: "INVALID_INPUT", 301: "TARGET_FORBIDDEN", 429: "UPSTREAM_429", 503: "UPSTREAM_5XX"} {
					f.code.Store(code)
					_, err := h.Project(ctx, "1")
					if errorCode(err) != want || strings.Contains(err.Error(), testToken) {
						t.Errorf("%d : %v", code, err)
					}
				}
				f.code.Store(200)
				f.limited.Store(true)
				defer f.limited.Store(false)
				var e *policy.Error
				if _, err := h.Project(ctx, "1"); !errors.As(err, &e) || e.Code != "UPSTREAM_429" || !e.Retryable {
					t.Error("limite de débit", err)
				}
			})
			t.Run("droits du jeton", func(t *testing.T) {
				cases := map[string]string{"": "unknown", "read:org, read:user": "none", "repo": "present", "public_repo": "present", "droit_inconnu": "present"}
				if d.name == "gitlab" {
					cases = map[string]string{"": "none"}
				}
				for scopes, want := range cases {
					f.scopes.Store(scopes)
					a, err := h.Access(ctx)
					if err != nil || a.Write != want || a.ExpiresAt == nil || *a.ExpiresAt != "2027-06-01" || a.Version == "" {
						t.Errorf("%q : %+v %v", scopes, a, err)
					}
				}
			})
		})
	}
}

type nobody struct{}

func (nobody) Wants(string) bool      { return false }
func (nobody) Inspect(string, []byte) {}

// Sans jeton : refusé pour GitLab, limité aux dépôts publics pour GitHub.
func TestWithoutToken(t *testing.T) {
	ctx := context.Background()
	gl := newTestForge(t, dialects[0])
	if _, err := gl.open(t, dialects[0], false, "groupe/**"); errorCode(err) != "AUTH_INVALID" {
		t.Error(err)
	}
	gh := newTestForge(t, dialects[1])
	h, err := gh.open(t, dialects[1], false, "groupe/**")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Project(ctx, "groupe/app"); errorCode(err) != "AUTH_INVALID" {
		t.Error("dépôt privé", err)
	}
	gh.public.Store(true)
	p, err := h.Project(ctx, "groupe/app")
	if err != nil {
		t.Fatal(err)
	}
	s, err := h.Fetch(ctx, p, gh.commit, t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if a, err := h.Access(ctx); err != nil || a.Write != "none" || !h.Anonymous() {
		t.Error(a, err)
	}
	if found, _, err := h.Discover(ctx, "groupe/**", 10); err != nil || len(found) != 1 {
		t.Error(found, err)
	}
}

// Seule l'adresse github.com a une API ailleurs, et elle est fixée dans le code.
func TestAPIAddress(t *testing.T) {
	for host, want := range map[string]string{"github.com": "https://api.github.com", "github.example": "https://github.example/api/v3", "github.com.evil.example": "https://github.com.evil.example/api/v3"} {
		if got := (gitHub{}).base(host); got != want {
			t.Error(host, got)
		}
	}
}

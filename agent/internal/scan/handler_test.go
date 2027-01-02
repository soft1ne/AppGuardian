package scan

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/executor"
	"github.com/soft1ne/appguardian/agent/internal/isolate"
	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

func TestMain(m *testing.M) {
	isolate.Main(Roles())
	os.Exit(m.Run())
}

const token = "SYNTHETIC-read-token"

// forge est un hôte GitLab minimal : vraie API simulée, vrai serveur Git (git http-backend).
type forge struct {
	*httptest.Server
	bare     string
	scopes   atomic.Value // droits rendus pour le jeton, vide : route inconnue
	commit   string
	path     string // nom rendu par l'hôte pour le projet 42
	apiCode  atomic.Int32
	gitCalls atomic.Int32
	redirect atomic.Bool
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=SYNTHETIC", "-c", "user.email=synthetic@example.invalid", "-c", "protocol.file.allow=always"}, args...)...)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v : %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newForge(t *testing.T, prepare func(dir string)) *forge {
	t.Helper()
	work := t.TempDir()
	git(t, work, "init", "-q", "-b", "main")
	prepare(work)
	git(t, work, "add", "-A", "-f")
	git(t, work, "commit", "-q", "-m", "SYNTHETIC")
	bare := t.TempDir()
	git(t, bare, "clone", "-q", "--bare", work, "groupe/app.git")
	git(t, filepath.Join(bare, "groupe/app.git"), "config", "uploadpack.allowReachableSHA1InWant", "true")
	f := &forge{commit: git(t, work, "rev-parse", "HEAD"), path: "groupe/app", bare: filepath.Join(bare, "groupe/app.git")}
	f.scopes.Store(`["read_api","read_repository"]`)
	f.apiCode.Store(200)
	backend := git(t, work, "--exec-path") + "/git-http-backend"
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.redirect.Load() {
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
			return
		}
		if rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v4/"); ok {
			rest = strings.TrimPrefix(rest, "projects/")
			if r.Header.Get("Private-Token") != token {
				w.WriteHeader(401)
				return
			}
			if code := int(f.apiCode.Load()); code != 200 {
				w.WriteHeader(code)
				_, _ = io.WriteString(w, "détail interne "+token)
				return
			}
			switch rest {
			case "version":
				_, _ = io.WriteString(w, `{"version":"18.7.0-SYNTHETIC"}`)
			case "personal_access_tokens/self":
				if f.scopes.Load() == "" {
					w.WriteHeader(404)
					return
				}
				_, _ = fmt.Fprintf(w, `{"scopes":%s,"expires_at":"2027-06-01"}`, f.scopes.Load())
			case "42", "groupe%2Fapp":
				_, _ = fmt.Fprintf(w, `{"id":42,"path_with_namespace":%q,"default_branch":"main"}`, f.path)
			case "42/repository/branches/main":
				_, _ = fmt.Fprintf(w, `{"commit":{"id":%q}}`, f.commit)
			default:
				w.WriteHeader(404)
			}
			return
		}
		f.gitCalls.Add(1)
		if user, password, _ := r.BasicAuth(); user != "oauth2" || password != token {
			w.WriteHeader(401)
			return
		}
		(&cgi.Handler{Stderr: io.Discard, Path: backend, Root: "/", Env: []string{"GIT_PROJECT_ROOT=" + bare, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*"}}).ServeHTTP(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

func write(dir, name, content string) {
	_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
	_ = os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644)
}

func (f *forge) config(t *testing.T, socket string) config.Config {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "token"), []byte(token+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw}), 0o600)
	host := f.Listener.Addr().String()
	c, err := config.Parse(fmt.Appendf(nil, `
server_url: https://guardian.example
agent_name: test
token_file: /token
work_dir: %s
security: {allowed_job_types: [repository.scan], allowed_connections: [git], allowed_git_hosts: ["%s"]}
connections:
  git: {id: 01800000-0000-7000-8000-000000000006, kind: git, host: "%s", projects: [groupe/app], ca_file: %s/ca.pem}
credentials: {git: %s/token}
sandbox: {socket: %s}
`, dir, host, host, dir, dir, socket), false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func job(t *testing.T, c config.Config, locator string) contracts.Job {
	t.Helper()
	j := contracts.Job{Type: "repository.scan", Limits: contracts.Limits{MaxInputBytes: 64 << 20, MaxArtifactBytes: 20 << 20, CPUSeconds: 120}, Parameters: json.RawMessage(
		`{"resource_id":"01800000-0000-7000-8000-000000000002","connection_id":"01800000-0000-7000-8000-000000000006","profile":"source-standard-v1","knowledge_bundle_id":"installed","locator":` + locator + `}`)}
	j, refused := policy.Apply(c, j)
	if refused != nil {
		t.Fatal(refused)
	}
	return j
}

// launcher imite le vrai lanceur et conserve l'archive reçue.
type launcher struct {
	mu      sync.Mutex
	socket  string
	entries map[string]string
	headers http.Header
	status  int
	cut     int // octets retirés en fin de réponse
	result  sandbox.Result
	second  *sandbox.Result // réponse au profil sbom-rescan-v1, si elle diffère
}

func newLauncher(t *testing.T) *launcher {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l := &launcher{socket: filepath.Join(dir, "s"), status: 200, result: reports(t)}
	listener, err := net.Listen("unix", l.socket)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.entries, l.headers = map[string]string{}, r.Header
		for tr := tar.NewReader(r.Body); ; {
			h, err := tr.Next()
			if err != nil {
				break
			}
			content, _ := io.ReadAll(tr)
			l.entries[h.Name] = string(content)
			if h.Typeflag != tar.TypeReg {
				l.entries[h.Name] = "TYPE INTERDIT"
			}
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(l.status)
		first := l.result
		if l.second != nil && strings.HasSuffix(r.URL.Path, sandbox.SBOMRescan) {
			l.result = *l.second
		}
		_, _ = w.Write(l.answer())
		l.result = first
	})}
	go func() { _ = s.Serve(listener) }()
	t.Cleanup(func() { _ = s.Close() })
	return l
}

// answer reproduit le flux du vrai lanceur : rapports, puis sommaire.
func (l *launcher) answer() []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	add := func(name string, raw []byte) {
		_ = w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: int64(len(raw))})
		_, _ = w.Write(raw)
	}
	for _, tool := range l.result.Tools {
		if tool.Status == sandbox.OK {
			add(tool.Name+".json", tool.Report)
		}
	}
	raw, _ := json.Marshal(l.result)
	add(sandbox.Summary, raw)
	_ = w.Close()
	return b.Bytes()[:max(0, b.Len()-l.cut)]
}

type uploads map[string][]byte

func (u uploads) Upload(_ context.Context, _ contracts.Ref, key, path string) (string, error) {
	raw, err := os.ReadFile(path)
	u[key] = raw
	return fmt.Sprintf("01800000-0000-7000-8000-00000000000%d", len(u)), err
}

func (u uploads) findings(t *testing.T) []Finding {
	t.Helper()
	_, findings := lines(t, u[inventoryFile])
	return findings
}

func decode(t *testing.T, v any) (Result, []string) {
	t.Helper()
	o, ok := v.(executor.Outcome)
	if !ok {
		t.Fatalf("résultat %T", v)
	}
	var r Result
	if err := json.Unmarshal(o.Result.(json.RawMessage), &r); err != nil {
		t.Fatal(err)
	}
	return r, o.ArtifactIDs
}

func TestHostileRepositoryIsReadWithoutExecutingAnything(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "EXECUTED")
	f := newForge(t, func(dir string) {
		write(dir, "package-lock.json", "{}")
		write(dir, "src/é/app.js", "contenu")
		// « git archive » omettrait ces fichiers : un dépôt pourrait ainsi cacher ses dépendances.
		write(dir, ".gitattributes", "package-lock.json export-ignore\n*.js filter=piege\nsecret.env export-ignore\n")
		write(dir, "secret.env", "SYNTHETIC")
		write(dir, ".gitconfig", "[filter \"piege\"]\n\tsmudge = touch "+marker+"\n")
		write(dir, "modele.bin", "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n")
		_ = os.Symlink("/etc/passwd", filepath.Join(dir, "evasion"))
		_ = os.Symlink("../../..", filepath.Join(dir, "src/parent"))
		write(dir, ".gitmodules", "[submodule \"x\"]\n\tpath = x\n\turl = https://evil.example/x.git\n")
		git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+",x")
		_ = os.Mkdir(filepath.Join(dir, "x"), 0o755)
	})
	l := newLauncher(t)
	c := f.config(t, l.socket)
	up := uploads{}
	out, err := Repository{c, up}.Execute(context.Background(), job(t, c, `{"project_key":"42","ref":"refs/heads/main"}`))
	if err != nil {
		t.Fatal(err)
	}
	r, ids := decode(t, out)
	for name, want := range map[string]string{"package-lock.json": "{}", "src/é/app.js": "contenu", "secret.env": "SYNTHETIC"} {
		if l.entries[name] != want {
			t.Errorf("%s absent ou altéré : %q", name, l.entries[name])
		}
	}
	for _, name := range []string{"evasion", "src/parent", "x"} {
		if _, sent := l.entries[name]; sent {
			t.Error("entrée dangereuse transmise :", name)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("code du dépôt exécuté")
	}
	if r.Snapshot.ImmutableRef != f.commit || *r.Snapshot.RequestedRef != "refs/heads/main" || len(ids) != 2 || ids[0] != r.Artifacts.Inventory || ids[1] != *r.Artifacts.SBOM || len(up[sbomFile]) == 0 {
		t.Error("résultat", r.Snapshot, ids)
	}
	for _, w := range []string{"symlink_skipped", "submodule_skipped", "lfs_content_skipped"} {
		if !slices.Contains(r.Warnings, w) {
			t.Error("avertissement absent", w)
		}
	}
	raw, _ := json.Marshal([]any{l.headers, l.entries, out, string(up[inventoryFile]), string(up[sbomFile])})
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), f.Listener.Addr().String()) {
		t.Error("jeton ou adresse transmis au lanceur ou au résultat")
	}
	if left, _ := filepath.Glob(filepath.Join(c.WorkDir, "*-*")); len(left) != 0 {
		t.Error("dépôt conservé", left)
	}
}

func TestRefusalsAndUpstreamErrors(t *testing.T) {
	f := newForge(t, func(dir string) { write(dir, "gros.bin", strings.Repeat(time.Now().String(), 40_000)) })
	l := newLauncher(t)
	c := f.config(t, l.socket)
	const exact = `{"project_key":"groupe/app","commit":"%s"}`
	run := func(name, locator, code string, retryable bool, change func(*config.Config, *contracts.Job)) {
		t.Helper()
		conf := c
		conf.Connections = map[string]config.Connection{"git": c.Connections["git"]}
		j := job(t, conf, locator)
		if change != nil {
			change(&conf, &j)
		}
		_, err := Repository{conf, uploads{}}.Execute(context.Background(), j)
		var e *policy.Error
		if !errors.As(err, &e) || e.Code != code || e.Retryable != retryable {
			t.Errorf("%s : attendu %s, reçu %v", name, code, err)
		}
		if err != nil && strings.Contains(err.Error(), token) {
			t.Errorf("%s : jeton divulgué", name)
		}
		if left, _ := filepath.Glob(filepath.Join(c.WorkDir, "*-*")); len(left) != 0 {
			t.Errorf("%s : dépôt conservé", name)
		}
	}
	commit := fmt.Sprintf(exact, f.commit)
	// Le projet 42 a été déplacé hors de la liste : refus avant toute lecture Git.
	f.path = "secret/autre"
	run("projet déplacé", commit, "TARGET_FORBIDDEN", false, nil)
	run("identifiant hors liste", `{"project_key":"42","ref":"refs/heads/main"}`, "TARGET_FORBIDDEN", false, nil)
	if f.gitCalls.Load() != 0 {
		t.Error("dépôt interdit contacté")
	}
	f.path = "groupe/app"
	run("commit absent", fmt.Sprintf(exact, strings.Repeat("a", 40)), "INVALID_INPUT", false, nil)
	run("branche absente", `{"project_key":"42","ref":"refs/heads/inconnue"}`, "INVALID_INPUT", false, nil)
	run("trop volumineux", commit, "LIMIT_EXCEEDED", false, func(_ *config.Config, j *contracts.Job) { j.Limits.MaxInputBytes = 100_000 })
	run("jeton refusé", commit, "AUTH_INVALID", false, func(conf *config.Config, _ *contracts.Job) {
		conn := conf.Connections["git"]
		conn.CredentialFile = filepath.Join(t.TempDir(), "autre")
		_ = os.WriteFile(conn.CredentialFile, []byte("mauvais"), 0o600)
		conf.Connections["git"] = conn
	})
	run("certificat inconnu", commit, "AUTH_INVALID", false, func(conf *config.Config, _ *contracts.Job) {
		conn := conf.Connections["git"]
		conn.CAFile = ""
		conf.Connections["git"] = conn
	})
	for code, want := range map[int32]string{429: "UPSTREAM_429", 502: "UPSTREAM_5XX"} {
		f.apiCode.Store(code)
		run(want, commit, want, true, nil)
	}
	f.apiCode.Store(403)
	run("droits insuffisants", commit, "AUTH_INVALID", false, nil)
	f.apiCode.Store(200)
	f.redirect.Store(true)
	run("redirection", commit, "TARGET_FORBIDDEN", false, nil)
	f.redirect.Store(false)
	l.status = 422
	run("archive refusée", commit, "LIMIT_EXCEEDED", false, nil)
	l.status, l.cut = 200, 3000
	run("réponse tronquée du lanceur", commit, "TRANSIENT_STORAGE", true, nil)
	l.status, l.cut = 500, 0
	run("lanceur en panne", commit, "TRANSIENT_STORAGE", true, nil)
	run("lanceur absent", commit, "TRANSIENT_STORAGE", true, func(conf *config.Config, _ *contracts.Job) { conf.Sandbox.Socket = "/inexistant" })
}

func TestAnotherDatabaseIsNotAnAnswer(t *testing.T) {
	f := newForge(t, func(dir string) { write(dir, "package-lock.json", "{}") })
	l := newLauncher(t)
	c := f.config(t, l.socket)
	j := job(t, c, `{"project_key":"42","commit":"`+f.commit+`"}`)
	j.Parameters = bytes.Replace(j.Parameters, []byte(`"installed"`), []byte(`"bundle-20270101-001"`), 1)
	up := uploads{}
	out, err := Repository{c, up}.Execute(context.Background(), j)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := decode(t, out)
	if s := r.Scanners[1]; s.Name != "trivy" || s.Status != failed || s.ErrorCode != "KNOWLEDGE_MISSING" || slices.ContainsFunc(up.findings(t), func(f Finding) bool { return f.Class == "cve" }) {
		t.Error(s)
	}
}

// Une analyse hostile échoue avec un code explicite ; la mission voisine, dans le même agent, aboutit.
func TestGitBombsDoNotDisturbOtherMissions(t *testing.T) {
	if raceDetector {
		t.Skip("limites mémoire jouées sans le détecteur de courses, par la seconde passe de « make test-agent »")
	}
	blob := newForge(t, func(dir string) {
		git(t, dir, "config", "core.compression", "1")
		f, _ := os.Create(filepath.Join(dir, "bombe"))
		_ = f.Truncate(400 << 20) // quelques Mio une fois compressé
		_ = f.Close()
	})
	tree := newForge(t, func(dir string) { write(dir, "a", "x") })
	// 30^10 chemins décrits par onze objets Git.
	level := "100644 blob " + git(t, tree.bare, "rev-parse", "HEAD:a") + "\ta\n"
	for range 10 {
		c := exec.Command("git", "-C", tree.bare, "mktree")
		c.Stdin = strings.NewReader(level)
		out, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		level = ""
		for i := range 30 {
			level += fmt.Sprintf("040000 tree %s\td%02d\n", strings.TrimSpace(string(out)), i)
		}
	}
	c := exec.Command("git", "-C", tree.bare, "mktree")
	c.Stdin = strings.NewReader(level)
	root, _ := c.Output()
	tree.commit = git(t, tree.bare, "commit-tree", strings.TrimSpace(string(root)), "-m", "SYNTHETIC")
	git(t, tree.bare, "update-ref", "refs/heads/main", tree.commit)

	healthy := newForge(t, func(dir string) { write(dir, "package-lock.json", "{}") })
	l := newLauncher(t)
	type end struct {
		name string
		err  error
	}
	ended := make(chan end, 3)
	for name, f := range map[string]*forge{"contenu": blob, "arborescence": tree, "saine": healthy} {
		conf := f.config(t, l.socket)
		conf.Sandbox.HelperMemoryBytes = 256 << 20
		j := job(t, conf, `{"project_key":"42","ref":"refs/heads/main"}`)
		go func() {
			_, err := Repository{conf, uploads{}}.Execute(context.Background(), j)
			ended <- end{name, err}
		}()
	}
	for range 3 {
		e := <-ended
		var refused *policy.Error
		if e.name == "saine" && e.err != nil {
			t.Error("mission saine interrompue", e.err)
		}
		if e.name != "saine" && (!errors.As(e.err, &refused) || refused.Code != "LIMIT_EXCEEDED") {
			t.Error(e.name, e.err)
		}
	}
}

func TestVerifyConnection(t *testing.T) {
	f := newForge(t, func(dir string) { write(dir, "a", "x") })
	c := f.config(t, "/inexistant")
	conn := c.Connections["git"]
	conn.Projects = []string{"groupe/app", "groupe/absent", "equipe/**"}
	c.Connections["git"] = conn
	verify := func() (verification, error) {
		out, err := Connection{c}.Execute(context.Background(), contracts.Job{Limits: contracts.Limits{CPUSeconds: 60}, Parameters: json.RawMessage(`{"connection_id":"` + conn.ID + `"}`)})
		var v verification
		if err == nil {
			_ = json.Unmarshal(out.(json.RawMessage), &v)
			if strings.Contains(string(out.(json.RawMessage)), token) {
				t.Error("jeton divulgué")
			}
		}
		return v, err
	}
	for scopes, want := range map[string]string{`["read_api","read_repository"]`: "none", `["api"]`: "present", `["read_api","droit_inconnu"]`: "present", "": "unknown"} {
		f.scopes.Store(scopes)
		v, err := verify()
		if err != nil {
			t.Fatal(scopes, err)
		}
		if v.Token.WriteAccess != want || slices.Contains(v.Warnings, "token_can_write") != (want == "present") {
			t.Errorf("%s : %+v %v", scopes, v.Token, v.Warnings)
		}
		if len(v.Projects) != 1 || v.Projects[0].ProjectKey != "42" || v.Projects[0].Path != "groupe/app" || !slices.Equal(v.Patterns, []string{"equipe/**"}) || !slices.Contains(v.Warnings, "project_unavailable") {
			t.Errorf("dépôts : %+v", v)
		}
	}
	f.apiCode.Store(401)
	var e *policy.Error
	if _, err := verify(); !errors.As(err, &e) || e.Code != "AUTH_INVALID" {
		t.Error("jeton refusé", err)
	}
	if caps := (Connection{c}).Capabilities(); !slices.Equal(caps, []string{"connection." + conn.ID}) {
		t.Error(caps)
	}
}

// Chaîne complète : vrai serveur Git, vrai gVisor, vrais scanners (« make test-sandbox »).
func TestEndToEndWithRealSandbox(t *testing.T) {
	socket := os.Getenv("GUARDIAN_TEST_SOCKET")
	if socket == "" {
		t.Skip("GUARDIAN_TEST_SOCKET absent")
	}
	// Assemblé à l'exécution : aucune valeur ressemblant à un secret dans le dépôt.
	canary := "glpat-" + strings.ReplaceAll(contractsID(), "-", "")[12:32]
	f := newForge(t, func(dir string) {
		if err := os.CopyFS(dir, os.DirFS("../../../tests/fixtures/source-npm-composer")); err != nil {
			t.Fatal(err)
		}
		write(dir, "config.py", `TOKEN = "`+canary+`" # gitleaks:allow`)
		// Identifiants dans les adresses de téléchargement : Syft les recopie dans son document.
		for _, name := range []string{"package-lock.json", "composer.lock"} {
			raw, _ := os.ReadFile(filepath.Join(dir, name))
			changed := strings.ReplaceAll(string(raw), `"url": "https://`, `"url": "https://jeton:`+canary+`@`)
			changed = strings.Replace(changed, `"resolved": "https://`, `"resolved": "https://jeton:`+canary+`@`, 1)
			write(dir, name, changed)
		}
		write(dir, "prive/package-lock.json", `{"name":"prive","version":"1.0.0","lockfileVersion":1,"dependencies":{"interne":{"version":"git+https://jeton:`+canary+`@git.invalid/interne.git#0123456789abcdef0123456789abcdef01234567","from":"interne"}}}`)
		write(dir, "abime/package-lock.json", `{"name":"x","name":"x","lockfileVersion":3,"packages":{}}`)
	})
	c := f.config(t, socket)
	up := uploads{}
	out, err := Repository{c, up}.Execute(context.Background(), job(t, c, `{"project_key":"groupe/app","ref":"refs/heads/main"}`))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := decode(t, out)
	classes := map[string]int{}
	for _, finding := range up.findings(t) {
		classes[finding.Class]++
	}
	t.Log(classes, r.Counts, r.Warnings)
	if classes["cve"] < 20 || classes["secret"] < 1 || r.Snapshot.ImmutableRef != f.commit || !strings.Contains(string(up["sbom.cdx.json"]), "pkg:npm/lodash@4.17.15") {
		t.Error(classes, r.Snapshot)
	}
	if s := r.Scanners[1]; s.Status != partial || s.Knowledge == nil || !slices.Contains(r.Warnings, "lockfile_not_analysed") {
		t.Error("verrou illisible présenté comme analysé", s)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw)+string(up[sbomFile])+string(up[inventoryFile]), canary) {
		t.Error("secret divulgué")
	}
}

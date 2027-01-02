package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/soft1ne/pereniq/agent/internal/api"
	"github.com/soft1ne/pereniq/agent/internal/config"
	"github.com/soft1ne/pereniq/agent/internal/contracts"
	"github.com/soft1ne/pereniq/agent/internal/deps"
	"github.com/soft1ne/pereniq/agent/internal/executor"
	"github.com/soft1ne/pereniq/agent/internal/isolate"
	"github.com/soft1ne/pereniq/agent/internal/lease"
	"github.com/soft1ne/pereniq/agent/internal/policy"
	"github.com/soft1ne/pereniq/agent/internal/remediate"
	"github.com/soft1ne/pereniq/agent/internal/sandbox"
	"github.com/soft1ne/pereniq/agent/internal/testforge"
)

func TestMain(m *testing.M) {
	roles := remediate.Roles()
	maps.Copy(roles, Roles())
	isolate.Main(roles)
	os.Exit(m.Run())
}

const (
	connection  = "01800000-0000-7000-8000-000000000006"
	remediation = "01800000-0000-7000-8000-000000000001"
	artifact    = "01800000-0000-7000-8000-000000000003"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/fixtures/correction-npm-composer/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// fixedLock est ce que npm écrit vraiment pour lodash 4.17.21 (relevé par scripts/test-resolver.sh).
func fixedLock(lock string) string {
	return strings.NewReplacer(`"lodash": "4.17.20"`, `"lodash": "4.17.21"`, `"version": "4.17.20"`, `"version": "4.17.21"`, "lodash-4.17.20.tgz", "lodash-4.17.21.tgz",
		"sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA==", "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==").Replace(lock)
}

// store garde les artefacts en mémoire, comme le ferait le serveur.
type store map[string][]byte

func (s store) Upload(_ context.Context, _ contracts.Ref, key, path string) (string, error) {
	raw, err := os.ReadFile(path)
	s[key] = raw
	return map[string]string{"change-set.json": artifact}[key] + map[string]string{"correctif.diff": "01800000-0000-7000-8000-000000000004"}[key], err
}

func (s store) Download(_ context.Context, _ contracts.Ref, _, path, sum string, _ int64) error {
	if deps.Sum(s["change-set.json"]) != sum {
		return errors.New("empreinte")
	}
	return os.WriteFile(path, s["change-set.json"], 0o600)
}

type scene struct {
	t      *testing.T
	forge  *testforge.Forge
	config config.Config
	store  store
	params map[string]any
}

// newScene prépare une correction avec le vrai code de l'agent ; seul le résolveur est remplacé par la réponse relevée de npm.
func newScene(t *testing.T, kind string, app bool, extra map[string]string) *scene {
	t.Helper()
	files := map[string]string{"front/package.json": fixture(t, "front/package.json"), "front/package-lock.json": fixture(t, "front/package-lock.json"), "README.md": "SYNTHETIC\n"}
	maps.Copy(files, extra)
	s := &scene{t: t, forge: testforge.New(t, kind, files), store: store{}}
	conn := s.forge.Connection(connection, app)
	conn.Targets = []config.Target{{Project: testforge.Path, Branch: "main"}}
	s.prepare(conn, files["front/package-lock.json"], "42", s.forge.Commit, remediation)
	return s
}

func (s *scene) prepare(conn config.Connection, lock, key, commit, id string) {
	t := s.t
	t.Helper()
	s.config.Connections = map[string]config.Connection{"forge": conn}
	s.config.Security.AllowedConnections, s.config.Security.AllowedGitHosts = []string{"forge"}, []string{conn.Host}
	s.config.WorkDir, s.config.Sandbox.HelperMemoryBytes, s.config.Registries = t.TempDir(), 768<<20, deps.PublicRegistries
	s.config.Resolver.Socket = filepath.Join(t.TempDir(), "r.sock")
	l, err := net.Listen("unix", s.config.Resolver.Socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(sandbox.Resolved{State: sandbox.Solved, Lock: []byte(fixedLock(lock))})
	})}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	s.params = map[string]any{"connection_id": connection, "locator": map[string]any{"project_key": key, "commit": commit, "ref": "refs/heads/main"}, "remediation_id": id, "revision": 1,
		"ecosystem": "npm", "package": "lodash", "from": []string{"4.17.20"}, "to": "4.17.21"}
	var out struct {
		Outcome  string
		Reason   string
		Proposal struct {
			Digest string `json:"content_digest"`
			Files  []deps.File
		}
	}
	result, err := remediate.Resolve{Config: s.config, Store: s.store}.Execute(t.Context(), s.job())
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(result.(executor.Outcome).Result.(json.RawMessage), &out)
	if out.Outcome != "proposed" || len(out.Proposal.Files) != 2 {
		t.Fatalf("correction non préparée : %+v", out)
	}
	s.params["content_digest"] = out.Proposal.Digest
	s.announce()
}

func (s *scene) announce() {
	raw := s.store["change-set.json"]
	maps.Copy(s.params, map[string]any{"change_set_artifact_id": artifact, "change_set_sha256": deps.Sum(raw), "change_set_size_bytes": len(raw), "approved_at": "2027-01-02T10:00:00Z",
		"summary": map[string]int{"fixed": 4, "remaining": 1, "changed": 1}})
}

func (s *scene) job() contracts.Job {
	raw, _ := json.Marshal(s.params)
	j := contracts.Job{Parameters: raw}
	j.Limits.MaxInputBytes, j.Limits.MaxArtifactBytes, j.Limits.CPUSeconds = 64<<20, 20<<20, 60
	return j
}

func (s *scene) publish(renew func() (api.LeaseState, error)) (Receipt, error) {
	conn := s.config.Connections["forge"]
	conn.Write = true
	s.config.Connections["forge"] = conn
	if renew == nil {
		renew = func() (api.LeaseState, error) { return api.LeaseState{}, nil }
	}
	h := Handler{s.config, s.store, func(context.Context, contracts.Ref, string) (api.LeaseState, error) { return renew() }}
	out, err := h.Execute(s.t.Context(), s.job())
	var r Receipt
	if err == nil {
		err = json.Unmarshal(out.(json.RawMessage), &r)
	}
	return r, err
}

func code(err error) string {
	var e *policy.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestAnApprovedChangeBecomesADraftAndNothingElse(t *testing.T) {
	for _, x := range []struct {
		kind    string
		app     bool
		noDraft bool
	}{{"gitlab", false, false}, {"github", false, false}, {"github", true, false}, {"github", false, true}} {
		t.Run(x.kind+map[bool]string{true: " app"}[x.app]+map[bool]string{true: " sans brouillon"}[x.noDraft], func(t *testing.T) {
			t.Parallel()
			s := newScene(t, x.kind, x.app, nil)
			s.forge.NoDraft = x.noDraft
			r, err := s.publish(nil)
			if err != nil {
				t.Fatal(err)
			}
			refs := s.forge.Refs()
			if r.Outcome != "created" || r.TargetMoved || len(refs) != 2 || refs["refs/heads/main"] != s.forge.Commit || refs["refs/heads/"+r.Branch] != r.Commit || r.Branch != "pereniq/lodash-4-17-21-01800000-r1" {
				t.Fatalf("%+v %v", r, refs)
			}
			// Un seul commit, sur la base exacte, et deux fichiers.
			if got := s.forge.Git(s.forge.Bare, "diff", "--name-only", s.forge.Commit, r.Commit); got != "front/package-lock.json\nfront/package.json" {
				t.Error(got)
			}
			if got := s.forge.Git(s.forge.Bare, "rev-list", "--count", s.forge.Commit+".."+r.Commit); got != "1" {
				t.Error(got)
			}
			s.forge.Git(s.forge.Bare, "fsck", "--strict")
			if len(s.forge.Requests) != 1 {
				t.Fatal(s.forge.Requests)
			}
			q := s.forge.Requests[0]
			if text, _ := json.Marshal(q); !strings.Contains(string(text), "risque de régression n'est pas évalué") || !strings.Contains(string(text), s.params["content_digest"].(string)) {
				t.Error("description", string(text))
			}
			if x.kind == "github" && (q["base"] != "main" || q["draft"] == x.noDraft || q["maintainer_can_modify"] != false) {
				t.Error(q)
			}
			for _, w := range s.forge.Writes {
				if w != "POST /api/v3/repos/groupe/app/pulls" && w != "POST /api/v3/app/installations/9/access_tokens" {
					t.Error("écriture inattendue :", w)
				}
			}
			if x.app {
				raw, _ := json.Marshal(s.forge.AppDemand)
				if string(raw) != `{"permissions":{"contents":"write","metadata":"read","pull_requests":"write"},"repositories":["app"]}` {
					t.Error(string(raw))
				}
			}
			// Rejouer après une coupure : même commit, rien de réécrit, aucune seconde demande.
			again, err := s.publish(func() (api.LeaseState, error) { t.Error("aucune écriture à confirmer"); return api.LeaseState{}, nil })
			if err != nil || again.Outcome != "already_present" || again.Commit != r.Commit || len(s.forge.Requests) != 1 {
				t.Error(again, err)
			}
			// L'observation, avec un droit de lecture, voit la même chose.
			conn := s.config.Connections["forge"]
			conn.Write = false
			s.config.Connections["forge"] = conn
			seen, err := remediate.Observe{Config: s.config}.Execute(t.Context(), s.job())
			if err != nil || !strings.Contains(string(seen.(json.RawMessage)), `"state":"open"`) || !strings.Contains(string(seen.(json.RawMessage)), r.Commit) {
				t.Error(string(seen.(json.RawMessage)), err)
			}
		})
	}
}

// Une proposition envoyée avant le changement de nom (ADR-045) est retrouvée telle quelle : ni seconde branche, ni seconde demande.
func TestAProposalMadeUnderTheFormerNameIsRecognised(t *testing.T) {
	for _, kind := range []string{"gitlab", "github"} {
		for _, opened := range []bool{true, false} {
			if kind == "gitlab" && !opened {
				continue // GitLab crée les deux en une seule écriture
			}
			t.Run(fmt.Sprintf("%s demande ouverte %v", kind, opened), func(t *testing.T) {
				t.Parallel()
				s := newScene(t, kind, false, nil)
				r, err := s.publish(nil)
				if err != nil {
					t.Fatal(err)
				}
				// L'hôte est remis dans l'état laissé par l'ancienne version, commit compris.
				const former = "appguardian/lodash-4-17-21-01800000-r1"
				git := func(args ...string) string { return s.forge.Git(s.forge.Bare, args...) }
				body := strings.ReplaceAll(git("cat-file", "commit", r.Commit), "Pereniq <pereniq@noreply.invalid>", "AppGuardian <appguardian@noreply.invalid>")
				body = strings.ReplaceAll(body, "Proposé par Pereniq après", "Proposé par AppGuardian après") + "\n"
				path := filepath.Join(t.TempDir(), "commit")
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				commit := git("hash-object", "-t", "commit", "-w", path)
				git("update-ref", "refs/heads/"+former, commit)
				git("update-ref", "-d", "refs/heads/"+r.Branch)
				if opened {
					q := s.forge.Requests[0]
					q["head"], q["branch"], q["commit"] = former, former, commit
				} else {
					s.forge.Requests = nil
				}
				again, err := s.publish(nil)
				want := map[bool]string{true: "already_present", false: "created"}[opened]
				if err != nil || again.Outcome != want || again.Branch != former || again.Commit != commit || commit == r.Commit || len(s.forge.Requests) != 1 || len(s.forge.Refs()) != 2 {
					t.Fatal(again, commit, err, s.forge.Refs(), s.forge.Requests)
				}
				conn := s.config.Connections["forge"]
				conn.Write = false
				s.config.Connections["forge"] = conn
				seen, err := remediate.Observe{Config: s.config}.Execute(t.Context(), s.job())
				if err != nil {
					t.Fatal(err)
				}
				if text := string(seen.(json.RawMessage)); !strings.Contains(text, former) || !strings.Contains(text, commit) || !strings.Contains(text, `"state":"open"`) {
					t.Error(text)
				}
			})
		}
	}
}

// Sous l'ancien nom aussi, un autre contenu n'est jamais pris pour le nôtre.
func TestAForeignBranchUnderTheFormerNameIsAConflict(t *testing.T) {
	s := newScene(t, "gitlab", false, nil)
	s.forge.Git(s.forge.Bare, "update-ref", "refs/heads/appguardian/lodash-4-17-21-01800000-r1", s.forge.Commit)
	if _, err := s.publish(nil); code(err) != "BRANCH_CONFLICT" || len(s.forge.Refs()) != 2 || len(s.forge.Requests) != 0 {
		t.Error(err, s.forge.Refs())
	}
}

// La branche est arrivée, pas la demande : reprendre l'ouvre, sans rien réécrire, et seulement si rien n'a changé.
func TestAMissingRequestIsOpenedOnRetry(t *testing.T) {
	for _, x := range []struct {
		name string
		want string
		act  func(*scene)
		stop bool
	}{{"reprise", "", func(*scene) {}, false}, {"base avancée", "REVISION_CHANGED", func(s *scene) { s.forge.Advance(map[string]string{"README.md": "SYNTHETIC 2"}) }, false}, {"arrêt demandé", "CANCELLED", func(*scene) {}, true}} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t, "github", false, nil)
			s.forge.FailPulls = true
			if _, err := s.publish(nil); code(err) != "UPSTREAM_5XX" {
				t.Fatal(err)
			}
			branches := s.forge.Refs()
			s.forge.FailPulls = false
			x.act(s)
			r, err := s.publish(func() (api.LeaseState, error) { return api.LeaseState{CancelRequested: x.stop}, nil })
			if x.want != "" {
				if (code(err) != x.want && !(x.stop && errors.Is(err, lease.ErrCancelled))) || len(s.forge.Requests) != 0 {
					t.Fatal(err, s.forge.Requests)
				}
				return
			}
			if err != nil || r.Outcome != "created" || r.Number == nil || len(s.forge.Requests) != 1 || !maps.Equal(branches, s.forge.Refs()) {
				t.Fatal(r, err, s.forge.Requests)
			}
		})
	}
}

func TestThePatchAppliesWithGit(t *testing.T) {
	s := newScene(t, "gitlab", false, nil)
	dir := t.TempDir()
	s.forge.Git(dir, "clone", "-q", s.forge.Bare, "copie")
	_ = os.WriteFile(filepath.Join(dir, "p.diff"), s.store["correctif.diff"], 0o600)
	s.forge.Git(filepath.Join(dir, "copie"), "apply", "--check", "../p.diff")
	s.forge.Git(filepath.Join(dir, "copie"), "apply", "../p.diff")
	var set deps.ChangeSet
	_ = json.Unmarshal(s.store["change-set.json"], &set)
	for _, f := range set.Files {
		if raw, _ := os.ReadFile(filepath.Join(dir, "copie", f.Path)); string(raw) != f.Content {
			t.Error(f.Path, "différent une fois le correctif appliqué")
		}
	}
}

// Un serveur compromis signe tout ce qu'il veut : empreintes, tailles et approbation sont cohérentes. Le publicateur refuse quand même.
func TestACompromisedServerCannotPublishSomethingElse(t *testing.T) {
	for name, change := range map[string]func(*deps.ChangeSet){
		"script ajouté au manifeste": func(c *deps.ChangeSet) {
			i := slices.IndexFunc(c.Files, func(f deps.File) bool { return strings.HasSuffix(f.Path, "package.json") })
			c.Files[i].Content = strings.Replace(c.Files[i].Content, `"private": true`, `"private": true, "scripts2": {"x": "id"}`, 1)
		},
		"autre registre dans le verrou": func(c *deps.ChangeSet) {
			i := slices.IndexFunc(c.Files, func(f deps.File) bool { return strings.HasSuffix(f.Path, "lock.json") })
			c.Files[i].Content = strings.Replace(c.Files[i].Content, "https://registry.npmjs.org/lodash", "https://evil.example/lodash", 1)
		},
		"empreinte d'un autre paquet": func(c *deps.ChangeSet) {
			i := slices.IndexFunc(c.Files, func(f deps.File) bool { return strings.HasSuffix(f.Path, "lock.json") })
			c.Files[i].Content = strings.Replace(c.Files[i].Content, "sha512-miQKw5", "sha512-AAAAAA", 1)
		},
		"base inventée": func(c *deps.ChangeSet) { c.Files[0].Before = deps.Sum([]byte("x")) },
		"fichier de CI": func(c *deps.ChangeSet) { c.Files[0].Path = ".github/workflows/ci.yml" },
		"autre fichier": func(c *deps.ChangeSet) { c.Files[0].Path = "README.md" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t, "gitlab", false, nil)
			var set deps.ChangeSet
			_ = json.Unmarshal(s.store["change-set.json"], &set)
			change(&set)
			for i := range set.Files {
				set.Files[i].After = deps.Sum([]byte(set.Files[i].Content))
			}
			s.store["change-set.json"], _ = json.Marshal(set)
			s.params["content_digest"] = deps.Digest(set.Files)
			s.announce()
			if _, err := s.publish(nil); code(err) != "LOCAL_POLICY_DENIED" && code(err) != "INVALID_INPUT" {
				t.Error(err)
			}
			if refs := s.forge.Refs(); len(refs) != 1 {
				t.Error("écriture effectuée", refs)
			}
		})
	}
}

func TestEveryConditionIsCheckedAgainBeforeWriting(t *testing.T) {
	workflow := func(on, body string) map[string]string {
		return map[string]string{".github/workflows/ci.yml": "on: " + on + "\njobs: {a: {steps: [{run: " + body + "}]}}\n"}
	}
	allow := func(s *scene) {
		s.forge.Protected = false
		c := s.config.Connections["forge"]
		c.Targets[0].AllowUnprotected = true
	}
	for name, x := range map[string]struct {
		kind   string
		files  map[string]string
		before func(*scene)
		renew  func() (api.LeaseState, error)
		want   string
	}{
		"témoin sans protection, double accord": {"github", workflow("pull_request", "'true'"), allow, nil, "created"},
		"branche cible avancée":                 {"gitlab", nil, func(s *scene) { s.forge.Advance(map[string]string{"x": "1"}) }, nil, "REVISION_CHANGED"},
		"branche cible avancée pendant l'envoi": {"gitlab", nil, func(s *scene) {
			done := false
			s.forge.BeforePush = func() {
				if !done {
					done = true
					s.forge.Git(s.forge.Bare, "update-ref", "refs/heads/pereniq/lodash-4-17-21-01800000-r1", s.forge.Commit)
				}
			}
		}, nil, "AUTH_INVALID"},
		"branche déjà prise": {"gitlab", nil, func(s *scene) {
			s.forge.Git(s.forge.Bare, "update-ref", "refs/heads/pereniq/lodash-4-17-21-01800000-r1", s.forge.Commit)
		}, nil, "BRANCH_CONFLICT"},
		"dépôt absent des cibles":    {"gitlab", nil, func(s *scene) { s.config.Connections["forge"].Targets[0].Project = "groupe/autre" }, nil, "LOCAL_POLICY_DENIED"},
		"autre branche cible":        {"gitlab", nil, func(s *scene) { s.config.Connections["forge"].Targets[0].Branch = "develop" }, nil, "LOCAL_POLICY_DENIED"},
		"branche cible non protégée": {"gitlab", nil, func(s *scene) { s.forge.Protected = false }, nil, "LOCAL_POLICY_DENIED"},
		"pull_request_target":        {"github", workflow("[push, pull_request_target]", "'true'"), nil, nil, "LOCAL_POLICY_DENIED"},
		"workflow illisible":         {"github", map[string]string{".github/workflows/a.yaml": "on: [\n"}, nil, nil, "LOCAL_POLICY_DENIED"},
		"secrets sans protection":    {"github", workflow("pull_request", "echo ${{ secrets.DEPLOY }}"), allow, nil, "LOCAL_POLICY_DENIED"},
		"arrêt d'urgence":            {"gitlab", nil, nil, func() (api.LeaseState, error) { return api.LeaseState{CancelRequested: true}, nil }, "annulée"},
		"bail perdu":                 {"gitlab", nil, nil, func() (api.LeaseState, error) { return api.LeaseState{}, errors.New("409") }, "perdu"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t, x.kind, false, x.files)
			if x.before != nil {
				x.before(s)
			}
			main := s.forge.Refs()["refs/heads/main"]
			r, err := s.publish(x.renew)
			got := r.Outcome + code(err)
			if errors.Is(err, lease.ErrCancelled) {
				got = "annulée"
			} else if errors.Is(err, lease.ErrLost) {
				got = "perdu"
			}
			if got != x.want {
				t.Errorf("%s attendu, obtenu %q (%v)", x.want, got, err)
			}
			if s.forge.Refs()["refs/heads/main"] != main || (x.want != "created" && len(s.forge.Requests) > 0) {
				t.Error("effet inattendu", s.forge.Refs(), s.forge.Requests)
			}
			if left, _ := os.ReadDir(s.config.WorkDir); len(left) > 0 {
				t.Error("espace de travail non vidé")
			}
		})
	}
}

func TestAnAppTokenWithMoreRightsIsNotUsed(t *testing.T) {
	s := newScene(t, "github", true, nil)
	s.forge.AppGrant = map[string]string{"contents": "write", "administration": "write"}
	if _, err := s.publish(nil); code(err) != "AUTH_INVALID" || len(s.forge.Refs()) != 1 {
		t.Error(err)
	}
}

// Le code qui écrit ne se trouve que dans le publicateur, et aucun des deux ne contient de quoi fusionner.
func TestOnlyThePublisherCanWrite(t *testing.T) {
	list := func(program string) string {
		out, err := exec.Command("go", "list", "-deps", "../../cmd/"+program).Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if !strings.Contains(list("pereniq-publisher"), "agent/internal/publish\n") {
		t.Fatal("témoin")
	}
	for _, p := range []string{"pereniq-agent", "pereniq-sandbox", "pereniq-relay", "pereniq-cli"} {
		if strings.Contains(list(p), "agent/internal/publish\n") {
			t.Error(p, "contient le code d'écriture")
		}
	}
	for _, dir := range []string{".", "../source", "../remediate"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			raw, _ := os.ReadFile(f)
			if !strings.HasSuffix(f, "_test.go") && (strings.Contains(string(raw), `/merge"`) || strings.Contains(string(raw), "MethodPut") || strings.Contains(string(raw), "MethodPatch") || strings.Contains(string(raw), "MethodDelete") || strings.Contains(string(raw), "merge_when")) {
				t.Error(f, "contient un appel de fusion ou de réglage")
			}
		}
	}
}

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/api"
	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
	"github.com/soft1ne/appguardian/agent/internal/policy"
)

const conf = `
server_url: https://guardian.example
agent_name: test
token_file: /token
concurrency: 2
shutdown_grace: 20s
security:
  allowed_job_types: [repository.scan, repository.discover, image.scan, diagnostic.ping]
  allowed_connections: [git, registre]
  allowed_git_hosts: [git.example]
  allowed_registry_hosts: [registre.example]
connections:
  git: {id: 01800000-0000-7000-8000-000000000006, kind: git, host: git.example, projects: [groupe/app, outils/**]}
  registre: {id: 01800000-0000-7000-8000-000000000007, kind: registry, host: registre.example}
  hors-liste: {id: 01800000-0000-7000-8000-000000000008, kind: git, host: interdit.example}
`

// fake est un serveur en mémoire ; l'horloge est celle de synctest.
type fake struct {
	mu        sync.Mutex
	queue     [][]byte
	calls     []string
	start     func() error
	renew     func() (bool, error)
	complete  func() error
	claim     func() error
	heartbeat func() (api.AgentState, error)
	rotate    func() (contracts.Secret, error)
	expiry    time.Time
	token     contracts.Secret
	immediate bool
}

func (f *fake) log(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf(format, args...))
}
func (f *fake) has(call string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.calls, call)
}
func (f *fake) count(prefix string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}
func (f *fake) lease(cancel bool) api.LeaseState {
	now := time.Now()
	return api.LeaseState{ServerTime: now, LeaseExpiresAt: now.Add(90 * time.Second), HardDeadlineAt: now.Add(900 * time.Second), CancelRequested: cancel}
}
func (f *fake) SetToken(t contracts.Secret)                      { f.mu.Lock(); f.token = t; f.mu.Unlock() }
func (f *fake) Rotate(context.Context) (contracts.Secret, error) { f.log("rotate"); return f.rotate() }
func (f *fake) Heartbeat(_ context.Context, _ string, _ []string, _ int, active []string, _ api.Database) (api.AgentState, error) {
	f.log("beat %d", len(active))
	if f.heartbeat != nil {
		return f.heartbeat()
	}
	return api.AgentState{DesiredState: "active", TokenExpiresAt: time.Now().Add(720 * time.Hour), ServerTime: time.Now()}, nil
}
func (f *fake) Claim(ctx context.Context, _, _ []string, wait time.Duration) ([]byte, error) {
	f.log("claim")
	if f.claim != nil {
		if err := f.claim(); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	if len(f.queue) > 0 {
		raw := f.queue[0]
		f.queue = f.queue[1:]
		f.mu.Unlock()
		return raw, nil
	}
	f.mu.Unlock()
	if f.immediate {
		return nil, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(wait):
		return nil, nil
	}
}
func (f *fake) Start(context.Context, contracts.Ref) (api.LeaseState, error) {
	f.log("start")
	if f.start != nil {
		if err := f.start(); err != nil {
			return api.LeaseState{}, err
		}
	}
	return f.lease(false), nil
}
func (f *fake) Renew(context.Context, contracts.Ref, string) (api.LeaseState, error) {
	f.log("renew")
	if f.renew != nil {
		cancel, err := f.renew()
		return f.lease(cancel), err
	}
	return f.lease(false), nil
}
func (f *fake) Complete(_ context.Context, _ contracts.Ref, result any, _ []string) error {
	f.log("complete")
	if f.complete != nil {
		return f.complete()
	}
	return nil
}
func (f *fake) Fail(_ context.Context, _ contracts.Ref, code string, retryable bool, detail string) error {
	f.log("fail %s %v", code, retryable)
	return nil
}

type memory struct {
	saved contracts.Secret
	err   error
}

func (m *memory) Save(t contracts.Secret) error {
	if m.err == nil {
		m.saved = t
	}
	return m.err
}

type handler struct {
	kind string
	run  func(context.Context) (any, error)
	n    int
	mu   sync.Mutex
}

func (h *handler) Type() string                 { return h.kind }
func (h *handler) Capabilities() []string       { return []string{h.kind + ".v1"} }
func (h *handler) Validate(contracts.Job) error { return nil }
func (h *handler) Execute(ctx context.Context, _ contracts.Job) (any, error) {
	h.mu.Lock()
	h.n++
	h.mu.Unlock()
	return h.run(ctx)
}
func (h *handler) ran() int { h.mu.Lock(); defer h.mu.Unlock(); return h.n }

func mission(kind string, parameters map[string]any, change func(map[string]any)) []byte {
	now := time.Now().UTC()
	doc := map[string]any{
		"protocol_version": 1, "schema_version": 1, "job_id": "01800000-0000-7000-8000-000000000004", "attempt_id": "01800000-0000-7000-8000-000000000005",
		"generation": 1, "type": kind, "lease_token": "lse_SYNTHETIC_canary_000000000000000000000000000", "required_capabilities": []string{},
		"lease_expires_at": now.Add(90 * time.Second).Format(time.RFC3339), "hard_deadline_at": now.Add(900 * time.Second).Format(time.RFC3339), "server_time": now.Format(time.RFC3339),
		"parameters": parameters, "limits": map[string]any{"max_input_bytes": 1000, "max_artifact_bytes": 1000, "cpu_seconds": 60},
	}
	if change != nil {
		change(doc)
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func ping() []byte {
	return mission("diagnostic.ping", map[string]any{"nonce": "SYNTHETIC_nonce_0001"}, nil)
}

func scan(change func(map[string]any)) []byte {
	p := map[string]any{
		"resource_id": "01800000-0000-7000-8000-000000000002", "connection_id": "01800000-0000-7000-8000-000000000006", "profile": "source-standard-v1", "knowledge_bundle_id": "b1",
		"locator": map[string]any{"project_key": "groupe/app", "commit": strings.Repeat("a", 40)},
	}
	if change != nil {
		change(p)
	}
	return mission("repository.scan", p, nil)
}

type run struct {
	api   *fake
	store *memory
	stop  context.CancelFunc
	done  chan error
	logs  *bytes.Buffer
}

func begin(t *testing.T, f *fake, handlers ...Handler) *run {
	t.Helper()
	c, err := config.Parse([]byte(conf), false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	r := &run{api: f, store: &memory{}, stop: stop, done: make(chan error, 1), logs: &bytes.Buffer{}}
	a := &Agent{Config: c, API: f, Store: r.store, Handlers: handlers, Version: "test", Log: slog.New(slog.NewJSONHandler(r.logs, nil))}
	go func() { r.done <- a.Run(ctx) }()
	return r
}

func (r *run) finish(t *testing.T, want error) {
	t.Helper()
	r.stop()
	if err := <-r.done; !errors.Is(err, want) {
		t.Fatalf("fin : %v, attendu %v", err, want)
	}
	if strings.Contains(r.logs.String(), "canary") {
		t.Fatal("jeton de bail dans les journaux")
	}
}

func ok(d time.Duration) func(context.Context) (any, error) {
	return func(ctx context.Context) (any, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(d):
			return map[string]any{"schema_version": 1}, nil
		}
	}
}

// AC-08 : refus local avant start ; le handler, seul point pouvant lancer un processus, n'est jamais appelé.
func TestAC08LocalRefusalsNeverReachAHandler(t *testing.T) {
	param := func(k string, v any) func(map[string]any) { return func(p map[string]any) { p[k] = v } }
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"commande dans les paramètres": {scan(param("command", "id")), "SCHEMA_UNSUPPORTED"},
		"script à la racine":           {mission("repository.scan", map[string]any{}, param("script", "rm -rf /")), "SCHEMA_UNSUPPORTED"},
		"url de rappel":                {scan(param("callback_url", "https://x.example")), "SCHEMA_UNSUPPORTED"},
		"type inconnu":                 {mission("shell.exec", map[string]any{}, nil), "SCHEMA_UNSUPPORTED"},
		"version de schéma inconnue":   {mission("diagnostic.ping", map[string]any{"nonce": "SYNTHETIC_nonce_0001"}, param("schema_version", 2)), "SCHEMA_UNSUPPORTED"},
		"protocole inconnu":            {mission("diagnostic.ping", map[string]any{"nonce": "SYNTHETIC_nonce_0001"}, param("protocol_version", 2)), "SCHEMA_UNSUPPORTED"},
		"type non autorisé":            {mission("connection.verify", map[string]any{"connection_id": "01800000-0000-7000-8000-000000000006"}, nil), "LOCAL_POLICY_DENIED"},
		// Le schéma ne voit que le dernier « locator » ; un décodeur naïf fusionnerait les deux.
		"clé dupliquée fusionnée":   {bytes.Replace(scan(nil), []byte(`"locator":{`), []byte(`"locator":{"project_key":"a b;$(id)","ref":"refs/heads/x y"},"locator":{`), 1), "SCHEMA_UNSUPPORTED"},
		"clé dupliquée à la racine": {bytes.Replace(scan(nil), []byte(`"type":`), []byte(`"type":"diagnostic.ping","type":`), 1), "SCHEMA_UNSUPPORTED"},
		"périmètre = URL":           {discover("scope_id", "https://evil.example/api"), "TARGET_FORBIDDEN"},
		"périmètre = traversée":     {discover("scope_id", "groupe/../../admin"), "TARGET_FORBIDDEN"},
		"périmètre encodé":          {discover("scope_id", "groupe%2f..%2fadmin"), "TARGET_FORBIDDEN"},
		"curseur = URL":             {discover("cursor", "https://169.254.169.254/latest"), "TARGET_FORBIDDEN"},
		"curseur = injection":       {discover("cursor", "x\r\nHost: evil"), "TARGET_FORBIDDEN"},
		"traversée de répertoire":   {scan(param("locator", map[string]any{"project_key": "../../etc/passwd", "commit": strings.Repeat("a", 40)})), "TARGET_FORBIDDEN"},
		"chemin absolu":             {scan(param("locator", map[string]any{"project_key": "/etc/passwd", "commit": strings.Repeat("a", 40)})), "TARGET_FORBIDDEN"},
		"ref piégée":                {scan(param("locator", map[string]any{"project_key": "a", "ref": "refs/heads/../../x"})), "TARGET_FORBIDDEN"},
		"dépôt hors liste locale":   {scan(param("locator", map[string]any{"project_key": "groupe/autre", "commit": strings.Repeat("a", 40)})), "TARGET_FORBIDDEN"},
		"préfixe trompeur":          {scan(param("locator", map[string]any{"project_key": "outils-prives/app", "commit": strings.Repeat("a", 40)})), "TARGET_FORBIDDEN"},
		"connexion inconnue":        {scan(param("connection_id", "01800000-0000-7000-8000-00000000ffff")), "TARGET_FORBIDDEN"},
		"hôte hors allowlist":       {scan(param("connection_id", "01800000-0000-7000-8000-000000000008")), "TARGET_FORBIDDEN"},
		"mauvaise nature d'hôte":    {scan(param("connection_id", "01800000-0000-7000-8000-000000000007")), "TARGET_FORBIDDEN"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &fake{queue: [][]byte{c.raw}}
				handlers := []*handler{{kind: "repository.scan", run: ok(0)}, {kind: "diagnostic.ping", run: ok(0)}, {kind: "repository.discover", run: ok(0)}}
				r := begin(t, f, handlers[0], handlers[1], handlers[2])
				synctest.Wait()
				if !f.has("fail "+c.want+" false") || f.count("fail") != 1 {
					t.Errorf("attendu %s : %v", c.want, f.calls)
				}
				if f.has("start") || handlers[0].ran()+handlers[1].ran()+handlers[2].ran() != 0 {
					t.Error("la mission a démarré")
				}
				r.finish(t, nil)
			})
		})
	}
	// Témoin positif : la mission conforme correspondante s'exécute.
	synctest.Test(t, func(t *testing.T) {
		f := &fake{queue: [][]byte{scan(nil)}}
		h := &handler{kind: "repository.scan", run: ok(0)}
		r := begin(t, f, h)
		synctest.Wait()
		if h.ran() != 1 || !f.has("complete") {
			t.Error(f.calls)
		}
		r.finish(t, nil)
	})
}

func discover(key, value string) []byte {
	return mission("repository.discover", map[string]any{"connection_id": "01800000-0000-7000-8000-000000000006", "scope_id": "groupe/projets"}, func(d map[string]any) {
		d["parameters"].(map[string]any)[key] = value
	})
}

// Le handler reçoit le minimum entre limites demandées et limites locales (dossier 5.5).
func TestLocalLimitsAlwaysWin(t *testing.T) {
	c, err := config.Parse([]byte(strings.Replace(conf, "security:\n", "security:\n  max_input_bytes: 1000\n", 1)), false)
	if err != nil {
		t.Fatal(err)
	}
	raw := mission("repository.discover", map[string]any{"connection_id": "01800000-0000-7000-8000-000000000006", "scope_id": "groupe"}, func(d map[string]any) {
		d["limits"] = map[string]any{"max_input_bytes": 1 << 32, "max_artifact_bytes": 7, "cpu_seconds": 1}
	})
	job, _, err := contracts.ParseJob(raw)
	if err != nil {
		t.Fatal(err)
	}
	bounded, refused := policy.Apply(c, job)
	if refused != nil || bounded.Limits.MaxInputBytes != 1000 || bounded.Limits.MaxArtifactBytes != 7 {
		t.Fatal(refused, bounded.Limits)
	}
}

func TestConcurrencyIsBoundedLocally(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{queue: [][]byte{ping(), ping(), ping()}}
		h := &handler{kind: "diagnostic.ping", run: ok(10 * time.Second)}
		r := begin(t, f, h)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if h.ran() != 2 || f.count("claim") != 2 {
			t.Error("plus de deux missions ou demande sans place libre", h.ran(), f.calls)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if h.ran() != 3 {
			t.Error(h.ran())
		}
		r.finish(t, nil)
	})
}

func TestOutcomes(t *testing.T) {
	conflict := func(code string) error { return &api.Problem{Status: 409, Code: code} }
	failures := 0
	cases := map[string]struct {
		f       *fake
		run     func(context.Context) (any, error)
		after   time.Duration
		want    string
		without string
	}{
		"bail perdu : rien n'est publié":   {&fake{renew: func() (bool, error) { return false, conflict("LEASE_LOST") }}, ok(time.Hour), 30 * time.Second, "renew", "fail"},
		"résultat après perte : abandonné": {&fake{renew: func() (bool, error) { return false, conflict("LEASE_LOST") }}, func(ctx context.Context) (any, error) { <-ctx.Done(); return map[string]any{}, nil }, 30 * time.Second, "renew", "complete"},
		"annulation : accusé":              {&fake{renew: func() (bool, error) { return true, nil }}, ok(time.Hour), 30 * time.Second, "fail CANCELLED false", "complete"},
		"annulation vue au retour":         {&fake{complete: func() error { return conflict("CANCELLATION_REQUESTED") }}, ok(0), time.Second, "fail CANCELLED false", ""},
		"échéance dure":                    {&fake{}, ok(time.Hour), 900 * time.Second, "fail LIMIT_EXCEEDED false", "complete"},
		"erreur classée":                   {&fake{}, func(context.Context) (any, error) { return nil, &policy.Error{Code: "UPSTREAM_5XX", Retryable: true} }, time.Second, "fail UPSTREAM_5XX true", "complete"},
		"panique":                          {&fake{}, func(context.Context) (any, error) { panic("canary") }, time.Second, "fail INVALID_INPUT false", "complete"},
		"erreur brute expurgée":            {&fake{}, func(context.Context) (any, error) { return nil, errors.New("canary") }, time.Second, "fail INVALID_INPUT false", "complete"},
		"start refusé":                     {&fake{start: func() error { return conflict("LEASE_LOST") }}, ok(0), time.Second, "start", "complete"},
		"résultat hors contrat":            {&fake{complete: func() error { return &api.Problem{Status: 422} }}, ok(0), time.Second, "fail SCHEMA_UNSUPPORTED false", ""},
		"quota atteint à l'envoi": {&fake{}, func(context.Context) (any, error) {
			return nil, &api.Problem{Status: 409, Code: "STORAGE_QUOTA_EXCEEDED"}
		}, time.Second, "fail STORAGE_QUOTA_EXCEEDED false", "complete"},
		"quota atteint, autre statut": {&fake{}, func(context.Context) (any, error) {
			return nil, &api.Problem{Status: 422, Code: "STORAGE_QUOTA_EXCEEDED"}
		}, time.Second, "fail STORAGE_QUOTA_EXCEEDED false", "complete"},
		"artefact refusé":         {&fake{}, func(context.Context) (any, error) { return nil, &api.Problem{Status: 413, Code: "PAYLOAD_TOO_LARGE"} }, time.Second, "fail INVALID_INPUT false", "complete"},
		"autre conflit : silence": {&fake{complete: func() error { return conflict("INVALID_STATE") }}, ok(0), time.Second, "complete", "fail"},
		"complete rejoué sur coupure": {&fake{complete: func() error {
			if failures++; failures < 3 {
				return errors.New("connexion coupée")
			}
			return nil
		}}, ok(0), 5 * time.Second, "complete", "fail"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c.f.queue = [][]byte{ping()}
				h := &handler{kind: "diagnostic.ping", run: c.run}
				r := begin(t, c.f, h)
				time.Sleep(c.after)
				synctest.Wait()
				if !c.f.has(c.want) || (c.without != "" && c.f.count(c.without) != 0) {
					t.Error(c.f.calls)
				}
				r.finish(t, nil)
			})
		})
	}
	if failures != 3 {
		t.Errorf("complete rejoué %d fois", failures)
	}
}

func TestGracefulShutdown(t *testing.T) {
	for name, c := range map[string]struct {
		work time.Duration
		want string
		took time.Duration
	}{
		"draine dans la fenêtre":  {10 * time.Second, "complete", 9 * time.Second},
		"rend la mission au-delà": {time.Hour, "fail WORKER_LOST true", 20 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &fake{queue: [][]byte{ping()}}
				r := begin(t, f, &handler{kind: "diagnostic.ping", run: ok(c.work)})
				time.Sleep(time.Second)
				stopped := time.Now()
				r.finish(t, nil)
				if !f.has(c.want) || time.Since(stopped) != c.took {
					t.Error(time.Since(stopped), f.calls)
				}
				claims := f.count("claim")
				time.Sleep(time.Minute)
				if f.count("claim") != claims {
					t.Error("demande de mission après l'arrêt")
				}
			})
		})
	}
}

func TestRevokedIdentityStopsEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var revoked atomic.Bool
		f := &fake{queue: [][]byte{ping()}}
		f.heartbeat = func() (api.AgentState, error) {
			if revoked.Load() {
				return api.AgentState{}, &api.Problem{Status: 401}
			}
			return api.AgentState{DesiredState: "active", ServerTime: time.Now(), TokenExpiresAt: time.Now().Add(720 * time.Hour)}, nil
		}
		r := begin(t, f, &handler{kind: "diagnostic.ping", run: ok(time.Hour)})
		time.Sleep(time.Second)
		synctest.Wait()
		revoked.Store(true)
		if err := <-r.done; !errors.Is(err, ErrUnauthorized) {
			t.Fatal(err)
		}
		if f.count("complete")+f.count("fail") != 0 {
			t.Error(f.calls)
		}
	})
}

func TestRotationRetriesQuicklyAndPersistsBeforeExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		next, attempts := contracts.Secret("agt_nouveau"), 0
		f := &fake{expiry: time.Now().Add(5 * 24 * time.Hour)}
		f.heartbeat = func() (api.AgentState, error) {
			return api.AgentState{DesiredState: "active", ServerTime: time.Now(), TokenExpiresAt: f.expiry}, nil
		}
		f.rotate = func() (contracts.Secret, error) {
			if attempts++; attempts < 3 {
				return "", errors.New("réponse perdue")
			}
			f.expiry = time.Now().Add(30 * 24 * time.Hour)
			return next, nil
		}
		r := begin(t, f)
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if r.store.saved != next || f.token != next {
			t.Error("jeton non renouvelé dans les 120 s de recouvrement", f.calls)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if attempts != 3 {
			t.Error("rotations inutiles", attempts)
		}
		r.finish(t, nil)
	})
}

func TestPauseAndClaimBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		desired := "paused"
		f := &fake{}
		f.heartbeat = func() (api.AgentState, error) {
			return api.AgentState{DesiredState: desired, ServerTime: time.Now(), TokenExpiresAt: time.Now().Add(720 * time.Hour)}, nil
		}
		r := begin(t, f, &handler{kind: "diagnostic.ping", run: ok(0)})
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := f.count("claim"); n > 2 {
			t.Error("demandes pendant la pause", n)
		}
		r.finish(t, nil)

		f = &fake{claim: func() error { return &api.Problem{Status: 503} }}
		r = begin(t, f, &handler{kind: "diagnostic.ping", run: ok(0)})
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := f.count("claim"); n < 10 || n > 30 {
			t.Error("recul progressif absent", n)
		}
		r.finish(t, nil)

		// Serveur sans place d'attente : réponses vides immédiates.
		f = &fake{immediate: true}
		r = begin(t, f, &handler{kind: "diagnostic.ping", run: ok(0)})
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := f.count("claim"); n < 6 || n > 13 {
			t.Error("le serveur saturé est martelé", n)
		}
		r.finish(t, nil)
	})
}

// Sans handler compilé (binaire de production de la phase 2), l'agent ne demande rien.
func TestWithoutHandlerNothingIsClaimed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{queue: [][]byte{ping()}}
		r := begin(t, f)
		time.Sleep(time.Minute)
		synctest.Wait()
		if f.count("claim") != 0 || f.count("beat") < 2 {
			t.Error(f.calls)
		}
		r.finish(t, nil)
	})
}

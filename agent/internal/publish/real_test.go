//go:build publish

package publish

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/soft1ne/appguardian/agent/internal/config"
	"github.com/soft1ne/appguardian/agent/internal/remediate"
	"github.com/soft1ne/appguardian/agent/internal/source"
)

// Publication sur un vrai hôte, avec un dépôt jetable qui contient tests/fixtures/correction-npm-composer sur main.
// PUBLISH_PROVIDER (gitlab ou github), PUBLISH_HOST, PUBLISH_REPOSITORY, PUBLISH_CREDENTIAL_FILE ; facultatifs : PUBLISH_CA,
// PUBLISH_APP_ID et PUBLISH_INSTALLATION_ID, PUBLISH_ALLOW_UNPROTECTED=1. Voir tests/github/README.md.
func TestRealPublication(t *testing.T) {
	env := func(name string) string {
		v := os.Getenv("PUBLISH_" + name)
		if v == "" {
			t.Fatalf("PUBLISH_%s absent", name)
		}
		return v
	}
	ctx, repository := t.Context(), env("REPOSITORY")
	id := func(name string) int64 { n, _ := strconv.ParseInt(os.Getenv("PUBLISH_"+name), 10, 64); return n }
	conn := config.Connection{ID: connection, Kind: config.Git, Provider: env("PROVIDER"), Host: env("HOST"), Projects: []string{repository}, CredentialFile: env("CREDENTIAL_FILE"), CAFile: os.Getenv("PUBLISH_CA"),
		App: config.App{ID: id("APP_ID"), InstallationID: id("INSTALLATION_ID")}}
	git, err := source.Open(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer git.Close()
	p, err := git.Project(ctx, repository)
	if err != nil {
		t.Fatal(err)
	}
	head, err := git.Branch(ctx, p, "main")
	if err != nil || head == nil {
		t.Fatal(head, err)
	}
	protected := "inconnue"
	if head.Protected != nil {
		protected = strconv.FormatBool(*head.Protected)
	}
	t.Logf("dépôt %s, main protégée : %s", conn.Provider, protected)
	s := &scene{t: t, store: store{}}
	s.prepare(conn, fixture(t, "front/package-lock.json"), source.ProjectKey(p), head.Commit, newID())
	with := func(targets ...config.Target) {
		c := s.config.Connections["forge"]
		c.Targets = targets
		s.config.Connections["forge"] = c
	}
	with(config.Target{Project: repository + "-autre", Branch: "main"})
	if _, err := s.publish(nil); code(err) != "LOCAL_POLICY_DENIED" {
		t.Fatal("dépôt absent de la liste locale :", err)
	}
	with(config.Target{Project: repository, Branch: "main"})
	r, err := s.publish(nil)
	if head.Protected == nil || !*head.Protected {
		if code(err) != "LOCAL_POLICY_DENIED" {
			t.Fatal("branche non protégée, sans accord local :", err)
		}
		t.Log("branche non protégée : refusé sans accord local")
		if os.Getenv("PUBLISH_ALLOW_UNPROTECTED") != "1" {
			return
		}
		with(config.Target{Project: repository, Branch: "main", AllowUnprotected: true})
		r, err = s.publish(nil)
	}
	if err != nil || r.Outcome != "created" {
		t.Fatal(r, err)
	}
	after, err := git.Branch(ctx, p, "main")
	if err != nil || after.Commit != head.Commit || r.TargetMoved {
		t.Error("main a bougé", after, err)
	}
	made, err := git.Branch(ctx, p, r.Branch)
	if err != nil || made == nil || made.Commit != r.Commit {
		t.Error(made, err)
	}
	request, err := git.Request(ctx, p, r.Branch)
	if err != nil || request == nil || request.State != "open" || request.Commit == nil || *request.Commit != r.Commit {
		t.Fatal(request, err)
	}
	t.Logf("demande n° %d ouverte, brouillon : %v, branche %s", request.Number, request.Draft, r.Branch)
	if again, err := s.publish(nil); err != nil || again.Outcome != "already_present" || again.Commit != r.Commit {
		t.Error("reprise", again, err)
	}
	c := s.config.Connections["forge"]
	c.Write = false
	s.config.Connections["forge"] = c
	seen, err := remediate.Observe{Config: s.config}.Execute(ctx, s.job())
	if err != nil {
		t.Fatal(err)
	}
	if text := string(seen.(json.RawMessage)); !strings.Contains(text, `"state":"open"`) || !strings.Contains(text, r.Commit) {
		t.Error(text)
	}
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x70, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

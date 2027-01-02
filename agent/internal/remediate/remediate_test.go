package remediate

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soft1ne/pereniq/agent/internal/config"
	"github.com/soft1ne/pereniq/agent/internal/contracts"
	"github.com/soft1ne/pereniq/agent/internal/deps"
	"github.com/soft1ne/pereniq/agent/internal/scan"
)

func files(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, p := range []string{"front/package.json", "front/package-lock.json", "api/composer.json", "api/composer.lock"} {
		raw, err := os.ReadFile("../../../tests/fixtures/correction-npm-composer/" + p)
		if err != nil {
			t.Fatal(err)
		}
		out[p] = raw
	}
	return out
}

func TestTheAgentFindsTheFilesItself(t *testing.T) {
	q := base{Target: Target{Ecosystem: "npm", Package: "lodash", From: []string{"4.17.20"}, To: "4.17.21"}, Registries: deps.PublicRegistries}
	run := func(f map[string][]byte, change func(*base)) located {
		t.Helper()
		one := q
		one.Dir = t.TempDir()
		if change != nil {
			change(&one)
		}
		out, err := locate(one, f)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	all := files(t)
	if got := run(all, nil); got.Blocked != nil || len(got.Folders) != 1 || got.Folders[0] != (folder{"front/", true, ""}) {
		t.Fatalf("%+v %+v", got, got.Blocked)
	}
	if got := run(all, func(b *base) {
		b.Target = Target{Ecosystem: "composer", Package: "guzzlehttp/psr7", From: []string{"2.4.3"}, To: "2.4.5"}
	}); got.Folders[0] != (folder{"api/", false, "8.1.0"}) {
		t.Errorf("%+v", got)
	}
	reason := func(got located) string {
		if got.Blocked == nil {
			return ""
		}
		return got.Blocked.Reason
	}
	copies := map[string][]byte{}
	for _, d := range []string{"a/", "b/", "c/", "d/", "e/", "f/"} {
		copies[d+"package.json"], copies[d+"package-lock.json"] = all["front/package.json"], all["front/package-lock.json"]
	}
	hostile := map[string][]byte{"package.json": []byte(`{"dependencies":{"lodash":"git+ssh://git@evil.example/x.git"}}`), "package-lock.json": all["front/package-lock.json"]}
	for want, got := range map[string]located{
		"too_many_locations":   run(copies, nil),
		"package_not_found":    run(all, func(b *base) { b.Target.From = []string{"1.0.0"} }),
		"lockfile_unsupported": run(map[string][]byte{"yarn.lock": []byte("lodash@^4:\n")}, nil),
		"source_not_allowed":   run(hostile, nil),
	} {
		if reason(got) != want {
			t.Errorf("%s attendu : %+v", want, got.Blocked)
		}
	}
	if got := run(map[string][]byte{"a b/package.json": all["front/package.json"], "a b/package-lock.json": all["front/package-lock.json"]}, nil); reason(got) != "package_not_found" || !slices.Contains(got.Warnings, "folder_name_unsupported") {
		t.Errorf("%+v", got)
	}
}

func TestWorkflowsAreReportedNeverAssumed(t *testing.T) {
	for raw, want := range map[string]string{
		"on: pull_request": "",
		"on: [push, pull_request]\nx: ${{ secrets.GITHUB_TOKEN }}":             "",
		"on: {pull_request_target: {}}":                                        PullRequestTarget,
		"'on':\n  pull_request:\nx: ${{ secrets.NPM }}":                        RequestSecrets,
		"on: push\nx: ${{ secrets.NPM }}":                                      PushSecrets,
		"on: {push: {branches: [main]}}\nx: ${{ secrets.NPM }}":                "",
		"on: {push: {branches: ['**']}}\nx: ${{ secrets.NPM }}":                PushSecrets,
		"on: {push: {branches-ignore: [main]}}\njobs: {a: {secrets: inherit}}": PushSecrets,
		"on: {push: {tags: ['v*']}}\nx: ${{ secrets.NPM }}":                    "",
		"on: {push: {branches: [main]}}\nx: ${{ secrets['NPM'] }}\ny: pereniq": "",
		"on: {push: {branches: [pereniq/x]}}\nx: ${{ secrets.NPM }}":           PushSecrets,
		"on: {push: {branches: [appguardian/x]}}\nx: ${{ secrets.NPM }}":       PushSecrets,
		"jobs: {}": Unreadable, "on: [": Unreadable, "": Unreadable,
	} {
		if got := strings.Join(Effects(map[string][]byte{".github/workflows/x.yml": []byte(raw)}), ","); got != want {
			t.Errorf("%q : %q", raw, got)
		}
	}
	if got := Effects(map[string][]byte{"docs/.github/workflows/x.yml": []byte("on: pull_request_target")}); len(got) != 0 {
		t.Error(got)
	}
}

func TestComparisonNeedsTheSameCompleteKnowledge(t *testing.T) {
	finding := func(id, name, version string) scan.Finding {
		return scan.Finding{RuleID: id, Severity: "high", Component: &scan.Package{Name: name, Version: version}}
	}
	k := &scan.Knowledge{BundleID: "b1", UpdatedAt: time.Now()}
	before := scan.Assessment{State: "complete", Version: "1", Knowledge: k, Findings: []scan.Finding{finding("CVE-1", "a", "1"), finding("CVE-1", "a", "1"), finding("CVE-2", "b", "1")}}
	after := scan.Assessment{State: "complete", Version: "1", Knowledge: k, Findings: []scan.Finding{finding("CVE-2", "b", "1"), finding("CVE-3", "c", "1")}}
	after.Findings[1].FixedVersions = []string{"2"}
	got := compare(before, after)
	if v := got.Vulnerabilities; got.Analysis.State != "complete" || v.Before != 2 || v.After != 2 || v.Fixed[0].ID != "CVE-1" || v.Remaining[0].ID != "CVE-2" || v.Introduced[0].ID != "CVE-3" || !slices.Equal(v.Introduced[0].FixedVersions, []string{"2"}) {
		t.Fatalf("%+v", got.Vulnerabilities)
	}
	after.Knowledge = &scan.Knowledge{BundleID: "b2"}
	if got := compare(before, after); got.Analysis.State != "error" || got.Vulnerabilities != nil {
		t.Error("bases différentes comparées")
	}
	after.Knowledge, after.State = k, "partial"
	if compare(before, after).Analysis.State != "partial" {
		t.Error("verrou non lu ignoré")
	}
	after.State, after.Knowledge = "error", nil
	if compare(before, after).Analysis.State != "error" {
		t.Error("panne ignorée")
	}
}

func TestBranchNames(t *testing.T) {
	for _, x := range []struct{ name, version, want string }{
		{"@Scope/Lib.js", "1.2.3-beta.1", "pereniq/scope-lib-js-1-2-3-beta-1-01800000-r2"}, {strings.Repeat("a", 90), "1.0.0", "pereniq/" + strings.Repeat("a", 50) + "-1-0-0-01800000-r2"},
	} {
		if got := Branch(Target{RemediationID: "01800000-0000-7000-8000-000000000001", Revision: 2, Package: x.name, To: x.version}); got != x.want {
			t.Error(got)
		}
	}
}

// Le serveur reçoit « v3.3.7 » de Trivy ; les verrous se comparent sans préfixe.
func TestComposerVersionPrefixIsNotADifference(t *testing.T) {
	c := config.Config{WorkDir: t.TempDir(), Connections: map[string]config.Connection{"g": {ID: "c", Kind: config.Git, Host: "h"}}}
	c.Security.AllowedConnections, c.Security.AllowedGitHosts = []string{"g"}, []string{"h"}
	p, _, _, release, err := Prepare(c, contracts.Job{Parameters: []byte(`{"connection_id":"c","ecosystem":"composer","package":"twig/twig","from":["v3.3.7"],"to":"3.32.1"}`)})
	defer release()
	if err != nil || !slices.Equal(p.Target.From, []string{"3.3.7"}) {
		t.Fatal(p.Target, err)
	}
}

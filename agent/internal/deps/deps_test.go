package deps

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

const sha = "sha512-SYNTHETIC0000000000000000000000000000000000000000000000000000000000000000000000000000=="

func npmPair(manifest string, packages map[string]any) Pair {
	var root map[string]any
	_ = json.Unmarshal([]byte(manifest), &root)
	packages[""] = root
	lock, _ := json.Marshal(map[string]any{"name": "x", "lockfileVersion": 3, "requires": true, "packages": packages})
	return Pair{[]byte(manifest), lock}
}

func npmPkg(name, version string, extra ...any) map[string]any {
	base := name[strings.LastIndex(name, "/")+1:]
	out := map[string]any{"version": version, "resolved": "https://registry.npmjs.org/" + name + "/-/" + base + "-" + version + ".tgz", "integrity": sha}
	for i := 0; i < len(extra); i += 2 {
		out[extra[i].(string)] = extra[i+1]
	}
	return out
}

const shop = "{\n  \"name\": \"x\",\n  \"dependencies\": {\n    \"lodash\": \"^4.17.20\",\n    \"parent\": \"1.0.0\"\n  }\n}\n"

func shopLock(lodash string, extra ...any) map[string]any {
	return map[string]any{"node_modules/lodash": npmPkg("lodash", lodash, extra...), "node_modules/parent": npmPkg("parent", "1.0.0", "dependencies", map[string]string{"lodash": "^4.0.0"})}
}

func reason(err error) string {
	var b *Blocked
	if errors.As(err, &b) {
		return b.Reason
	}
	return ""
}

func TestOnlyTheRequestedChangeIsAccepted(t *testing.T) {
	before := npmPair(shop, shopLock("4.17.20"))
	good := strings.Replace(shop, "^4.17.20", "^4.17.21", 1)
	check := func(after Pair) Report {
		t.Helper()
		r, err := Check("npm", "lodash", []string{"4.17.20"}, "4.17.21", before, after, PublicRegistries)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := check(npmPair(good, shopLock("4.17.21")))
	if len(r.Violations) > 0 || !r.Reached || !r.Direct || len(r.Changes.Changed) != 1 || r.Changes.Changed[0] != (Move{"lodash", "4.17.20", "4.17.21"}) {
		t.Fatalf("témoin : %+v", r)
	}
	with := func(key string, v any) map[string]any { l := shopLock("4.17.21"); l[key] = v; return l }
	other := strings.Replace(good, "1.0.0", "1.0.1", 1)
	rootLock := func() Pair {
		p := npmPair(good, shopLock("4.17.21"))
		p.Lock = []byte(strings.Replace(string(p.Lock), `"requires":true`, `"requires":true,"overrides":{"a":"b"}`, 1))
		return p
	}
	for want, after := range map[string]Pair{
		"manifest_changed_beyond_target": npmPair(strings.Replace(good, `"name": "x"`, `"name": "x", "scripts": {"postinstall": "id"}`, 1), shopLock("4.17.21")),
		"lock_differs_from_manifest":     {[]byte(good), before.Lock},
		"lock_source_not_allowed":        npmPair(good, with("node_modules/evil", map[string]any{"version": "1.0.0", "resolved": "https://evil.example/evil/-/evil-1.0.0.tgz", "integrity": sha})),
		"same_version_different_content": npmPair(good, with("node_modules/parent", npmPkg("parent", "1.0.0", "integrity", strings.Replace(sha, "SYNTH", "OTHER", 1)))),
		"version_lowered":                npmPair(good, with("node_modules/parent", npmPkg("parent", "0.9.0"))),
		"lock_changed_beyond_packages":   rootLock(),
	} {
		if r := check(after); !slices.Contains(r.Violations, want) {
			t.Errorf("%s attendu : %v", want, r.Violations)
		}
	}
	if r := check(npmPair(other, shopLock("4.17.21"))); !slices.Contains(r.Violations, "manifest_changed_beyond_target") {
		t.Error("autre contrainte modifiée", r.Violations)
	}
	// Une copie vulnérable qui reste ailleurs dans l'arbre : la correction n'est pas atteinte.
	if r := check(npmPair(good, with("node_modules/parent/node_modules/lodash", npmPkg("lodash", "4.17.20")))); r.Reached {
		t.Error("ancienne copie ignorée")
	}
	r = check(npmPair(good, with("node_modules/new", npmPkg("new", "1.0.0", "hasInstallScript", true))))
	if len(r.Changes.InstallScripts) != 1 || len(r.Changes.Added) != 1 {
		t.Errorf("script d'installation : %+v", r.Changes)
	}
	// Un script qui apparaît sans changement de version n'est pas un simple avertissement.
	if r := check(npmPair(good, with("node_modules/parent", npmPkg("parent", "1.0.0", "hasInstallScript", true)))); !slices.Contains(r.Violations, "same_version_different_content") {
		t.Error("script apparu à version égale")
	}
}

func TestForeignSourcesAreRefused(t *testing.T) {
	lock := func() map[string]any { return map[string]any{"node_modules/a": npmPkg("a", "1.0.0")} }
	if _, err := Read("npm", npmPair(`{"dependencies":{"a":"^1.0.0 || ~2.1 - 3"}}`, lock()), PublicRegistries); err != nil {
		t.Fatal("témoin", err)
	}
	for _, spec := range []string{"https://evil.example/a.tgz", "git+ssh://git@h/a.git", "user/repo", "file:../a", "npm:b@1.0.0", "latest", "workspace:*", "link:../a"} {
		if _, err := Read("npm", npmPair(`{"dependencies":{"a":"`+spec+`"}}`, lock()), PublicRegistries); reason(err) != BadSource {
			t.Error(spec, err)
		}
	}
	for name, entry := range map[string]any{
		"lien":             map[string]any{"link": true, "resolved": "packages/a"},
		"alias":            npmPkg("a", "1.0.0", "name", "b"),
		"autre paquet":     npmPkg("a", "1.0.0", "resolved", "https://registry.npmjs.org/b/-/b-1.0.0.tgz"),
		"hôte voisin":      npmPkg("a", "1.0.0", "resolved", "https://registry.npmjs.org.evil.example/a/-/a-1.0.0.tgz"),
		"remontée":         npmPkg("a", "1.0.0", "resolved", "https://registry.npmjs.org/a/-/../../b/-/b.tgz"),
		"sans empreinte":   npmPkg("a", "1.0.0", "integrity", ""),
		"sans résolution":  npmPkg("a", "1.0.0", "resolved", ""),
		"faux groupé":      npmPkg("a", "1.0.0", "resolved", "", "inBundle", true),
		"empreinte fausse": npmPkg("a", "1.0.0", "integrity", "sha512-x y"),
	} {
		if _, err := Read("npm", npmPair(`{"dependencies":{"a":"1.0.0"}}`, map[string]any{"node_modules/a": entry}), PublicRegistries); reason(err) != BadSource {
			t.Error(name, err)
		}
	}
	if _, err := Read("npm", npmPair(`{"workspaces":["p/*"]}`, lock()), PublicRegistries); reason(err) != Workspaces {
		t.Error("espaces de travail", err)
	}
	for name, raw := range map[string]string{
		"v1": `{"lockfileVersion":1,"dependencies":{}}`, "clé répétée": `{"lockfileVersion":3,"lockfileVersion":3,"packages":{"":{}}}`,
		"copie v2 divergente": `{"lockfileVersion":2,"packages":{"":{}},"dependencies":{"evil":{"version":"1.0.0","resolved":"https://evil.example/x.tgz"}}}`, "vide": ``, "suite": `{"lockfileVersion":3,"packages":{"":{}}} {}`,
	} {
		if _, err := Read("npm", Pair{[]byte(`{}`), []byte(raw)}, PublicRegistries); err == nil {
			t.Error(name, "accepté")
		}
	}
	// Miroir interne : admis seulement s'il est déclaré.
	mirror := npmPair(`{}`, map[string]any{"node_modules/a": npmPkg("a", "1.0.0", "resolved", "https://miroir.example/npm/a/-/a-1.0.0.tgz")})
	if _, err := Read("npm", mirror, Registries{NPM: []string{"https://miroir.example/npm/"}}); err != nil {
		t.Error(err)
	}
}

func TestEditKeepsTheStyleAndTheRestOfTheFile(t *testing.T) {
	for from, to := range map[string]string{"^1.0.0": "^2.1.0", "~1.0.0": "~2.1.0", "1.0.0": "2.1.0", ">=1.0.0": "^2.1.0", "*": "2.1.0"} {
		raw := "{\r\n\t\"a\" : { \"b/c\":\"9\" },\n  \"require\": {\"b\\/c\" :  \"" + from + "\"}}"
		out, direct, err := Edit("composer", []byte(raw), "b/c", "2.1.0")
		if err != nil || !direct || string(out) != strings.Replace(raw, `"`+from+`"`, `"`+to+`"`, 1) {
			t.Errorf("%s : %s %v", from, out, err)
		}
	}
	if out, direct, err := Edit("npm", []byte(`{}`), "x", "1.0.0"); direct || err != nil || string(out) != `{}` {
		t.Error("indirecte modifiée")
	}
	// Deux occurrences identiques : on refuse de deviner laquelle compte.
	for _, raw := range []string{`{"dependencies":{"x":"1"},"overrides":{"x":"1"}}`, `{"dependencies":{"x":"1"},"peerDependencies":{"x":"1"}}`, `{"dependencies":{"\u0078":"1"}}`} {
		if _, _, err := Edit("npm", []byte(raw), "x", "2.0.0"); reason(err) != Ambiguous {
			t.Error(raw, err)
		}
	}
}

func TestComposer(t *testing.T) {
	read := func(f string) []byte {
		raw, err := os.ReadFile("../../../tests/fixtures/correction-npm-composer/api/" + f)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	p := Pair{read("composer.json"), read("composer.lock")}
	tree, err := Read("composer", p, PublicRegistries)
	if err != nil || len(tree) < 5 {
		t.Fatal(err, len(tree))
	}
	if r, err := Check("composer", "twig/twig", []string{"3.3.7"}, "3.3.8", p, p, PublicRegistries); err != nil || !slices.Equal(r.Violations, []string{"lock_differs_from_manifest", "manifest_changed_beyond_target"}) && !slices.Equal(r.Violations, []string{"manifest_changed_beyond_target"}) || r.Reached {
		t.Error(r, err)
	}
	lock := func(old, fresh string) Pair {
		return Pair{p.Manifest, []byte(strings.Replace(string(p.Lock), old, fresh, 1))}
	}
	for name, bad := range map[string]Pair{
		"dépôt ajouté":   {[]byte(`{"repositories":[{"type":"vcs","url":"https://evil.example"}]}`), p.Lock},
		"branche":        {[]byte(`{"require":{"a/b":"dev-main"}}`), p.Lock},
		"alias":          {[]byte(`{"require":{"a/b":"dev-main as 1.0.0"}}`), p.Lock},
		"notification":   lock("https://packagist.org/downloads/", "https://evil.example/"),
		"archive http":   lock(`"url": "https://api.github.com`, `"url": "http://api.github.com`),
		"type d'archive": lock(`"type": "zip"`, `"type": "path"`),
	} {
		if _, err := Read("composer", bad, PublicRegistries); reason(err) != BadSource {
			t.Error(name, err)
		}
	}
}

func TestContentHashIsTheOneComposerWrites(t *testing.T) {
	// Valeurs produites par Composer 2 (Locker::getContentHash).
	for raw, want := range composerHashes {
		if got, err := ContentHash([]byte(raw)); err != nil || got != want {
			t.Errorf("%s : %s %v", raw, got, err)
		}
	}
	for raw, want := range map[string]string{`{"require":{"php":"^8.2"}}`: "8.2.0", `{"require":{"php":">=7.4.3 <9"}}`: "7.4.3", `{"require":{"php":"^8"},"config":{"platform":{"php":"8.3.1"}}}`: "8.3.1", `{"require":[]}`: ""} {
		if got, err := PHPVersion([]byte(raw)); got != want || (want == "") != (reason(err) == NoPlatform) {
			t.Error(raw, got, err)
		}
	}
}

func TestVersionsAreOrdered(t *testing.T) {
	list := []string{"1.0.0-alpha", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0", "1.0.10", "1.2", "v2.0.0"}
	for i := 1; i < len(list); i++ {
		if !Older(list[i-1], list[i]) || Older(list[i], list[i-1]) {
			t.Error(list[i-1], list[i])
		}
	}
	if Older("1.0", "1.0.0") || Older("1.0.0+a", "1.0.0+b") {
		t.Error("égales")
	}
}

func TestADigestCoversEveryByte(t *testing.T) {
	f := File{Path: "a/package.json", Before: Sum(nil), After: Sum([]byte("{}")), Content: "{}"}
	set := ChangeSet{Ecosystem: "npm", Files: []File{f}}
	if _, ok := set.Folders(); !ok {
		t.Fatal("témoin")
	}
	for _, change := range []func(*File){func(f *File) { f.Content = "{ }" }, func(f *File) { f.Path = "a/composer.json" }, func(f *File) { f.Before = f.After }} {
		bad := f
		change(&bad)
		if _, ok := (ChangeSet{Ecosystem: "npm", Files: []File{bad}}).Folders(); ok {
			t.Errorf("%+v", bad)
		}
	}
	other := f
	other.Path = "b/package.json"
	if Digest([]File{f, other}) != Digest([]File{other, f}) || Digest([]File{f}) == Digest([]File{other}) {
		t.Error("empreinte")
	}
}

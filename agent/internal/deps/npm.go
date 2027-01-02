package deps

import (
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

type npm struct{}

func (npm) names() (string, string) { return "package.json", "package-lock.json" }

var npmSections = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}

// npmSpec : une contrainte de version, et rien d'autre. Ni URL, ni Git, ni chemin, ni alias « npm: », ni étiquette.
var (
	npmSpec   = regexp.MustCompile(`^(\^|~|>=|>|<=|<|=)?\s?v?\d+(\.(\d+|x|\*)){0,2}(-[0-9A-Za-z.-]+)?$|^\*$|^$`)
	npmJoin   = regexp.MustCompile(`\s*\|\|\s*|\s+-\s+|\s+`)
	integrity = regexp.MustCompile(`^(sha(1|256|384|512)-[A-Za-z0-9+/]+={0,2}\s?)+$`)
)

func npmRange(spec string) bool {
	spec = regexp.MustCompile(`(>=|<=|>|<|=|\^|~)\s+`).ReplaceAllString(strings.TrimSpace(spec), "$1")
	return !slices.ContainsFunc(npmJoin.Split(spec, -1), func(s string) bool { return !npmSpec.MatchString(s) })
}

type npmEntry struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	Integrity            string            `json:"integrity"`
	Link                 bool              `json:"link"`
	InBundle             bool              `json:"inBundle"`
	HasInstallScript     bool              `json:"hasInstallScript"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// npmLegacy est la copie de l'arbre que lisent les versions de npm antérieures à 7.
type npmLegacy struct {
	Version      string               `json:"version"`
	Resolved     string               `json:"resolved"`
	Integrity    string               `json:"integrity"`
	Bundled      bool                 `json:"bundled"`
	Dependencies map[string]npmLegacy `json:"dependencies"`
}

type npmLock struct {
	LockfileVersion int                        `json:"lockfileVersion"`
	Packages        map[string]json.RawMessage `json:"packages"`
	Dependencies    map[string]npmLegacy       `json:"dependencies"`
}

func (npm) manifest(raw []byte) (map[string]map[string]string, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, blocked(BadLock, "package.json")
	}
	if w := m["workspaces"]; w != nil && string(w) != "[]" && string(w) != "null" {
		return nil, blocked(Workspaces, "")
	}
	out := map[string]map[string]string{}
	for _, s := range npmSections {
		section := map[string]string{}
		if m[s] != nil && json.Unmarshal(m[s], &section) != nil {
			return nil, blocked(BadLock, "package.json")
		}
		out[s] = section
	}
	return out, nil
}

func (e npm) read(p Pair, r Registries) (Tree, error) {
	sections, err := e.manifest(p.Manifest)
	if err != nil {
		return nil, err
	}
	for _, s := range npmSections {
		for _, n := range slices.Sorted(maps.Keys(sections[s])) {
			if !npmRange(sections[s][n]) {
				return nil, blocked(BadSource, n)
			}
		}
	}
	var lock npmLock
	if json.Unmarshal(p.Lock, &lock) != nil || lock.LockfileVersion < 2 || lock.LockfileVersion > 3 || lock.Packages[""] == nil {
		return nil, blocked(BadLock, "package-lock.json")
	}
	tree := Tree{}
	for _, key := range slices.Sorted(maps.Keys(lock.Packages)) {
		if key == "" {
			continue
		}
		at := strings.LastIndex(key, "node_modules/")
		var x npmEntry
		if at < 0 || json.Unmarshal(lock.Packages[key], &x) != nil || x.Link || x.Version == "" {
			return nil, blocked(BadSource, key)
		}
		name := key[at+len("node_modules/"):]
		if x.Name != "" && x.Name != name {
			return nil, blocked(BadSource, name) // alias : le nom affiché ne serait pas celui du paquet installé
		}
		if !(x.InBundle && x.Resolved == "" && at > 0) {
			if !slices.ContainsFunc(r.NPM, func(prefix string) bool {
				rest, ok := strings.CutPrefix(x.Resolved, prefix+name+"/-/")
				return ok && rest != "" && !strings.ContainsAny(rest, "/?#%\\ ")
			}) || !integrity.MatchString(x.Integrity) {
				return nil, blocked(BadSource, name)
			}
		}
		tree[key] = Entry{name, x.Version, x.Resolved + "\x00" + x.Integrity, x.HasInstallScript}
	}
	known := map[string]bool{}
	for _, v := range tree {
		known[v.Name+"\x00"+v.Version+"\x00"+v.origin] = true
	}
	var legacy func(map[string]npmLegacy) error
	legacy = func(level map[string]npmLegacy) error {
		for _, n := range slices.Sorted(maps.Keys(level)) {
			d := level[n]
			if !known[n+"\x00"+d.Version+"\x00"+d.Resolved+"\x00"+d.Integrity] {
				return blocked(BadSource, n)
			}
			if err := legacy(d.Dependencies); err != nil {
				return err
			}
		}
		return nil
	}
	return tree, legacy(lock.Dependencies)
}

func (e npm) constraint(raw []byte, name string) (string, bool, error) {
	sections, err := e.manifest(raw)
	if err != nil {
		return "", false, err
	}
	spec, count := "", 0
	for _, s := range npmSections {
		if v, ok := sections[s][name]; ok {
			spec = v
			count++
		}
	}
	if count > 1 {
		return "", true, blocked(Ambiguous, name)
	}
	return spec, count == 1, nil
}

func (npm) coherent(before, after Pair) []string {
	var out []string
	var a, b, m map[string]any
	if json.Unmarshal(before.Lock, &a) != nil || json.Unmarshal(after.Lock, &b) != nil || json.Unmarshal(after.Manifest, &m) != nil {
		return []string{"lock_unreadable"}
	}
	root := func(d map[string]any) map[string]any {
		packages, _ := d["packages"].(map[string]any)
		r, _ := packages[""].(map[string]any)
		return r
	}
	was, is := root(a), root(b)
	for _, s := range npmSections {
		declared, _ := m[s].(map[string]any)
		locked, _ := is[s].(map[string]any)
		if s == "dependencies" { // npm range les dépendances optionnelles des deux côtés ou d'un seul, selon sa version
			optional, _ := m["optionalDependencies"].(map[string]any)
			for n := range optional {
				delete(declared, n)
				delete(locked, n)
			}
		}
		if (len(declared) > 0 || len(locked) > 0) && !reflect.DeepEqual(declared, locked) {
			out = append(out, "lock_differs_from_manifest")
		}
		delete(was, s)
		delete(is, s)
	}
	for _, d := range []map[string]any{a, b} {
		delete(d, "packages")
		delete(d, "dependencies")
	}
	if !reflect.DeepEqual(was, is) || !reflect.DeepEqual(a, b) {
		out = append(out, "lock_changed_beyond_packages")
	}
	return out
}

func (npm) parents(raw []byte, name string) string {
	var lock npmLock
	_ = json.Unmarshal(raw, &lock)
	var out []string
	for key, body := range lock.Packages {
		var x npmEntry
		if key == "" || json.Unmarshal(body, &x) != nil {
			continue
		}
		for _, deps := range []map[string]string{x.Dependencies, x.OptionalDependencies, x.PeerDependencies} {
			if _, ok := deps[name]; ok {
				out = append(out, key[strings.LastIndex(key, "node_modules/")+len("node_modules/"):]+"@"+x.Version)
			}
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}

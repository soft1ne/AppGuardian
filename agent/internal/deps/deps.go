// Package deps lit et contrôle les manifestes et verrous npm et Composer (ADR-035). Il n'exécute rien et ne joint personne.
// Le résolveur, le vérificateur et le publicateur l'appliquent chacun de leur côté : aucun ne croit le précédent sur parole.
package deps

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Motifs de blocage, repris tels quels par le contrat remediation.resolve.
const (
	NotFound       = "package_not_found"
	BadLock        = "lockfile_unsupported"
	BadSource      = "source_not_allowed"
	Workspaces     = "workspaces_unsupported"
	Ambiguous      = "ambiguous_manifest"
	NoPlatform     = "platform_unknown"
	BlockedByOwner = "blocked_by_parent"
	Unexpected     = "unexpected_change"
)

// Blocked : la correction est impossible, et pourquoi. Subject nomme le paquet en cause, jamais un extrait de fichier.
type Blocked struct{ Reason, Subject string }

func (b *Blocked) Error() string { return b.Reason + " " + b.Subject }

func blocked(reason, subject string) error { return &Blocked{reason, clean(subject)} }

var unclean = regexp.MustCompile(`[^A-Za-z0-9@._~/^ -]`)

func clean(s string) string {
	s = unclean.ReplaceAllString(s, "-")
	return s[:min(len(s), 300)]
}

// Registries : préfixes d'adresses admis dans un verrou. Une zone isolée y met son miroir.
type Registries struct {
	NPM []string `json:"npm" yaml:"npm"`
	// Composer compare « notification-url », seule trace du registre dans composer.lock.
	Composer []string `json:"composer" yaml:"composer"`
}

// PublicRegistries sont les valeurs par défaut.
var PublicRegistries = Registries{NPM: []string{"https://registry.npmjs.org/"}, Composer: []string{"https://packagist.org/downloads/"}}

// Pair est un manifeste et son verrou, dans un même dossier.
type Pair struct{ Manifest, Lock []byte }

// Entry est un paquet figé. origin couvre tout ce qui décide de ce qui sera téléchargé.
type Entry struct {
	Name, Version string
	origin        string
	script        bool
}

// Tree est le contenu d'un verrou, par emplacement.
type Tree map[string]Entry

type ecosystem interface {
	names() (manifest, lock string)
	// read refuse toute source autre que les registres admis.
	read(Pair, Registries) (Tree, error)
	// constraint rend la contrainte du paquet dans le manifeste ; direct est faux s'il n'y figure pas.
	constraint(manifest []byte, name string) (spec string, direct bool, err error)
	// coherent contrôle le lien entre le verrou et son manifeste, et tout ce qui dans le verrou n'est pas un paquet.
	coherent(before, after Pair) []string
	// parents nomme ce qui impose une version trop ancienne.
	parents(lock []byte, name string) string
}

var ecosystems = map[string]ecosystem{"npm": npm{}, "composer": composer{}}

// Files rend les deux noms de fichiers d'un écosystème.
func Files(eco string) (manifest, lock string) { return ecosystems[eco].names() }

// Known indique un écosystème pris en charge.
func Known(eco string) bool { return ecosystems[eco] != nil }

// Read contrôle un couple et en rend le contenu.
func Read(eco string, p Pair, r Registries) (Tree, error) {
	for _, raw := range [][]byte{p.Manifest, p.Lock} {
		if duplicated(raw) {
			return nil, blocked(BadLock, "")
		}
	}
	return ecosystems[eco].read(p, r)
}

var style = regexp.MustCompile(`^(\^|~|>=)?`)

// Edit remplace la seule contrainte du paquet, dans le style du projet. Le reste du fichier est conservé octet pour octet.
func Edit(eco string, manifest []byte, name, version string) (out []byte, direct bool, err error) {
	spec, direct, err := ecosystems[eco].constraint(manifest, name)
	if err != nil || !direct {
		return manifest, direct, err
	}
	quoted := func(s string) string { raw, _ := json.Marshal(s); return regexp.QuoteMeta(string(raw)) }
	// PHP écrit « \/ » là où JSON permet « / ».
	key := strings.ReplaceAll(quoted(name), "/", `(?:\\)?/`)
	line := regexp.MustCompile(`(` + key + `\s*:\s*")` + regexp.QuoteMeta(spec) + `(")`)
	found := line.FindAllSubmatchIndex(manifest, -1)
	if len(found) != 1 {
		return nil, true, blocked(Ambiguous, name)
	}
	m := found[0]
	prefix := style.FindString(spec)
	if prefix == ">=" {
		prefix = "^" // une borne ouverte laisserait passer la version majeure suivante
	}
	out = slices.Concat(manifest[:m[3]], []byte(prefix+strings.TrimPrefix(version, "v")), manifest[m[4]:])
	// Le remplacement textuel n'est admis que s'il a bien l'effet voulu une fois relu.
	if again, ok, err := ecosystems[eco].constraint(out, name); err != nil || !ok || again != prefix+strings.TrimPrefix(version, "v") {
		return nil, true, blocked(Ambiguous, name)
	}
	return out, true, nil
}

type Move struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

type Version struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Changes décrit une correction par paquet, sans tenir compte de l'emplacement.
type Changes struct {
	Changed        []Move    `json:"changed"`
	Added          []Version `json:"added"`
	Removed        []Version `json:"removed"`
	InstallScripts []Version `json:"install_scripts"`
}

// NoChanges évite les listes nulles, refusées par le contrat.
func NoChanges() Changes {
	return Changes{[]Move{}, []Version{}, []Version{}, []Version{}}
}

// Merge réunit les changements de plusieurs dossiers.
func (c Changes) Merge(d Changes) Changes {
	return Changes{union(c.Changed, d.Changed), union(c.Added, d.Added), union(c.Removed, d.Removed), union(c.InstallScripts, d.InstallScripts)}
}

func union[T comparable](a, b []T) []T {
	out := slices.Clone(a)
	for _, v := range b {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// Report : Violations vide signifie que rien d'autre que le changement demandé n'a été trouvé.
type Report struct {
	Changes    Changes
	Violations []string
	// Reached : aucune des versions de départ ne subsiste ; pour une dépendance directe, la version visée est en place.
	Reached bool
	Direct  bool
}

// Check compare deux états d'un même dossier. after peut être hostile : tout écart non demandé est une violation.
func Check(eco, name string, from []string, version string, before, after Pair, r Registries) (Report, error) {
	e := ecosystems[eco]
	old, err := Read(eco, before, r)
	if err != nil {
		return Report{}, err
	}
	out := Report{Changes: NoChanges(), Violations: []string{}}
	expected, direct, err := Edit(eco, before.Manifest, name, version)
	if err != nil {
		return Report{}, err
	}
	out.Direct = direct
	if !bytes.Equal(expected, after.Manifest) {
		out.Violations = append(out.Violations, "manifest_changed_beyond_target")
	}
	fresh, err := Read(eco, after, r)
	if err != nil {
		out.Violations = append(out.Violations, "lock_source_not_allowed")
		return out, nil
	}
	out.Violations = append(out.Violations, e.coherent(before, after)...)
	origins := map[Version]Entry{}
	for _, v := range old {
		origins[Version{v.Name, v.Version}] = v
	}
	scripts := map[Version]bool{}
	for _, v := range fresh {
		id := Version{v.Name, v.Version}
		if known, ok := origins[id]; ok {
			if known.origin != v.origin || known.script != v.script {
				out.Violations = append(out.Violations, "same_version_different_content")
			}
		} else if v.script {
			scripts[id] = true
		}
	}
	a, b := versions(old), versions(fresh)
	for _, n := range names(a, b) {
		gone, came := without(a[n], b[n]), without(b[n], a[n])
		for i := range min(len(gone), len(came)) {
			out.Changes.Changed = append(out.Changes.Changed, Move{n, gone[i], came[i]})
			if Older(came[i], gone[i]) {
				out.Violations = append(out.Violations, "version_lowered")
			}
		}
		for i := len(came); i < len(gone); i++ {
			out.Changes.Removed = append(out.Changes.Removed, Version{n, gone[i]})
		}
		for i := len(gone); i < len(came); i++ {
			out.Changes.Added = append(out.Changes.Added, Version{n, came[i]})
		}
		for _, v := range came {
			if scripts[Version{n, v}] {
				out.Changes.InstallScripts = append(out.Changes.InstallScripts, Version{n, v})
			}
		}
	}
	out.Reached = len(b[name]) > 0 && !slices.ContainsFunc(b[name], func(v string) bool { return slices.Contains(from, v) }) &&
		(!direct || slices.ContainsFunc(b[name], func(v string) bool { return !Older(v, version) }))
	slices.Sort(out.Violations)
	out.Violations = slices.Compact(out.Violations)
	return out, nil
}

// Holding liste les versions d'un paquet présentes dans un verrou.
func (t Tree) Holding(name string) []string { return versions(t)[name] }

// Parents nomme les paquets qui dépendent de name.
func Parents(eco string, lock []byte, name string) string {
	return clean(ecosystems[eco].parents(lock, name))
}

func versions(t Tree) map[string][]string {
	out := map[string][]string{}
	for _, e := range t {
		if !slices.Contains(out[e.Name], e.Version) {
			out[e.Name] = append(out[e.Name], e.Version)
		}
	}
	for _, v := range out {
		slices.SortFunc(v, compare)
	}
	return out
}

func names(a, b map[string][]string) []string {
	var out []string
	for n := range a {
		out = append(out, n)
	}
	for n := range b {
		out = append(out, n)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func without(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(v string) bool { return slices.Contains(b, v) })
}

// Older compare deux versions. Une préversion précède la version finale.
func Older(a, b string) bool { return compare(a, b) < 0 }

func compare(a, b string) int {
	split := func(v string) ([]string, string) {
		v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "+")
		core, pre, _ := strings.Cut(v, "-")
		return strings.Split(core, "."), pre
	}
	part := func(l []string, i int) int {
		if i >= len(l) {
			return 0
		}
		n, _ := strconv.Atoi(l[i])
		return n
	}
	x, p := split(a)
	y, q := split(b)
	for i := range max(len(x), len(y)) {
		if c := cmp.Compare(part(x, i), part(y, i)); c != 0 {
			return c
		}
	}
	switch {
	case p == q:
		return 0
	case p == "":
		return 1
	case q == "":
		return -1
	}
	l, m := strings.Split(p, "."), strings.Split(q, ".")
	for i := range min(len(l), len(m)) {
		u, errU := strconv.Atoi(l[i])
		v, errV := strconv.Atoi(m[i])
		c := strings.Compare(l[i], m[i])
		if errU == nil && errV == nil {
			c = cmp.Compare(u, v)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(l), len(m))
}

// File est un fichier d'une correction.
type File struct {
	Path    string `json:"path"`
	Before  string `json:"sha256_before"`
	After   string `json:"sha256_after"`
	Content string `json:"content,omitempty"`
}

// ChangeSet suit change-set.v1.json.
type ChangeSet struct {
	SchemaVersion int    `json:"schema_version"`
	RemediationID string `json:"remediation_id"`
	Revision      int    `json:"revision"`
	BaseCommit    string `json:"base_commit"`
	Ecosystem     string `json:"ecosystem"`
	Package       string `json:"package"`
	To            string `json:"to"`
	Files         []File `json:"files"`
}

func Sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Digest est l'empreinte que l'on vérifie, approuve et publie. Elle couvre chemins et contenus, avant et après.
func Digest(files []File) string {
	sorted := slices.Clone(files)
	slices.SortFunc(sorted, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	var b strings.Builder
	for _, f := range sorted {
		b.WriteString(f.Path + "\n" + f.Before + "\n" + f.After + "\n")
	}
	return Sum([]byte(b.String()))
}

// Folders regroupe les fichiers par dossier. Elle refuse un contenu qui ne correspond pas à son empreinte et un fichier étranger à l'écosystème.
func (c ChangeSet) Folders() (map[string]map[string][]byte, bool) {
	if !Known(c.Ecosystem) {
		return nil, false
	}
	manifest, lock := Files(c.Ecosystem)
	out := map[string]map[string][]byte{}
	for _, f := range c.Files {
		dir, base := path.Dir(f.Path), path.Base(f.Path)
		if (base != manifest && base != lock) || Sum([]byte(f.Content)) != f.After || f.Before == f.After || out[dir][base] != nil {
			return nil, false
		}
		if out[dir] == nil {
			out[dir] = map[string][]byte{}
		}
		out[dir][base] = []byte(f.Content)
	}
	return out, len(out) > 0
}

// duplicated repère une clé répétée dans un objet : deux lecteurs JSON pourraient alors ne pas voir la même chose.
func duplicated(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(depth int) bool
	value = func(depth int) bool {
		t, err := d.Token()
		if err != nil || depth > 200 {
			return true
		}
		open, ok := t.(json.Delim)
		if !ok {
			return false
		}
		seen := map[string]bool{}
		for d.More() {
			if open == '{' {
				k, err := d.Token()
				name, _ := k.(string)
				if err != nil || seen[name] {
					return true
				}
				seen[name] = true
			}
			if value(depth + 1) {
				return true
			}
		}
		_, err = d.Token()
		return err != nil
	}
	return value(0) || d.More()
}

var (
	npmNames     = regexp.MustCompile(`^(@[A-Za-z0-9~_-][A-Za-z0-9._~-]{0,99}/)?[A-Za-z0-9~_][A-Za-z0-9._~-]{0,127}$`)
	versionShape = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]{0,63}$`)
)

// ValidName et ValidVersion bornent ce qui devient un argument de npm ou de Composer : jamais une option, un chemin ou une adresse.
func ValidName(eco, name string) bool {
	return !strings.Contains(name, "..") && ((eco == "npm" && npmNames.MatchString(name)) || (eco == "composer" && len(name) < 200 && composerName.MatchString(name)))
}

func ValidVersion(v string) bool { return versionShape.MatchString(v) && !strings.Contains(v, "..") }

// Package remediate prépare et vérifie une correction de dépendance, et observe ce qu'elle devient (ADR-035, ADR-036). Il ne sait pas écrire dans un dépôt.
package remediate

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/soft1ne/pereniq/agent/internal/config"
	"github.com/soft1ne/pereniq/agent/internal/contracts"
	"github.com/soft1ne/pereniq/agent/internal/deps"
	"github.com/soft1ne/pereniq/agent/internal/isolate"
	"github.com/soft1ne/pereniq/agent/internal/policy"
	"github.com/soft1ne/pereniq/agent/internal/scan"
	"github.com/soft1ne/pereniq/agent/internal/source"
)

// Roles : tout ce qui lit un dépôt ou le résultat du résolveur tourne hors de l'agent.
func Roles() map[string]isolate.Role {
	return map[string]isolate.Role{"locate": locateRole, "assemble": assembleRole, "recheck": recheckRole, "compare": compareRole, "observe": observeRole}
}

// Locator désigne un commit d'un dépôt autorisé.
type Locator struct {
	ProjectKey string `json:"project_key"`
	Commit     string `json:"commit"`
	Ref        string `json:"ref"`
}

// Target est la correction demandée.
type Target struct {
	RemediationID string   `json:"remediation_id"`
	Revision      int      `json:"revision"`
	Ecosystem     string   `json:"ecosystem"`
	Package       string   `json:"package"`
	From          []string `json:"from"`
	To            string   `json:"to"`
}

func (t Target) valid() bool {
	return deps.ValidName(t.Ecosystem, t.Package) && deps.ValidVersion(t.To) && !slices.ContainsFunc(t.From, func(v string) bool { return !deps.ValidVersion(v) })
}

const (
	maxFolders   = 5
	maxFile      = 16 << 20
	maxRead      = 400
	changeSet    = "change-set.json"
	patchFile    = "correctif.diff"
	badWorkspace = "espace de travail indisponible"
)

var folderName = regexp.MustCompile(`^([A-Za-z0-9_-][A-Za-z0-9._-]*/){0,8}$`)

type base struct {
	Connection config.Connection `json:"connection"`
	Locator    Locator           `json:"locator"`
	Target     Target            `json:"target"`
	Registries deps.Registries   `json:"registries"`
	Dir        string            `json:"dir"`
	MaxBytes   int64             `json:"max_bytes"`
}

// Tree est ce qu'un rôle a lu lui-même du dépôt, au commit exact demandé.
type Tree struct {
	Project   source.Project
	Current   string // commit actuel de la branche cible
	Protected *bool
	Files     map[string][]byte
	Snapshot  *source.Snapshot
}

// ReadTree lit les fichiers de dépendances et les workflows. L'appelant ferme Snapshot.
func ReadTree(ctx context.Context, git *source.Host, l Locator, dir string, maxBytes int64) (t Tree, err error) {
	if t.Project, err = git.Project(ctx, l.ProjectKey); err != nil {
		return t, err
	}
	branch, err := git.Branch(ctx, t.Project, strings.TrimPrefix(l.Ref, "refs/heads/"))
	if err != nil {
		return t, err
	}
	if branch != nil {
		t.Current, t.Protected = branch.Commit, branch.Protected
	}
	if t.Snapshot, err = git.Fetch(ctx, t.Project, l.Commit, dir, maxBytes); err != nil {
		return t, err
	}
	wanted := []string{"package.json", "package-lock.json", "composer.json", "composer.lock", "yarn.lock", "pnpm-lock.yaml"}
	t.Files, err = t.Snapshot.Files(ctx, func(p string) bool { return slices.Contains(wanted, path.Base(p)) || isWorkflow(p) }, maxRead, maxFile)
	if err != nil {
		t.Snapshot.Close()
	}
	return t, err
}

type blockage struct {
	Reason  string `json:"reason"`
	Subject string `json:"subject"`
}

type folder struct {
	Prefix string `json:"prefix"` // vide, ou terminé par « / »
	Direct bool   `json:"direct"`
	PHP    string `json:"php"`
}

type located struct {
	Folders  []folder  `json:"folders"`
	Blocked  *blockage `json:"blocked"`
	Warnings []string  `json:"warnings"`
}

// block transforme un refus de deps en réponse ; toute autre erreur reste une erreur.
func block(err error) (*blockage, error) {
	var b *deps.Blocked
	if errors.As(err, &b) {
		return &blockage{b.Reason, b.Subject}, nil
	}
	return nil, err
}

func file(dir string, i int, when, kind string) string {
	return filepath.Join(dir, fmt.Sprintf("%s-%d-%s", when, i, kind))
}

// locateRole trouve les dossiers où le paquet est figé dans une version de départ, et y écrit la contrainte demandée.
func locateRole(ctx context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q base
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	git, err := source.Open(q.Connection)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	t, err := ReadTree(ctx, git, q.Locator, q.Dir, q.MaxBytes)
	if err != nil {
		return nil, err
	}
	defer t.Snapshot.Close()
	return locate(q, t.Files)
}

func locate(q base, files map[string][]byte) (out located, err error) {
	out.Folders, out.Warnings = []folder{}, []string{}
	manifest, lock := deps.Files(q.Target.Ecosystem)
	stop := func(err error) (located, error) {
		out.Blocked, err = block(err)
		return out, err
	}
	elsewhere := false
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if b := path.Base(p); q.Target.Ecosystem == "npm" && (b == "yarn.lock" || b == "pnpm-lock.yaml") && strings.Contains(string(files[p]), q.Target.Package) {
			elsewhere = true
		}
		if path.Base(p) != lock || !strings.Contains(string(files[p]), q.Target.Package) {
			continue
		}
		prefix := strings.TrimSuffix(p, lock)
		if files[prefix+manifest] == nil {
			out.Warnings = append(out.Warnings, "lock_without_manifest")
			continue
		}
		if !folderName.MatchString(prefix) {
			out.Warnings = append(out.Warnings, "folder_name_unsupported")
			continue
		}
		before := deps.Pair{Manifest: files[prefix+manifest], Lock: files[p]}
		if !utf8.Valid(before.Manifest) || !utf8.Valid(before.Lock) {
			return stop(&deps.Blocked{Reason: deps.BadLock, Subject: p})
		}
		tree, err := deps.Read(q.Target.Ecosystem, before, q.Registries)
		if err != nil {
			return stop(err)
		}
		if !slices.ContainsFunc(tree.Holding(q.Target.Package), func(v string) bool { return slices.Contains(q.Target.From, v) && deps.Older(v, q.Target.To) }) {
			continue
		}
		f := folder{Prefix: prefix}
		edited, direct, err := deps.Edit(q.Target.Ecosystem, before.Manifest, q.Target.Package, q.Target.To)
		if err != nil {
			return stop(err)
		}
		f.Direct = direct
		if q.Target.Ecosystem == "composer" {
			if f.PHP, err = deps.PHPVersion(before.Manifest); err != nil {
				return stop(err)
			}
		}
		i := len(out.Folders)
		if i == maxFolders {
			return stop(&deps.Blocked{Reason: "too_many_locations"})
		}
		for name, content := range map[string][]byte{file(q.Dir, i, "before", "manifest"): before.Manifest, file(q.Dir, i, "before", "lock"): before.Lock, file(q.Dir, i, "after", "manifest"): edited} {
			if err := os.WriteFile(name, content, 0o600); err != nil {
				return out, err
			}
		}
		out.Folders = append(out.Folders, f)
	}
	if len(out.Folders) == 0 {
		reason := deps.NotFound
		if elsewhere {
			reason = deps.BadLock
		}
		return stop(&deps.Blocked{Reason: reason, Subject: q.Target.Package})
	}
	return out, nil
}

type assembleRequest struct {
	base
	Folders []folder `json:"folders"`
}

type assembled struct {
	Blocked *blockage    `json:"blocked"`
	Digest  string       `json:"digest"`
	Files   []deps.File  `json:"files"`
	Changes deps.Changes `json:"changes"`
	Direct  bool         `json:"direct"`
}

// assembleRole contrôle ce que rend le résolveur, puis fige la correction.
func assembleRole(_ context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q assembleRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	return assemble(q)
}

func assemble(q assembleRequest) (out assembled, err error) {
	t := q.Target
	set := deps.ChangeSet{SchemaVersion: 1, RemediationID: t.RemediationID, Revision: t.Revision, BaseCommit: q.Locator.Commit, Ecosystem: t.Ecosystem, Package: t.Package, To: t.To}
	out.Changes = deps.NoChanges()
	var patch strings.Builder
	manifest, lock := deps.Files(t.Ecosystem)
	for i, f := range q.Folders {
		content := map[string][]byte{}
		for _, when := range []string{"before", "after"} {
			for _, kind := range []string{"manifest", "lock"} {
				if content[when+kind], err = os.ReadFile(file(q.Dir, i, when, kind)); err != nil {
					return out, err
				}
			}
		}
		if !utf8.Valid(content["afterlock"]) {
			out.Blocked = &blockage{deps.Unexpected, "lock_unreadable"}
			return out, nil
		}
		report, err := deps.Check(t.Ecosystem, t.Package, t.From, t.To, deps.Pair{Manifest: content["beforemanifest"], Lock: content["beforelock"]},
			deps.Pair{Manifest: content["aftermanifest"], Lock: content["afterlock"]}, q.Registries)
		if err != nil {
			out.Blocked, err = block(err)
			return out, err
		}
		switch {
		case len(report.Violations) > 0:
			out.Blocked = &blockage{deps.Unexpected, report.Violations[0]}
			return out, nil
		case !report.Reached:
			out.Blocked = &blockage{deps.BlockedByOwner, deps.Parents(t.Ecosystem, content["beforelock"], t.Package)}
			return out, nil
		}
		out.Changes, out.Direct = out.Changes.Merge(report.Changes), out.Direct || report.Direct
		for _, x := range [][2]string{{"manifest", manifest}, {"lock", lock}} {
			before, after := content["before"+x[0]], content["after"+x[0]]
			if string(before) == string(after) {
				continue
			}
			set.Files = append(set.Files, deps.File{Path: f.Prefix + x[1], Before: deps.Sum(before), After: deps.Sum(after), Content: string(after)})
			patch.WriteString(unified(f.Prefix+x[1], string(before), string(after)))
		}
	}
	if len(set.Files) == 0 {
		out.Blocked = &blockage{"no_change", t.Package}
		return out, nil
	}
	document, err := json.Marshal(set)
	if err != nil {
		return out, err
	}
	if err := contracts.Validate("change-set.v1.json", document); err != nil {
		return out, &policy.Error{Code: "INVALID_INPUT", Detail: "correction hors contrat"}
	}
	for _, f := range set.Files {
		f.Content = ""
		out.Files = append(out.Files, f)
	}
	out.Digest = deps.Digest(set.Files)
	return out, errors.Join(os.WriteFile(filepath.Join(q.Dir, changeSet), document, 0o600), os.WriteFile(filepath.Join(q.Dir, patchFile), []byte(patch.String()), 0o600))
}

// ReadChangeSet relit une correction et exige qu'elle soit exactement celle annoncée par la mission.
func ReadChangeSet(file string, t Target, l Locator, digest string) (deps.ChangeSet, error) {
	wrong := &policy.Error{Code: "INVALID_INPUT", Detail: "correction différente de celle annoncée"}
	raw, err := os.ReadFile(file)
	if err != nil {
		return deps.ChangeSet{}, err
	}
	var set deps.ChangeSet
	if contracts.Validate("change-set.v1.json", raw) != nil || json.Unmarshal(raw, &set) != nil {
		return set, wrong
	}
	if set.RemediationID != t.RemediationID || set.Revision != t.Revision || set.BaseCommit != l.Commit || set.Ecosystem != t.Ecosystem || set.Package != t.Package || set.To != t.To || deps.Digest(set.Files) != digest {
		return set, wrong
	}
	return set, nil
}

// Checked est le résultat du contrôle de périmètre, refait à partir du dépôt.
type Checked struct {
	Changes    deps.Changes
	Violations []string
	Reached    bool
	Before     map[string][]byte
	After      map[string][]byte
}

// CheckChangeSet compare une correction au dépôt relu. files vient de ReadTree, jamais de la correction.
func CheckChangeSet(set deps.ChangeSet, t Target, files map[string][]byte, registries deps.Registries) Checked {
	out := Checked{Changes: deps.NoChanges(), Violations: []string{}, Reached: true, Before: map[string][]byte{}, After: map[string][]byte{}}
	folders, ok := set.Folders()
	if !ok || !t.valid() {
		return Checked{Changes: out.Changes, Violations: []string{"change_set_invalid"}}
	}
	for _, f := range set.Files {
		if files[f.Path] == nil || deps.Sum(files[f.Path]) != f.Before {
			out.Violations = append(out.Violations, "base_differs")
		}
	}
	manifest, lock := deps.Files(set.Ecosystem)
	for _, dir := range slices.Sorted(maps.Keys(folders)) {
		prefix := dir + "/"
		if dir == "." {
			prefix = ""
		}
		before := deps.Pair{Manifest: files[prefix+manifest], Lock: files[prefix+lock]}
		after := before
		if folders[dir][manifest] != nil {
			after.Manifest = folders[dir][manifest]
		}
		if folders[dir][lock] != nil {
			after.Lock = folders[dir][lock]
		}
		report, err := deps.Check(t.Ecosystem, t.Package, t.From, t.To, before, after, registries)
		if err != nil {
			out.Violations, out.Reached = append(out.Violations, "base_not_supported"), false
			continue
		}
		out.Changes, out.Violations, out.Reached = out.Changes.Merge(report.Changes), append(out.Violations, report.Violations...), out.Reached && report.Reached
		for when, p := range map[*map[string][]byte]deps.Pair{&out.Before: before, &out.After: after} {
			(*when)[prefix+manifest], (*when)[prefix+lock] = p.Manifest, p.Lock
		}
	}
	slices.Sort(out.Violations)
	out.Violations = slices.Compact(out.Violations)
	return out
}

type recheckRequest struct {
	base
	Digest string `json:"digest"`
}

type rechecked struct {
	Changes    deps.Changes `json:"changes"`
	Violations []string     `json:"violations"`
	Reached    bool         `json:"reached"`
	Current    bool         `json:"current"`
	Protected  *bool        `json:"protected"`
	Effects    []string     `json:"effects"`
	Locks      []string     `json:"locks"`
}

func recheckRole(ctx context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q recheckRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	set, err := ReadChangeSet(filepath.Join(q.Dir, changeSet), q.Target, q.Locator, q.Digest)
	if err != nil {
		return nil, err
	}
	git, err := source.Open(q.Connection)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	t, err := ReadTree(ctx, git, q.Locator, q.Dir, q.MaxBytes)
	if err != nil {
		return nil, err
	}
	defer t.Snapshot.Close()
	c := CheckChangeSet(set, q.Target, t.Files, q.Registries)
	out := rechecked{Changes: c.Changes, Violations: c.Violations, Reached: c.Reached, Current: t.Current == q.Locator.Commit, Protected: t.Protected, Effects: Effects(t.Files), Locks: []string{}}
	_, lock := deps.Files(q.Target.Ecosystem)
	for p := range c.After {
		if path.Base(p) == lock {
			out.Locks = append(out.Locks, p)
		}
	}
	for name, files := range map[string]map[string][]byte{"before.tar": c.Before, "after.tar": c.After} {
		if err := archive(filepath.Join(q.Dir, name), files); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func archive(name string, files map[string][]byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := tar.NewWriter(f)
	for _, p := range slices.Sorted(maps.Keys(files)) {
		err = errors.Join(err, w.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Size: int64(len(files[p])), Mode: 0o644}))
		if err == nil {
			_, err = w.Write(files[p])
		}
	}
	return errors.Join(err, w.Close(), f.Close())
}

type compareRequest struct {
	Dir    string   `json:"dir"`
	Bundle string   `json:"bundle"`
	Locks  []string `json:"locks"`
}

type vulnerability struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Package  string `json:"package"`
	Version  string `json:"version"`
	// FixedVersions sert à viser plus haut quand la version candidate apporte elle-même une faille.
	FixedVersions []string `json:"fixed_versions,omitempty"`
}

type vulnerabilities struct {
	Before     int             `json:"before"`
	After      int             `json:"after"`
	Fixed      []vulnerability `json:"fixed"`
	Remaining  []vulnerability `json:"remaining"`
	Introduced []vulnerability `json:"introduced"`
}

type analysis struct {
	State     string          `json:"state"`
	Version   *string         `json:"scanner_version"`
	Knowledge *scan.Knowledge `json:"knowledge"`
}

type compared struct {
	Analysis        analysis         `json:"analysis"`
	Vulnerabilities *vulnerabilities `json:"vulnerabilities"`
}

// maxListed suit le contrat. Au-delà, l'analyse est dite partielle au lieu de tronquer en silence.
const maxListed = 1000

func compareRole(_ context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q compareRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	var seen [2]scan.Assessment
	for i, name := range []string{"before.reports", "after.reports"} {
		f, err := os.Open(filepath.Join(q.Dir, name))
		if err != nil {
			return nil, err
		}
		seen[i], err = scan.Assess(f, q.Bundle, q.Locks)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	return compare(seen[0], seen[1]), nil
}

func compare(before, after scan.Assessment) compared {
	out := compared{Analysis: analysis{State: "error"}}
	// Deux bases différentes ne se comparent pas.
	if before.State == "error" || after.State == "error" || before.Knowledge.BundleID != after.Knowledge.BundleID {
		return out
	}
	out.Analysis = analysis{State: "complete", Version: &after.Version, Knowledge: after.Knowledge}
	if before.State != "complete" || after.State != "complete" {
		out.Analysis.State = "partial"
	}
	list := func(a scan.Assessment) (out []vulnerability, by map[string]bool) {
		by = map[string]bool{}
		for _, f := range a.Findings {
			v := vulnerability{f.RuleID, f.Severity, f.Component.Name, f.Component.Version, f.FixedVersions[:min(len(f.FixedVersions), 20)]}
			if !slices.ContainsFunc(out, func(o vulnerability) bool { return o.ID == v.ID && o.Package == v.Package && o.Version == v.Version }) {
				out = append(out, v)
			}
			by[v.ID+"\x00"+v.Package] = true
		}
		return out, by
	}
	was, wasBy := list(before)
	is, isBy := list(after)
	v := vulnerabilities{len(was), len(is), []vulnerability{}, []vulnerability{}, []vulnerability{}}
	for _, x := range was {
		if !isBy[x.ID+"\x00"+x.Package] {
			v.Fixed = append(v.Fixed, x)
		}
	}
	for _, x := range is {
		if wasBy[x.ID+"\x00"+x.Package] {
			v.Remaining = append(v.Remaining, x)
		} else {
			v.Introduced = append(v.Introduced, x)
		}
	}
	for _, l := range []*[]vulnerability{&v.Fixed, &v.Remaining, &v.Introduced} {
		if len(*l) > maxListed {
			*l, out.Analysis.State = (*l)[:maxListed], "partial"
		}
	}
	out.Vulnerabilities = &v
	return out
}

type observeRequest struct {
	Connection config.Connection `json:"connection"`
	ProjectKey string            `json:"project_key"`
	Branch     string            `json:"branch"`
}

type observation struct {
	SchemaVersion int             `json:"schema_version"`
	Branch        string          `json:"branch"`
	Commit        *string         `json:"branch_commit"`
	Request       *source.Request `json:"request"`
}

func observeRole(ctx context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q observeRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	git, err := source.Open(q.Connection)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	p, err := git.Project(ctx, q.ProjectKey)
	if err != nil {
		return nil, err
	}
	return observe(ctx, git, p, q)
}

func observe(ctx context.Context, git *source.Host, p source.Project, q observeRequest) (any, error) {
	out := observation{SchemaVersion: 1, Branch: q.Branch}
	b, err := git.Branch(ctx, p, q.Branch)
	if err != nil {
		return nil, err
	}
	if b != nil {
		out.Commit = &b.Commit
	}
	if out.Request, err = git.Request(ctx, p, q.Branch); err != nil || b != nil || out.Request != nil {
		return out, err
	}
	// Rien sous le nom actuel : la correction a pu être proposée avant le changement de nom du produit (ADR-045).
	if old := FormerBranch(q.Branch); old != q.Branch {
		q.Branch = old
		return observe(ctx, git, p, q)
	}
	return out, nil
}

// Préfixes des branches du produit. L'ancien n'est plus jamais créé, mais reste reconnu (ADR-045).
const (
	branchPrefix       = "pereniq/"
	formerBranchPrefix = "appguardian/"
)

// Reserved dit si une branche appartient au produit, sous son nom actuel ou précédent.
func Reserved(branch string) bool {
	return strings.HasPrefix(branch, branchPrefix) || strings.HasPrefix(branch, formerBranchPrefix)
}

// FormerBranch donne le nom qu'avait la même proposition avant le changement de nom.
func FormerBranch(branch string) string {
	if rest, ok := strings.CutPrefix(branch, branchPrefix); ok {
		return formerBranchPrefix + rest
	}
	return branch
}

var notSlug = regexp.MustCompile(`[^a-z0-9]+`)

// Branch dérive le nom de la branche. Ni le serveur ni une personne ne le choisissent.
func Branch(t Target) string {
	slug := strings.Trim(notSlug.ReplaceAllString(strings.ToLower(t.Package), "-"), "-")
	version := strings.Trim(notSlug.ReplaceAllString(strings.ToLower(t.To), "-"), "-")
	return branchPrefix + fmt.Sprintf("%s-%s-%s-r%d", strings.Trim(slug[:min(len(slug), 50)], "-"), strings.Trim(version[:min(len(version), 20)], "-"), t.RemediationID[:8], t.Revision)
}

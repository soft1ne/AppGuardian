// Package publish propose un changement approuvé sur une branche nouvelle (ADR-036). Seul pereniq-publisher le contient.
// Il ne sait que créer une référence sous pereniq/ et ouvrir une demande : ni déplacer, ni supprimer, ni fusionner, ni déployer.
package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/filesystem"

	"github.com/soft1ne/pereniq/agent/internal/api"
	"github.com/soft1ne/pereniq/agent/internal/config"
	"github.com/soft1ne/pereniq/agent/internal/contracts"
	"github.com/soft1ne/pereniq/agent/internal/deps"
	"github.com/soft1ne/pereniq/agent/internal/isolate"
	"github.com/soft1ne/pereniq/agent/internal/lease"
	"github.com/soft1ne/pereniq/agent/internal/policy"
	"github.com/soft1ne/pereniq/agent/internal/remediate"
	"github.com/soft1ne/pereniq/agent/internal/scan"
	"github.com/soft1ne/pereniq/agent/internal/source"
)

func Roles() map[string]isolate.Role {
	return map[string]isolate.Role{"build": buildRole, "push": pushRole}
}

func refuse(code, detail string) error { return &policy.Error{Code: code, Detail: detail} }

// Summary vient du serveur ; ce ne sont que des nombres.
type Summary struct {
	Fixed     int `json:"fixed"`
	Remaining int `json:"remaining"`
	Changed   int `json:"changed"`
}

type request struct {
	Connection config.Connection `json:"connection"`
	Locator    remediate.Locator `json:"locator"`
	Target     remediate.Target  `json:"target"`
	Digest     string            `json:"digest"`
	ApprovedAt time.Time         `json:"approved_at"`
	Summary    Summary           `json:"summary"`
	Registries deps.Registries   `json:"registries"`
	Dir        string            `json:"dir"`
	MaxBytes   int64             `json:"max_bytes"`
	// Former : la branche approuvée existe déjà sous l'ancien nom du produit (ADR-045). On la retrouve, on n'en crée jamais.
	Former bool `json:"former"`
}

func (q request) branch() plumbing.ReferenceName {
	name := remediate.Branch(q.Target)
	if q.Former {
		name = remediate.FormerBranch(name)
	}
	return plumbing.NewBranchReferenceName(name)
}

type built struct {
	Commit string `json:"commit"`
	// Present : la branche existe déjà avec exactement ce commit. Une publication coupée n'est pas refaite.
	Present bool `json:"present"`
	// Unopened : sur GitHub, la branche est là mais la demande n'a jamais été ouverte. GitLab crée les deux en une seule écriture.
	Unopened bool `json:"unopened"`
	Former   bool `json:"former"`
}

// target applique la configuration locale au dépôt tel que l'hôte le nomme.
func target(c config.Connection, p source.Project, ref string) (config.Target, error) {
	for _, t := range c.Targets {
		if strings.EqualFold(t.Project, p.Path) && "refs/heads/"+t.Branch == ref {
			return t, nil
		}
	}
	return config.Target{}, refuse("LOCAL_POLICY_DENIED", "dépôt ou branche cible absent de publish_targets")
}

// permitted refuse un dépôt où l'ouverture d'une demande aurait un effet non voulu.
func permitted(t config.Target, protected *bool, effects []string) error {
	switch {
	case slices.Contains(effects, remediate.PullRequestTarget), slices.Contains(effects, remediate.Unreadable):
		return refuse("LOCAL_POLICY_DENIED", "un workflow du dépôt agirait à l'ouverture, ou n'a pas pu être lu")
	case protected != nil && *protected:
		return nil
	case !t.AllowUnprotected:
		return refuse("LOCAL_POLICY_DENIED", "branche cible non protégée, et allow_unprotected_branch absent de la configuration locale")
	case len(effects) > 0:
		return refuse("LOCAL_POLICY_DENIED", "branche cible non protégée et workflow avec secrets : publication refusée")
	}
	return nil
}

// buildRole relit le dépôt, refait tous les contrôles et prépare le commit. Il n'écrit rien chez l'hôte.
func buildRole(ctx context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q request
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	set, err := remediate.ReadChangeSet(filepath.Join(q.Dir, "change-set.json"), q.Target, q.Locator, q.Digest)
	if err != nil {
		return nil, err
	}
	git, err := source.Open(q.Connection)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	p, err := git.Project(ctx, q.Locator.ProjectKey)
	if err != nil {
		return nil, err
	}
	local, err := target(q.Connection, p, q.Locator.Ref)
	if err != nil {
		return nil, err
	}
	tree, err := remediate.ReadTree(ctx, git, q.Locator, q.Dir, q.MaxBytes)
	if err != nil {
		return nil, err
	}
	defer tree.Snapshot.Close()
	if err := permitted(local, tree.Protected, remediate.Effects(tree.Files)); err != nil {
		return nil, err
	}
	// Même si le serveur était compromis, rien d'autre qu'un changement de version d'un paquet de registre ne passerait ici.
	c := remediate.CheckChangeSet(set, q.Target, tree.Files, q.Registries)
	if len(c.Violations) > 0 || !c.Reached {
		return nil, refuse("LOCAL_POLICY_DENIED", "le contenu dépasse le changement de version annoncé")
	}
	existing, err := git.Branch(ctx, p, q.branch().Short())
	if err == nil && existing == nil {
		q.Former = true
		existing, err = git.Branch(ctx, p, q.branch().Short())
		q.Former = existing != nil
	}
	if err != nil {
		return nil, err
	}
	commit, pack, err := Commit(tree.Snapshot, set, q)
	if err != nil {
		return nil, err
	}
	out := built{Commit: commit, Former: q.Former}
	switch {
	case existing != nil && existing.Commit != commit:
		return nil, refuse("BRANCH_CONFLICT", "une branche de ce nom existe avec un autre contenu ; elle n'est pas modifiée")
	case existing != nil:
		out.Present = true
		if q.Connection.ProviderName() == config.GitHub {
			opened, err := git.Request(ctx, p, q.branch().Short())
			if err != nil {
				return nil, err
			}
			out.Unopened = opened == nil
		}
		if out.Unopened && tree.Current != q.Locator.Commit {
			return nil, refuse("REVISION_CHANGED", "la branche cible a changé depuis la vérification")
		}
		return out, nil
	case tree.Current != q.Locator.Commit:
		return nil, refuse("REVISION_CHANGED", "la branche cible a changé depuis la vérification")
	}
	return out, os.WriteFile(filepath.Join(q.Dir, "pack"), pack, 0o600)
}

// Commit ajoute au commit de base les seuls fichiers de la correction. Auteur, date et texte sont fixés : rejouer donne le même identifiant.
func Commit(s *source.Snapshot, set deps.ChangeSet, q request) (string, []byte, error) {
	store, root := s.Objects()
	var added []plumbing.Hash
	save := func(o interface {
		Encode(plumbing.EncodedObject) error
	}) (plumbing.Hash, error) {
		e := store.NewEncodedObject()
		if err := o.Encode(e); err != nil {
			return plumbing.ZeroHash, err
		}
		h, err := store.SetEncodedObject(e)
		added = append(added, h)
		return h, err
	}
	hash := root.Hash
	for _, f := range set.Files {
		blob := store.NewEncodedObject()
		blob.SetType(plumbing.BlobObject)
		w, err := blob.Writer()
		if err == nil {
			_, err = io.WriteString(w, f.Content)
			err = errors.Join(err, w.Close())
		}
		if err != nil {
			return "", nil, err
		}
		h, err := store.SetEncodedObject(blob)
		if err != nil {
			return "", nil, err
		}
		added = append(added, h)
		if hash, err = replace(store, hash, strings.Split(f.Path, "/"), h, save); err != nil {
			return "", nil, err
		}
	}
	name := "Pereniq"
	if q.Former { // le commit d'une proposition déjà envoyée doit garder son identifiant
		name = "AppGuardian"
	}
	who := object.Signature{Name: name, Email: strings.ToLower(name) + "@noreply.invalid", When: q.ApprovedAt.UTC().Truncate(time.Second)}
	h, err := save(&object.Commit{Author: who, Committer: who, Message: title(q.Target) + "\n\nProposé par " + name + " après approbation. Fonctionnement non testé.\n", TreeHash: hash, ParentHashes: []plumbing.Hash{plumbing.NewHash(q.Locator.Commit)}})
	if err != nil {
		return "", nil, err
	}
	slices.SortFunc(added, func(a, b plumbing.Hash) int { return bytes.Compare(a[:], b[:]) })
	var pack bytes.Buffer
	_, err = packfile.NewEncoder(&pack, store, false).Encode(slices.Compact(added), 0)
	return h.String(), pack.Bytes(), err
}

// replace ne sait que remplacer un fichier existant : ni ajout, ni suppression, ni changement de droits.
func replace(store *filesystem.Storage, tree plumbing.Hash, path []string, blob plumbing.Hash, save func(interface {
	Encode(plumbing.EncodedObject) error
}) (plumbing.Hash, error)) (plumbing.Hash, error) {
	t, err := object.GetTree(store, tree)
	if err != nil {
		return plumbing.ZeroHash, err
	}
	entries := slices.Clone(t.Entries)
	i := slices.IndexFunc(entries, func(e object.TreeEntry) bool { return e.Name == path[0] })
	if i < 0 || entries[i].Mode.IsFile() != (len(path) == 1) {
		return plumbing.ZeroHash, refuse("INVALID_INPUT", "fichier à modifier absent du commit de base")
	}
	if len(path) > 1 {
		if blob, err = replace(store, entries[i].Hash, path[1:], blob, save); err != nil {
			return plumbing.ZeroHash, err
		}
	}
	entries[i].Hash = blob
	return save(&object.Tree{Entries: entries})
}

func title(t remediate.Target) string {
	return fmt.Sprintf("Mettre à jour %s : %s vers %s", t.Package, strings.Join(t.From, ", "), t.To)
}

// description dit ce qui a été vérifié et ce qui ne l'a pas été. Elle tient sur une ligne : GitLab la reçoit ainsi.
func description(q request) string {
	return fmt.Sprintf("**Proposition de Pereniq, approuvée par une personne.** Change la version de `%s`. Paquets modifiés : %d. Failles connues corrigées : %d ; restantes dans ces fichiers : %d."+
		"<br><br>**Vérifié** : seuls des fichiers de dépendances changent, sources et empreintes contrôlées, nouvelle recherche de failles effectuée."+
		"<br>**Non vérifié** : le fonctionnement de l'application. Le risque de régression n'est pas évalué. Testez avant de fusionner."+
		"<br>Pereniq ne fusionne et ne déploie jamais.<br><br>Empreinte approuvée : `%s`", q.Target.Package, q.Summary.Changed, q.Summary.Fixed, q.Summary.Remaining, q.Digest)
}

type pushRequest struct {
	request
	Commit string `json:"commit"`
	// OpenOnly : la branche approuvée est déjà chez l'hôte, seule la demande manque.
	OpenOnly bool `json:"open_only"`
}

// Receipt suit results/change.publish.v1.json.
type Receipt struct {
	SchemaVersion int    `json:"schema_version"`
	Outcome       string `json:"outcome"`
	Branch        string `json:"branch"`
	Commit        string `json:"commit"`
	Number        *int64 `json:"number"`
	TargetMoved   bool   `json:"target_moved"`
}

// pushRole contient la seule écriture du produit : une commande « créer », pour une référence qui ne doit pas exister.
func pushRole(ctx context.Context, raw json.RawMessage, _ io.Reader, _ io.Writer) (any, error) {
	var q pushRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	git, err := source.Open(q.Connection)
	if err != nil {
		return nil, err
	}
	defer git.Close()
	p, err := git.Project(ctx, q.Locator.ProjectKey)
	if err != nil {
		return nil, err
	}
	local, err := target(q.Connection, p, q.Locator.Ref)
	if err != nil {
		return nil, err
	}
	remote, err := git.Remote(p)
	if err != nil {
		return nil, err
	}
	out := Receipt{SchemaVersion: 1, Outcome: "created", Branch: q.branch().Short(), Commit: q.Commit}
	if !q.OpenOnly {
		if err := push(ctx, q, remote); err != nil {
			return nil, err
		}
	}
	if q.Connection.ProviderName() == config.GitHub {
		if out.Number, err = open(ctx, q, p, local, remote); err != nil {
			return nil, err
		}
	}
	after, err := git.Branch(ctx, p, local.Branch)
	out.TargetMoved = err != nil || after == nil || after.Commit != q.Locator.Commit
	return out, nil
}

func push(ctx context.Context, q pushRequest, remote source.Remote) error {
	pack, err := os.Open(filepath.Join(q.Dir, "pack"))
	if err != nil {
		return err
	}
	session, err := githttp.NewClientWithOptions(remote.HTTP, &githttp.ClientOptions{RedirectPolicy: githttp.NoFollowRedirects}).NewReceivePackSession(remote.Endpoint, remote.Auth)
	if err != nil {
		return source.GitError(ctx, err)
	}
	defer session.Close()
	refs, err := session.AdvertisedReferencesContext(ctx)
	if err != nil {
		return source.GitError(ctx, err)
	}
	if refs.References[q.Locator.Ref].String() != q.Locator.Commit {
		return refuse("REVISION_CHANGED", "la branche cible a changé depuis la vérification")
	}
	if _, exists := refs.References[q.branch().String()]; exists {
		return refuse("BRANCH_CONFLICT", "la branche vient d'être créée par ailleurs ; elle n'est pas modifiée")
	}
	update := packp.NewReferenceUpdateRequestFromCapabilities(refs.Capabilities)
	// Old nul : l'hôte refuse si la référence existe, même créée à l'instant.
	update.Commands = []*packp.Command{{Name: q.branch(), Old: plumbing.ZeroHash, New: plumbing.NewHash(q.Commit)}}
	update.Packfile = pack
	if q.Connection.ProviderName() == config.GitLab {
		if !refs.Capabilities.Supports(capability.PushOptions) {
			return refuse("INVALID_INPUT", "cet hôte GitLab n'accepte pas l'ouverture d'une demande par Git")
		}
		if err := update.Capabilities.Set(capability.PushOptions); err != nil {
			return err
		}
		update.Options = []*packp.Option{{Key: "merge_request.create"}, {Key: "merge_request.draft"}, {Key: "merge_request.target", Value: strings.TrimPrefix(q.Locator.Ref, "refs/heads/")},
			{Key: "merge_request.title", Value: "Draft: " + title(q.Target)}, {Key: "merge_request.description", Value: description(q.request)}}
	}
	report, err := session.ReceivePack(ctx, update)
	if report != nil && report.Error() != nil { // droits, règle de l'hôte, ou référence créée entre-temps
		return refuse("AUTH_INVALID", "l'hôte Git a refusé la création de la branche")
	}
	if err != nil {
		return source.GitError(ctx, err)
	}
	return nil
}

// open ouvre la demande GitHub. Les offres sans brouillon reçoivent une demande ordinaire : elle attend, elle aussi, une fusion humaine.
func open(ctx context.Context, q pushRequest, p source.Project, t config.Target, remote source.Remote) (*int64, error) {
	for _, draft := range []bool{true, false} {
		raw, err := json.Marshal(map[string]any{"title": title(q.Target), "head": q.branch().Short(), "base": t.Branch, "body": strings.ReplaceAll(description(q.request), "<br>", "\n"), "draft": draft, "maintainer_can_modify": false})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, remote.API+"/repos/"+p.Path+"/pulls", bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "pereniq-publisher")
		remote.Authorize(req.Header)
		resp, err := remote.HTTP.Do(req)
		if err != nil {
			return nil, source.NetworkError(ctx, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if err != nil {
			return nil, source.NetworkError(ctx, err)
		}
		if resp.StatusCode == http.StatusUnprocessableEntity && draft && strings.Contains(strings.ToLower(string(body)), "draft") {
			continue
		}
		if err := source.Status(resp.StatusCode); err != nil {
			return nil, err
		}
		var made struct{ Number int64 }
		if json.Unmarshal(body, &made) != nil || made.Number <= 0 {
			return nil, refuse("INVALID_INPUT", "réponse illisible de l'hôte Git")
		}
		return &made.Number, nil
	}
	return nil, refuse("INVALID_INPUT", "l'hôte Git refuse la demande de modification")
}

// Handler exécute change.publish.
type Handler struct {
	Config config.Config
	Store  scan.Storage
	// Renew interroge le serveur sur ce bail : la dernière question avant d'écrire.
	Renew func(ctx context.Context, ref contracts.Ref, phase string) (api.LeaseState, error)
}

func (Handler) Type() string { return config.Publish }
func (h Handler) Capabilities() []string {
	return append([]string{"git.publish.v1"}, scan.ConnectionCapabilities(h.Config)...)
}
func (Handler) Validate(contracts.Job) error { return nil }

func (h Handler) Execute(ctx context.Context, job contracts.Job) (any, error) {
	p, conn, dir, release, err := remediate.Prepare(h.Config, job)
	defer release()
	if err != nil {
		return nil, err
	}
	var more struct {
		ApprovedAt time.Time `json:"approved_at"`
		Summary    Summary   `json:"summary"`
	}
	if err := json.Unmarshal(job.Parameters, &more); err != nil {
		return nil, err
	}
	if err := remediate.Download(ctx, h.Store, job, p, dir); err != nil {
		return nil, err
	}
	q := request{conn, p.Locator, p.Target, p.Digest, more.ApprovedAt, more.Summary, h.Config.Registries, dir, job.Limits.MaxInputBytes, false}
	limits := isolate.Limits{Memory: h.Config.Sandbox.HelperMemoryBytes, FileBytes: job.Limits.MaxInputBytes, CPUSeconds: max(job.Limits.CPUSeconds, 1)}
	var b built
	if err := isolate.Run(ctx, "build", limits, q, nil, nil, &b); err != nil {
		return nil, err
	}
	q.Former = b.Former
	var out Receipt
	if b.Present && !b.Unopened {
		out = Receipt{SchemaVersion: 1, Outcome: "already_present", Branch: q.branch().Short(), Commit: b.Commit}
	} else {
		// Arrêt d'urgence, annulation ou bail perdu : dernière chance de ne rien écrire.
		state, err := h.Renew(ctx, job.Ref, "publish")
		switch {
		case err != nil && context.Cause(ctx) != nil:
			return nil, context.Cause(ctx)
		case err != nil:
			return nil, lease.ErrLost
		case state.CancelRequested:
			return nil, lease.ErrCancelled
		}
		if err := isolate.Run(ctx, "push", limits, pushRequest{q, b.Commit, b.Unopened}, nil, nil, &out); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	if contracts.Validate("results/change.publish.v1.json", raw) != nil {
		return nil, refuse("INVALID_INPUT", "résultat hors contrat")
	}
	return json.RawMessage(raw), nil
}

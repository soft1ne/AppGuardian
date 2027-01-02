// Package relay donne au résolveur un accès en lecture aux registres, et rien d'autre (ADR-035).
// Il termine HTTP lui-même : ni tunnel, ni redirection suivie, ni hôte choisi par le client, ni méthode autre que GET.
package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
)

// Upstream est un registre, public ou interne.
type Upstream struct {
	URL       string `yaml:"url"`
	CAFile    string `yaml:"ca_file"`
	TokenFile string `yaml:"token_file"`
	// Canonical est l'adresse inscrite dans le verrou : préfixe des archives pour npm, « notification-url » pour Composer.
	Canonical string `yaml:"canonical_url"`
}

type Config struct {
	Socket string `yaml:"socket"`
	// ExceptionSocket : accord local pour qu'une exception approuvée lève le délai d'une version précise. Vide : jamais.
	ExceptionSocket string        `yaml:"exception_socket"`
	MinAge          time.Duration `yaml:"min_age"`
	MaxDocument     int64         `yaml:"max_document_bytes"`
	NPM             Upstream      `yaml:"npm"`
	Composer        Upstream      `yaml:"composer"`
}

// Defaults : registres publics et sept jours de prudence.
func Defaults() Config {
	return Config{MinAge: 7 * 24 * time.Hour, MaxDocument: 64 << 20, NPM: Upstream{URL: "https://registry.npmjs.org/"}, Composer: Upstream{URL: "https://repo.packagist.org/", Canonical: "https://packagist.org/downloads/"}}
}

// États d'une version, lus par le résolveur avant de lancer quoi que ce soit.
const (
	Available = "available"
	TooRecent = "version_too_recent"
	NoDate    = "version_date_unknown"
	Absent    = "version_absent"
	Down      = "registry_unavailable"
)

type registry struct {
	base, canonical string
	token           string
	client          *http.Client
}

type Relay struct {
	conf          Config
	npm, composer registry
	log           *slog.Logger
	now           func() time.Time
}

func New(c Config, log *slog.Logger) (*Relay, error) {
	r := &Relay{conf: c, log: log, now: time.Now}
	if c.MinAge < 0 || c.MaxDocument < 1<<20 {
		return nil, errors.New("min_age et max_document_bytes doivent être positifs")
	}
	for _, x := range []struct {
		from Upstream
		to   *registry
	}{{c.NPM, &r.npm}, {c.Composer, &r.composer}} {
		var err error
		if *x.to, err = open(x.from); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func open(u Upstream) (registry, error) {
	for _, raw := range []string{u.URL, u.Canonical} {
		if p, err := url.Parse(raw); raw != "" && (err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" || !strings.HasSuffix(raw, "/")) {
			return registry{}, fmt.Errorf("registre %q : adresse https terminée par « / », sans identifiant, attendue", raw)
		}
	}
	if u.URL == "" {
		return registry{}, nil // écosystème non servi dans cette zone
	}
	r := registry{base: u.URL, canonical: u.Canonical}
	if r.canonical == "" {
		r.canonical = u.URL
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	t.ResponseHeaderTimeout = 30 * time.Second
	if u.CAFile != "" {
		raw, err := os.ReadFile(u.CAFile)
		if err != nil {
			return registry{}, err
		}
		t.TLSClientConfig.RootCAs = x509.NewCertPool()
		if !t.TLSClientConfig.RootCAs.AppendCertsFromPEM(raw) {
			return registry{}, errors.New("ca_file ne contient aucun certificat")
		}
	}
	if u.TokenFile != "" {
		info, err := os.Stat(u.TokenFile)
		if err != nil {
			return registry{}, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return registry{}, errors.New("token_file doit être lisible par son seul propriétaire (0600)")
		}
		raw, err := os.ReadFile(u.TokenFile)
		if err != nil {
			return registry{}, err
		}
		r.token = strings.TrimSpace(string(raw))
	}
	// Une redirection porterait la demande, et le jeton, vers un hôte non choisi.
	r.client = &http.Client{Transport: t, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return r, nil
}

const npmName = `(?:@[A-Za-z0-9~_-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*`
const phpName = `[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*`

var (
	npmDoc    = regexp.MustCompile(`^/npm/(` + npmName + `)$`)
	npmFile   = regexp.MustCompile(`^/npm/(` + npmName + `)/-/([A-Za-z0-9][A-Za-z0-9._~+-]*\.tgz)$`)
	phpDoc    = regexp.MustCompile(`^/composer/p2/(` + phpName + `)(~dev)?\.json$`)
	npmState  = regexp.MustCompile(`^/status/npm/(` + npmName + `)=([0-9][0-9A-Za-z.+-]*)$`)
	phpState  = regexp.MustCompile(`^/status/composer/(` + phpName + `)=(v?[0-9][0-9A-Za-z.+-]*)$`)
	exception = regexp.MustCompile(`^/recent/(npm|composer)/([A-Za-z0-9@._~/-]+)=(v?[0-9][0-9A-Za-z.+-]*)/=(/.*)$`)
)

// waiver est une exception au délai pour une seule version d'un seul paquet.
type waiver struct{ eco, name, version string }

// Handler sert un socket. waivers n'est vrai que pour le socket des exceptions.
func (r *Relay) Handler(waivers bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		p, err := url.PathUnescape(q.URL.EscapedPath())
		var allowed waiver
		if err == nil && waivers {
			if m := exception.FindStringSubmatch(p); m != nil {
				allowed, p = waiver{m[1], m[2], strings.TrimPrefix(m[3], "v")}, m[4]
			}
		}
		code := http.StatusForbidden
		if err == nil && q.Method == http.MethodGet && q.URL.RawQuery == "" && path.Clean(p) == p {
			code = r.serve(w, q, p, allowed)
		}
		if code != 0 {
			http.Error(w, http.StatusText(code), code)
		}
		if code == http.StatusForbidden {
			r.log.Warn("demande refusée", "methode", q.Method)
		}
	})
}

func (r *Relay) serve(w http.ResponseWriter, q *http.Request, p string, allowed waiver) int {
	ctx := q.Context()
	if p == "/composer/packages.json" {
		return write(w, map[string]any{"packages": []any{}, "metadata-url": r.prefix(allowed) + "/composer/p2/%package%.json", "notify-batch": r.composer.canonical})
	}
	if m := npmDoc.FindStringSubmatch(p); m != nil {
		doc, _, err := r.npmDocument(ctx, m[1], allowed)
		if err != nil {
			return status(err)
		}
		return write(w, doc)
	}
	if m := phpDoc.FindStringSubmatch(p); m != nil {
		if m[2] != "" { // les branches ne sont jamais proposées
			return write(w, map[string]any{"packages": map[string]any{m[1]: []any{}}})
		}
		list, _, err := r.phpDocument(ctx, m[1], allowed)
		if err != nil {
			return status(err)
		}
		return write(w, map[string]any{"packages": map[string]any{m[1]: list}})
	}
	if m := npmFile.FindStringSubmatch(p); m != nil {
		return r.npmArchive(w, ctx, m[1], m[2], allowed)
	}
	for eco, pattern := range map[string]*regexp.Regexp{"npm": npmState, "composer": phpState} {
		if m := pattern.FindStringSubmatch(p); m != nil {
			state := r.state(ctx, eco, m[1], strings.TrimPrefix(m[2], "v"), allowed)
			r.log.Info("version demandée", "paquet", eco+":"+m[1], "version", m[2], "etat", state, "exception", allowed != waiver{})
			return write(w, map[string]any{"state": state})
		}
	}
	return http.StatusForbidden
}

// prefix garde l'exception dans les adresses que Composer construit lui-même à partir de la racine.
func (r *Relay) prefix(w waiver) string {
	if w == (waiver{}) {
		return ""
	}
	return "/recent/" + w.eco + "/" + w.name + "=" + w.version + "/="
}

func write(w http.ResponseWriter, v any) int {
	raw, err := json.Marshal(v)
	if err != nil {
		return http.StatusBadGateway
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
	return 0
}

var errMissing = errors.New("absent du registre")

func status(err error) int {
	if errors.Is(err, errMissing) {
		return http.StatusNotFound
	}
	return http.StatusBadGateway
}

func (g registry) get(ctx context.Context, rest string) (io.ReadCloser, error) {
	if g.client == nil {
		return nil, errMissing
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, g.base+rest, nil)
	if err != nil {
		return nil, err
	}
	if g.token != "" {
		q.Header.Set("Authorization", "Bearer "+g.token)
	}
	resp, err := g.client.Do(q)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusNotFound, http.StatusGone:
		err = errMissing
	default:
		err = fmt.Errorf("registre : HTTP %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	return nil, err
}

func (r *Relay) document(ctx context.Context, g registry, rest string, out any) error {
	body, err := g.get(ctx, rest)
	if err != nil {
		return err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, r.conf.MaxDocument+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > r.conf.MaxDocument {
		return errors.New("document trop volumineux")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(out)
}

// age classe une date de publication. Sans date, la prudence l'emporte : la version est cachée.
func (r *Relay) age(at any) string {
	when, err := time.Parse(time.RFC3339, fmt.Sprint(at))
	switch {
	case r.conf.MinAge == 0:
		return Available
	case err != nil:
		return NoDate
	case r.now().Sub(when) < r.conf.MinAge:
		return TooRecent
	}
	return Available
}

// npmDocument rend le document d'un paquet sans ses versions trop récentes, et l'état de chaque version.
func (r *Relay) npmDocument(ctx context.Context, name string, allowed waiver) (map[string]any, map[string]string, error) {
	var doc map[string]any
	if err := r.document(ctx, r.npm, strings.Replace(name, "/", "%2f", 1), &doc); err != nil {
		return nil, nil, err
	}
	if doc["name"] != name {
		return nil, nil, errors.New("le registre a répondu pour un autre paquet")
	}
	versions, _ := doc["versions"].(map[string]any)
	times, _ := doc["time"].(map[string]any)
	states := map[string]string{}
	for v, body := range versions {
		states[v] = r.age(times[v])
		if allowed == (waiver{"npm", name, v}) {
			states[v] = Available
		}
		one, _ := body.(map[string]any)
		dist, _ := one["dist"].(map[string]any)
		tarball, _ := dist["tarball"].(string)
		if states[v] != Available || tarball == "" {
			delete(versions, v)
			continue
		}
		dist["tarball"] = r.npm.canonical + name + "/-/" + path.Base(tarball)
	}
	if tags, ok := doc["dist-tags"].(map[string]any); ok {
		for tag, v := range tags {
			if versions[fmt.Sprint(v)] == nil {
				delete(tags, tag)
			}
		}
	}
	return map[string]any{"name": name, "dist-tags": doc["dist-tags"], "versions": versions, "time": times}, states, nil
}

// npmArchive ne sert que le fichier d'une version visible : deviner l'adresse d'une version cachée ne donne rien.
func (r *Relay) npmArchive(w http.ResponseWriter, ctx context.Context, name, file string, allowed waiver) int {
	doc, _, err := r.npmDocument(ctx, name, allowed)
	if err != nil {
		return status(err)
	}
	for _, body := range doc["versions"].(map[string]any) {
		dist, _ := body.(map[string]any)["dist"].(map[string]any)
		if path.Base(fmt.Sprint(dist["tarball"])) != file {
			continue
		}
		in, err := r.npm.get(ctx, name+"/-/"+file)
		if err != nil {
			return status(err)
		}
		defer in.Close()
		if _, err := io.Copy(w, io.LimitReader(in, r.conf.MaxDocument)); err != nil {
			panic(http.ErrAbortHandler)
		}
		return 0
	}
	return http.StatusNotFound
}

// phpDocument déplie le format réduit de Packagist, où chaque entrée ne dit que ce qui change, puis filtre.
func (r *Relay) phpDocument(ctx context.Context, name string, allowed waiver) ([]map[string]any, map[string]string, error) {
	var doc struct {
		Minified string                      `json:"minified"`
		Packages map[string][]map[string]any `json:"packages"`
	}
	if err := r.document(ctx, r.composer, "p2/"+name+".json", &doc); err != nil {
		return nil, nil, err
	}
	full, kept, states := map[string]any{}, []map[string]any{}, map[string]string{}
	for _, e := range doc.Packages[name] {
		if doc.Minified == "" {
			full = map[string]any{}
		}
		for k, v := range e {
			if v == "__unset" {
				delete(full, k)
			} else {
				full[k] = v
			}
		}
		version := strings.TrimPrefix(fmt.Sprint(full["version"]), "v")
		states[version] = r.age(full["time"])
		if allowed == (waiver{"composer", name, version}) {
			states[version] = Available
		}
		if states[version] == Available {
			kept = append(kept, maps.Clone(full))
		}
	}
	return kept, states, nil
}

func (r *Relay) state(ctx context.Context, eco, name, version string, allowed waiver) string {
	var states map[string]string
	var err error
	if eco == "npm" {
		_, states, err = r.npmDocument(ctx, name, allowed)
	} else {
		_, states, err = r.phpDocument(ctx, name, allowed)
	}
	switch {
	case err != nil && !errors.Is(err, errMissing):
		r.log.Warn("registre injoignable ou illisible", "ecosysteme", eco)
		return Down
	case states[version] == "":
		return Absent
	}
	return states[version]
}

// guardian-bundle fabrique les bundles de connaissances signés (ADR-033), sur un poste relié à Internet. Il n'est livré dans aucune image.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/soft1ne/appguardian/agent/internal/bundle"
	"github.com/soft1ne/appguardian/agent/internal/contracts"
)

const usage = `usage :
  guardian-bundle keygen    --key-id ID --private FICHIER              (affiche la clé publique à approuver)
  guardian-bundle catalogue --from DOSSIER --updated DATE --out FICHIER  (pages « products » d'endoflife.date)
  guardian-bundle build     --key-id ID --private FICHIER --sequence N [--days 30] --catalogue FICHIER --trivy-db DOSSIER --out FICHIER`

const notice = `Contenu tiers de ce bundle
- payload/catalog/eol.json : dates issues de https://endoflife.date (licence MIT, Copyright (c) 2020 endoflife.date contributors).
- payload/trivy : base de Trivy, https://github.com/aquasecurity/trivy-db (licence Apache-2.0). Chaque avis garde la licence de sa source.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "erreur :", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	id, private, out := f.String("key-id", "", "identifiant de la clé"), f.String("private", "", "clé privée"), f.String("out", "", "fichier produit")
	from, updated := f.String("from", "", "pages d'endoflife.date"), f.String("updated", "", "date des pages (AAAA-MM-JJ)")
	sequence, days := f.Int64("sequence", 0, "numéro strictement croissant"), f.Int("days", 30, "durée de validité")
	eol, db := f.String("catalogue", "", "catalogue de fins de support"), f.String("trivy-db", "", "dossier contenant trivy.db et metadata.json")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "keygen":
		return keygen(*id, *private)
	case "catalogue":
		date, err := time.Parse(time.DateOnly, *updated)
		if err != nil {
			return errors.New("--updated : date AAAA-MM-JJ attendue")
		}
		raw, err := catalogue(*from, date)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, raw, 0o644)
	case "build":
		return build(*id, *private, *sequence, *days, *eol, *db, *out)
	}
	return errors.New(usage)
}

func keygen(id, path string) error {
	if id == "" || path == "" {
		return errors.New("--key-id et --private sont obligatoires")
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	w, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = w.WriteString(base64.StdEncoding.EncodeToString(key.Seed()) + "\n")
	if err := errors.Join(err, w.Close()); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{id: base64.StdEncoding.EncodeToString(public)})
}

func build(id, private string, sequence int64, days int, eol, db, out string) error {
	raw, err := os.ReadFile(private)
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("clé privée invalide")
	}
	now := time.Now().UTC().Truncate(time.Second)
	m := bundle.Manifest{SchemaVersion: 1, BundleID: fmt.Sprintf("guardian-%s-%d", now.Format("20060102"), sequence), Sequence: sequence, IssuedAt: now, ExpiresAt: now.AddDate(0, 0, days), SigningKeyID: id,
		Compatibility: bundle.Compatibility{AgentProtocol: []int{bundle.Protocol}, ScannerVersions: map[string][]string{"trivy": {"0.77.0"}}}}
	files := map[string]string{bundle.Catalogue: eol, bundle.TrivyMetadata: filepath.Join(db, "metadata.json"), bundle.TrivyDB: out + ".db.gz"}
	defer os.Remove(files[bundle.TrivyDB])
	if err := compress(filepath.Join(db, "trivy.db"), files[bundle.TrivyDB]); err != nil {
		return err
	}
	w, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	err = bundle.Write(w, m, ed25519.NewKeyFromSeed(seed), []string{bundle.Catalogue, "licenses/NOTICE.txt", bundle.TrivyMetadata, bundle.TrivyDB}, func(path string) (io.ReadCloser, error) {
		if path == "licenses/NOTICE.txt" {
			return io.NopCloser(strings.NewReader(notice)), nil
		}
		return os.Open(files[path])
	})
	if err := errors.Join(err, w.Close()); err != nil {
		return errors.Join(err, os.Remove(out))
	}
	fmt.Println(m.BundleID)
	return nil
}

func compress(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	_, err = io.Copy(w, in)
	return errors.Join(err, w.Close(), out.Close())
}

type cycle struct {
	Cycle      string  `json:"cycle"`
	ReleasedAt string  `json:"released_at,omitempty"`
	EOL        *string `json:"eol_at"`
	Estimated  bool    `json:"estimated"`
	Latest     string  `json:"latest,omitempty"`
}

type product struct {
	Product string  `json:"product"`
	Label   string  `json:"label"`
	Cycles  []cycle `json:"cycles"`
}

var (
	cycleFormat  = regexp.MustCompile(`^[0-9][0-9A-Za-z._-]{0,31}$`)
	latestFormat = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)
)

// catalogue lit l'en-tête YAML des pages produit. Les valeurs restent du texte : « 3.10 » ne doit pas devenir « 3.1 ».
func catalogue(dir string, updated time.Time) ([]byte, error) {
	pages, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil || len(pages) == 0 {
		return nil, errors.New("aucune page produit")
	}
	slices.Sort(pages)
	var products []product
	for _, page := range pages {
		raw, err := os.ReadFile(page)
		if err != nil {
			return nil, err
		}
		parts := bytes.SplitN(bytes.TrimPrefix(raw, []byte("---\n")), []byte("\n---"), 2)
		var head struct {
			Title    string                 `yaml:"title"`
			Releases []map[string]yaml.Node `yaml:"releases"`
		}
		if err := yaml.Unmarshal(parts[0], &head); err != nil {
			return nil, fmt.Errorf("%s : %w", filepath.Base(page), err)
		}
		p := product{Product: strings.TrimSuffix(filepath.Base(page), ".md"), Label: head.Title}
		for _, r := range head.Releases {
			c := cycle{Cycle: r["releaseCycle"].Value, Latest: r["latest"].Value, ReleasedAt: day(r["releaseDate"].Value)}
			// « true » (terminé, sans date) et « false » (pas de date annoncée) restent des dates inconnues.
			if eol := day(r["eol"].Value); eol != "" {
				c.EOL = &eol
			}
			if !latestFormat.MatchString(c.Latest) {
				c.Latest = ""
			}
			if cycleFormat.MatchString(c.Cycle) {
				p.Cycles = append(p.Cycles, c)
			}
		}
		if len(p.Cycles) == 0 {
			return nil, fmt.Errorf("%s : aucun cycle lisible", filepath.Base(page))
		}
		products = append(products, p)
	}
	out, err := json.Marshal(map[string]any{"schema_version": 1, "source": "https://endoflife.date", "updated_at": updated.Format(time.RFC3339), "products": products})
	if err != nil {
		return nil, err
	}
	return out, contracts.Validate("support-catalogue.v1.json", out)
}

func day(s string) string {
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return ""
	}
	return s
}

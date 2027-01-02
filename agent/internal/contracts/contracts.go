// Package contracts valide les missions avec les schémas embarqués dans le binaire.
// Les fichiers de schemas/ sont copiés depuis contracts/ par « make contracts ».
package contracts

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schemas
var files embed.FS

const base = "https://schemas.appguardian.invalid/"

// Limits borne les ressources d'une mission.
type Limits struct {
	MaxInputBytes    int64 `json:"max_input_bytes"`
	MaxArtifactBytes int64 `json:"max_artifact_bytes"`
	CPUSeconds       int64 `json:"cpu_seconds"`
}

// Job est une mission validée par le contrat.
type Job struct {
	Ref
	SchemaVersion  int             `json:"schema_version"`
	Type           string          `json:"type"`
	LeaseExpiresAt time.Time       `json:"lease_expires_at"`
	HardDeadlineAt time.Time       `json:"hard_deadline_at"`
	ServerTime     time.Time       `json:"server_time"`
	Capabilities   []string        `json:"required_capabilities"`
	Parameters     json.RawMessage `json:"parameters"`
	Limits         Limits          `json:"limits"`
}

// Ref identifie une tentative et prouve la possession de son bail.
type Ref struct {
	JobID      string `json:"job_id"`
	AttemptID  string `json:"attempt_id"`
	Generation int    `json:"generation"`
	LeaseToken Secret `json:"lease_token"`
}

// Secret ne s'affiche jamais, y compris dans les journaux.
type Secret string

func (Secret) String() string       { return "[expurgé]" }
func (Secret) GoString() string     { return "[expurgé]" }
func (s Secret) Reveal() string     { return string(s) }
func (Secret) LogValue() slog.Value { return slog.StringValue("[expurgé]") }

var compiler = sync.OnceValues(func() (*jsonschema.Compiler, error) {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	err := fs.WalkDir(files, "schemas", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := files.ReadFile(path)
		if err != nil {
			return err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("%s : %w", path, err)
		}
		return c.AddResource(base+path[len("schemas/"):], doc)
	})
	return c, err
})

var mu sync.Mutex

// Validate confronte un document JSON à un schéma embarqué.
func Validate(schema string, raw []byte) error {
	mu.Lock()
	defer mu.Unlock()
	c, err := compiler()
	if err != nil {
		return err
	}
	s, err := c.Compile(base + schema)
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return s.Validate(doc)
}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ParseJob valide strictement une enveloppe. En cas de refus, ref permet encore de
// signaler l'échec au serveur si l'identité de la tentative est lisible.
func ParseJob(raw []byte) (job Job, ref *Ref, err error) {
	var r Ref
	if json.Unmarshal(raw, &r) == nil && uuid.MatchString(r.JobID) && uuid.MatchString(r.AttemptID) && r.Generation > 0 && len(r.LeaseToken) >= 43 {
		ref = &r
	}
	if err = Validate("job-envelope.v1.json", raw); err != nil {
		return Job{}, ref, fmt.Errorf("enveloppe non conforme : %w", err)
	}
	// Une clé répétée serait validée par le schéma dans une version et lue par un handler dans une autre.
	if err = uniqueKeys(json.NewDecoder(bytes.NewReader(raw))); err != nil {
		return Job{}, ref, err
	}
	// La validation conditionnelle ne couvre que les versions connues : une autre version est refusée ici.
	if err = json.Unmarshal(raw, &job); err != nil {
		return Job{}, ref, err
	}
	if version := versions[job.Type]; job.SchemaVersion != max(version, 1) {
		return Job{}, ref, fmt.Errorf("version de schéma %d inconnue", job.SchemaVersion)
	} else if version > 1 {
		if err = Validate(fmt.Sprintf("jobs/%s.v%d.json", job.Type, version), job.Parameters); err != nil {
			return Job{}, ref, fmt.Errorf("paramètres non conformes : %w", err)
		}
	}
	return job, ref, nil
}

// versions donne la seule version comprise de chaque type, quand ce n'est pas la première.
var versions = map[string]int{"sbom.rescan": 2}

// SchemaVersions est annoncé au serveur à chaque demande de mission.
func SchemaVersions() []int { return []int{1, 2} }

// uniqueKeys parcourt une valeur JSON et refuse tout objet contenant deux fois la même clé.
func uniqueKeys(d *json.Decoder) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	open, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if open == '{' {
			key, err := d.Token()
			if err != nil {
				return err
			}
			if name, _ := key.(string); seen[name] {
				return errors.New("clé JSON dupliquée")
			} else {
				seen[name] = true
			}
		}
		if err := uniqueKeys(d); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

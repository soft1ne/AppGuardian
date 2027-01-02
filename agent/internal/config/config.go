// Package config charge la configuration locale, seule autorité sur ce que l'agent accepte de faire.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Kind est la nature d'une connexion locale.
type Kind string

const (
	Git      Kind = "git"
	Registry Kind = "registry"
)

// Fournisseurs Git pris en charge, en lecture seule.
const (
	GitLab = "gitlab"
	GitHub = "github"
)

// Connection associe un nom local à l'identifiant serveur et à l'hôte réellement joint.
type Connection struct {
	ID   string `yaml:"id"`
	Kind Kind   `yaml:"kind"`
	Host string `yaml:"host"`
	// Provider vaut gitlab (par défaut) ou github, et n'a de sens que pour une connexion Git.
	Provider string `yaml:"provider"`
	// Projects est la liste locale des dépôts analysables : chemin exact, « groupe/** », ou identifiant numérique de l'hôte.
	Projects []string `yaml:"projects"`
	// CAFile remplace les AC du système pour cet hôte.
	CAFile string `yaml:"ca_file"`
	// CredentialFile vient de la section credentials.
	CredentialFile string `yaml:"-"`
}

// ProviderName rend le fournisseur, gitlab s'il n'est pas précisé.
func (c Connection) ProviderName() string {
	if c.Provider == "" {
		return GitLab
	}
	return c.Provider
}

// Allows indique si un projet, tel que nommé par l'hôte lui-même, est dans la liste locale.
func (c Connection) Allows(id int64, path string) bool {
	path = strings.ToLower(path)
	return slices.ContainsFunc(c.Projects, func(allowed string) bool {
		allowed = strings.ToLower(allowed)
		if group, all := strings.CutSuffix(allowed, "/**"); all {
			return strings.HasPrefix(path, group+"/")
		}
		return allowed == path || (id > 0 && allowed == strconv.FormatInt(id, 10))
	})
}

type TLS struct {
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

type Security struct {
	AllowedJobTypes       []string `yaml:"allowed_job_types"`
	AllowedConnections    []string `yaml:"allowed_connections"`
	AllowedGitHosts       []string `yaml:"allowed_git_hosts"`
	AllowedRegistryHosts  []string `yaml:"allowed_registry_hosts"`
	AllowCodeExecution    bool     `yaml:"allow_code_execution"`
	AllowRepositoryWrite  bool     `yaml:"allow_repository_write"`
	AllowProductionDeploy bool     `yaml:"allow_production_deploy"`
	UploadRawReports      bool     `yaml:"upload_raw_reports"`
	MaxInputBytes         int64    `yaml:"max_input_bytes"`
	MaxArtifactBytes      int64    `yaml:"max_artifact_bytes"`
}

type Config struct {
	ServerURL     string        `yaml:"server_url"`
	AgentName     string        `yaml:"agent_name"`
	TokenFile     string        `yaml:"token_file"`
	TLS           TLS           `yaml:"tls"`
	Concurrency   int           `yaml:"concurrency"`
	ShutdownGrace time.Duration `yaml:"shutdown_grace"`
	Security      Security      `yaml:"security"`
	Network       struct {
		Offline bool `yaml:"offline"`
	} `yaml:"network"`
	Connections map[string]Connection `yaml:"connections"`
	// Credentials associe un nom de connexion au fichier local de son jeton en lecture seule.
	Credentials map[string]string `yaml:"credentials"`
	Sandbox     struct {
		Socket string `yaml:"socket"`
		// HelperMemoryBytes borne chaque processus qui lit un dépôt ou un rapport, hors sandbox.
		HelperMemoryBytes int64 `yaml:"helper_memory_bytes"`
	} `yaml:"sandbox"`
	// WorkDir reçoit les dépôts le temps d'une mission.
	WorkDir string `yaml:"work_dir"`
	// AllowInsecureHTTP n'a d'effet que dans un binaire de développement.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http"`
}

var (
	uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// Un « ** » seul n'est pas accepté : autoriser toute l'instance doit rester un choix écrit groupe par groupe.
	project = regexp.MustCompile(`^([1-9][0-9]{0,18}|[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*/(\*\*|[A-Za-z0-9_][A-Za-z0-9_.-]*))$`)
	host    = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
)

// Load refuse toute clé inconnue : une faute de frappe ne doit pas affaiblir la politique en silence.
func Load(path string, development bool) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return Parse(raw, development)
}

func Parse(raw []byte, development bool) (Config, error) {
	c := Config{WorkDir: "/var/lib/guardian-agent/work", Concurrency: 2, ShutdownGrace: 30 * time.Second}
	c.Security.MaxInputBytes, c.Security.MaxArtifactBytes = 512<<20, 20<<20
	c.Sandbox.HelperMemoryBytes = 768 << 20
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("configuration illisible : %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("un seul document YAML est accepté")
	}
	if err := c.validate(development); err != nil {
		return c, err
	}
	for name, file := range c.Credentials {
		conn := c.Connections[name]
		conn.CredentialFile = file
		c.Connections[name] = conn
	}
	return c, nil
}

func (c Config) validate(development bool) error {
	var errs []error
	add := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	u, err := url.Parse(c.ServerURL)
	add(err == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/"), "server_url doit être une origine sans chemin ni identifiants")
	if err == nil {
		add(u.Scheme == "https" || (u.Scheme == "http" && development && c.AllowInsecureHTTP), "server_url doit être en https")
	}
	add(development || !c.AllowInsecureHTTP, "allow_insecure_http est réservé au binaire de développement")
	add(c.AgentName != "" && len(c.AgentName) <= 100, "agent_name est obligatoire (100 caractères max)")
	add(filepath.IsAbs(c.TokenFile), "token_file doit être un chemin absolu")
	add((c.TLS.ClientCertFile == "") == (c.TLS.ClientKeyFile == ""), "client_cert_file et client_key_file vont ensemble")
	add(c.Concurrency >= 1 && c.Concurrency <= 64, "concurrency doit être entre 1 et 64")
	add(c.ShutdownGrace >= 0 && c.ShutdownGrace <= 10*time.Minute, "shutdown_grace doit être entre 0 et 10m")
	s := c.Security
	// Aucun code ne réalise ces opérations dans le MVP : un « true » serait une fausse promesse.
	add(!s.AllowCodeExecution && !s.AllowRepositoryWrite && !s.AllowProductionDeploy, "exécution de code, écriture de dépôt et déploiement sont interdits dans cette version")
	add(!s.UploadRawReports, "upload_raw_reports n'est pas pris en charge dans cette version")
	add(s.MaxInputBytes > 0 && s.MaxArtifactBytes > 0, "les limites de taille doivent être positives")
	for name, conn := range c.Connections {
		add(uuid.MatchString(conn.ID), "connexion %q : id invalide", name)
		add(conn.Kind == Git || conn.Kind == Registry, "connexion %q : kind doit valoir git ou registry", name)
		add(conn.Provider == "" || (conn.Kind == Git && slices.Contains([]string{GitLab, GitHub}, conn.Provider)), "connexion %q : provider doit valoir gitlab ou github", name)
		add(host.MatchString(conn.Host), "connexion %q : host invalide", name)
		add(conn.CAFile == "" || filepath.IsAbs(conn.CAFile), "connexion %q : ca_file doit être un chemin absolu", name)
		for _, p := range conn.Projects {
			add(project.MatchString(p), "connexion %q : projet %q invalide (attendu : groupe/projet, groupe/** ou un identifiant)", name, p)
		}
	}
	for _, name := range s.AllowedConnections {
		conn, known := c.Connections[name]
		add(known, "connexion autorisée %q absente de connections", name)
		if known {
			add(slices.Contains(s.hosts(conn.Kind), conn.Host), "connexion %q : hôte %q hors allowlist", name, conn.Host)
		}
	}
	for name, file := range c.Credentials {
		_, known := c.Connections[name]
		add(known, "credentials : connexion %q inconnue", name)
		add(filepath.IsAbs(file), "credentials %q : chemin absolu attendu", name)
	}
	add(c.Sandbox.Socket == "" || filepath.IsAbs(c.Sandbox.Socket), "sandbox.socket doit être un chemin absolu")
	add(c.Sandbox.HelperMemoryBytes >= 256<<20, "sandbox.helper_memory_bytes doit valoir au moins 256 Mio")
	add(filepath.IsAbs(c.WorkDir), "work_dir doit être un chemin absolu")
	return errors.Join(errs...)
}

func (s Security) hosts(k Kind) []string {
	if k == Registry {
		return s.AllowedRegistryHosts
	}
	return s.AllowedGitHosts
}

// Connection retourne la connexion autorisée portant cet identifiant serveur.
func (c Config) Connection(id string) (Connection, bool) {
	for _, name := range c.Security.AllowedConnections {
		if conn := c.Connections[name]; conn.ID == id && slices.Contains(c.Security.hosts(conn.Kind), conn.Host) {
			return conn, true
		}
	}
	return Connection{}, false
}

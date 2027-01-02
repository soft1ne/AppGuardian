// Package scan analyse un dépôt et transforme les rapports natifs en inventaire normalisé. Tout doute devient une couverture
// partielle ou une erreur, jamais une absence de constat.
package scan

import "time"

type Coverage struct {
	Ecosystems  []string `json:"ecosystems"`
	Unsupported []string `json:"unsupported"`
}

// Knowledge est la base de vulnérabilités réellement utilisée.
type Knowledge struct {
	BundleID  string    `json:"bundle_id"`
	UpdatedAt time.Time `json:"updated_at"`
	Stale     bool      `json:"stale"`
}

type Scanner struct {
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	Status    string     `json:"status"`
	ErrorCode string     `json:"error_code,omitempty"`
	Coverage  Coverage   `json:"coverage"`
	Knowledge *Knowledge `json:"knowledge,omitempty"`
}

// Component est une ligne « component » de l'inventaire.
type Component struct {
	Kind      string   `json:"kind"`
	Type      string   `json:"type"`
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	PURL      string   `json:"purl,omitempty"`
	Locations []string `json:"locations"`
}

// Package identifie le composant visé par un constat.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
}

// Finding est une ligne « finding » de l'inventaire.
type Finding struct {
	Kind          string   `json:"kind"`
	Class         string   `json:"class"`
	RuleID        string   `json:"rule_id"`
	Aliases       []string `json:"aliases,omitempty"`
	Severity      string   `json:"severity"`
	Component     *Package `json:"component,omitempty"`
	Location      string   `json:"location"`
	Line          int      `json:"line,omitempty"`
	FixedVersions []string `json:"fixed_versions,omitempty"`
	Title         string   `json:"title,omitempty"`
}

type header struct {
	Kind          string `json:"kind"`
	SchemaVersion int    `json:"schema_version"`
	Components    int    `json:"components"`
	Findings      int    `json:"findings"`
}

type Snapshot struct {
	Scope        string    `json:"scope"`
	ImmutableRef string    `json:"immutable_ref"`
	RequestedRef *string   `json:"requested_ref"`
	CapturedAt   time.Time `json:"captured_at"`
}

type Artifacts struct {
	Inventory string  `json:"inventory"`
	SBOM      *string `json:"sbom"`
}

type Counts struct {
	Components int `json:"components"`
	Findings   int `json:"findings"`
}

// Result suit results/scan-result.v2.json.
type Result struct {
	SchemaVersion int       `json:"schema_version"`
	Profile       string    `json:"profile"`
	Snapshot      Snapshot  `json:"snapshot"`
	Scanners      []Scanner `json:"scanners"`
	Artifacts     Artifacts `json:"artifacts"`
	Counts        Counts    `json:"counts"`
	Warnings      []string  `json:"warnings"`
}

const (
	complete = "complete"
	partial  = "partial"
	failed   = "error"

	inventoryFile = "inventory.ndjson"
	sbomFile      = "sbom.cdx.json"
	maxLines      = 100_000
)

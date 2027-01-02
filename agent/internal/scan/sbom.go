package scan

import (
	"archive/tar"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/policy"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// Une SBOM importée est une donnée hostile. Elle est relue par un processus isolé, réduite à des champs connus, puis réécrite :
// Trivy ne voit jamais le document d'origine.

const (
	componentsFile = "components.ndjson"
	trivyProperty  = "aquasecurity:trivy:"
	maxPythonForms = 6 // tirets d'un nom Python dont toutes les formes sont essayées (64 au plus)

	pythonNameForms     = "python_name_forms"
	systemSourcePackage = "system_source_package"
)

var (
	specVersion    = regexp.MustCompile(`^1\.[0-9]{1,2}$`)
	qualifier      = regexp.MustCompile(`^[A-Za-z0-9._:~+-]{1,64}$`)
	systemName     = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,31}$`)
	imageDigest    = regexp.MustCompile(`sha256:[0-9a-f]{64}$`)
	commitID       = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	observed       = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+_-]{0,63}$`)
	systemPackages = []string{"deb", "apk", "rpm"}
	// runtimes reconnus parmi les binaires que Syft identifie dans une image.
	runtimes = map[string]string{"node": "node", "php": "php", "php-cli": "php", "php-fpm": "php", "python": "python", "ruby": "ruby", "postgresql": "postgresql", "mysql": "mysql", "mariadb": "mariadb", "redis": "redis", "valkey": "valkey", "nginx": "nginx", "traefik": "traefik"}
)

type Generator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type System struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Subject struct {
	Name   *string `json:"name"`
	Digest *string `json:"digest"`
	Commit *string `json:"commit"`
}

// Document est ce que la SBOM dit d'elle-même. Le serveur décide seul si la combinaison est qualifiée.
type Document struct {
	Format      string     `json:"format"`
	SpecVersion string     `json:"spec_version"`
	Generator   *Generator `json:"generator"`
	Subject     Subject    `json:"subject"`
	System      *System    `json:"system"`
}

type Prepared struct {
	Document    Document `json:"document"`
	Conversions []string `json:"conversions"`
	Warnings    []string `json:"warnings"`
	Unreadable  int      `json:"unreadable"` // composants sans identité exploitable
}

// kept est une ligne de components.ndjson ; son rang donne la référence transmise à Trivy.
type kept struct {
	Component
	Reason string `json:"reason,omitempty"` // pourquoi ce paquet ne peut pas être évalué
}

type cdxComponent struct {
	Type       string                         `json:"type"`
	Name       string                         `json:"name"`
	Version    string                         `json:"version"`
	PURL       string                         `json:"purl"`
	Properties []struct{ Name, Value string } `json:"properties"`
	Components []cdxComponent                 `json:"components"`
}

type cdxDocument struct {
	BOMFormat   string         `json:"bomFormat"`
	SPDXVersion string         `json:"spdxVersion"`
	SpecVersion string         `json:"specVersion"`
	Components  []cdxComponent `json:"components"`
	Metadata    struct {
		Component cdxComponent    `json:"component"`
		Tools     json.RawMessage `json:"tools"`
	} `json:"metadata"`
}

func invalidSBOM(detail string) error { return &policy.Error{Code: "SBOM_INVALID", Detail: detail} }

func (c cdxComponent) property(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// generator accepte les deux formes de metadata.tools. Syft ou Trivy priment sur un outil qui aurait ensuite complété le document.
func generator(raw json.RawMessage) *Generator {
	type entry struct{ Name, Version string }
	var modern struct{ Components []entry }
	var old []entry
	if json.Unmarshal(raw, &modern) != nil {
		_ = json.Unmarshal(raw, &old)
	}
	var found *Generator
	for _, t := range append(modern.Components, old...) {
		name, _ := scrub(strings.ToLower(t.Name))
		version, _ := scrub(strings.TrimPrefix(t.Version, "v"))
		if !text(name, 64) || !text(version, 64) {
			continue
		}
		if name == "syft" || name == "trivy" {
			return &Generator{name, version}
		}
		if found == nil {
			found = &Generator{name, version}
		}
	}
	return found
}

func subject(c cdxComponent, warnings *[]string) Subject {
	var s Subject
	if name, _ := scrub(c.Name); text(name, 512) {
		s.Name = &name
	}
	digests := map[string]bool{}
	for _, p := range c.Properties {
		if p.Name == trivyProperty+"RepoDigest" {
			digests[imageDigest.FindString(p.Value)] = true
		}
	}
	if c.Type == "container" {
		digests[imageDigest.FindString(c.Version)] = true
		id, _, _ := strings.Cut(c.PURL, "?")
		digests[imageDigest.FindString(strings.ReplaceAll(id, "%3A", ":"))] = true
	}
	delete(digests, "")
	switch {
	case len(digests) == 1:
		for d := range digests {
			s.Digest = &d
		}
	case len(digests) > 1:
		*warnings = append(*warnings, "subject_ambiguous")
	}
	if c.Type == "application" && commitID.MatchString(c.Version) {
		s.Commit = &c.Version
	}
	return s
}

// Prepare lit une SBOM CycloneDX, écrit l'inventaire de travail dans dir et la SBOM réduite, en tar, dans out.
// onlyPython ne garde que les paquets Python : c'est le complément d'une analyse de dépôt.
func Prepare(raw []byte, dir string, onlyPython bool, out io.Writer) (Prepared, error) {
	p := Prepared{Conversions: []string{}, Warnings: []string{}}
	var d cdxDocument
	if json.Unmarshal(raw, &d) != nil {
		return p, invalidSBOM("SBOM illisible : JSON attendu")
	}
	if d.BOMFormat != "CycloneDX" {
		if d.SPDXVersion != "" {
			return p, &policy.Error{Code: "SBOM_UNSUPPORTED", Detail: "format SPDX non pris en charge : fournir du CycloneDX JSON"}
		}
		return p, invalidSBOM("SBOM CycloneDX JSON attendue")
	}
	if !specVersion.MatchString(d.SpecVersion) {
		return p, invalidSBOM("version de CycloneDX absente ou invalide")
	}
	if !slices.Contains([]string{"1.4", "1.5", "1.6", "1.7"}, d.SpecVersion) {
		return p, &policy.Error{Code: "SBOM_UNSUPPORTED", Detail: "version de CycloneDX non prise en charge : 1.4 à 1.7 attendue"}
	}
	p.Document = Document{Format: "cyclonedx-json", SpecVersion: d.SpecVersion, Generator: generator(d.Metadata.Tools)}
	p.Document.Subject = subject(d.Metadata.Component, &p.Warnings)

	var all []cdxComponent
	var flatten func([]cdxComponent)
	flatten = func(list []cdxComponent) {
		for _, c := range list {
			all = append(all, c)
			flatten(c.Components)
		}
	}
	flatten(d.Components)
	var systems []System
	for _, c := range all {
		name := strings.ToLower(c.Name)
		if version, _ := scrub(c.Version); c.Type == "operating-system" && systemName.MatchString(name) && text(version, 64) && !slices.Contains(systems, System{name, version}) {
			systems = append(systems, System{name, version})
		}
	}
	switch len(systems) {
	case 1:
		p.Document.System = &systems[0]
	case 0:
	default:
		p.Warnings = append(p.Warnings, "several_systems")
	}

	b := builder{prepared: &p, index: map[string]int{}, syft: p.Document.Generator != nil && p.Document.Generator.Name == "syft"}
	if s := p.Document.System; s != nil && !onlyPython {
		b.sbom = append(b.sbom, object{"bom-ref": "system", "type": "operating-system", "name": s.Name, "version": s.Version})
		b.lines = append(b.lines, kept{Component: Component{Kind: "component", Type: "platform", Ecosystem: "runtime", Name: s.Name, Version: s.Version, Locations: []string{}}})
	}
	for _, c := range all {
		if err := b.add(c, onlyPython); err != nil {
			return p, err
		}
	}
	slices.Sort(p.Conversions)
	slices.Sort(p.Warnings)
	p.Warnings = slices.Compact(p.Warnings)
	if err := create(filepath.Join(dir, componentsFile), 256<<20, func(e *json.Encoder) error {
		for _, l := range b.lines {
			if err := e.Encode(l); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return p, err
	}
	reduced, err := json.Marshal(object{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": b.sbom})
	if err != nil {
		return p, err
	}
	if len(reduced) > sandbox.MaxSBOM {
		return p, tooMany()
	}
	w := tar.NewWriter(out)
	if err := w.WriteHeader(&tar.Header{Name: sandbox.SBOMFile, Typeflag: tar.TypeReg, Size: int64(len(reduced)), Mode: 0o644}); err != nil {
		return p, err
	}
	if _, err := w.Write(reduced); err != nil {
		return p, err
	}
	return p, w.Close()
}

type builder struct {
	prepared *Prepared
	syft     bool
	index    map[string]int
	lines    []kept
	sbom     []any
}

func (b *builder) converted(name string) {
	if !slices.Contains(b.prepared.Conversions, name) {
		b.prepared.Conversions = append(b.prepared.Conversions, name)
	}
}

func (b *builder) add(c cdxComponent, onlyPython bool) error {
	if c.Type == "file" || c.Type == "operating-system" || (c.Type == "application" && c.PURL == "") {
		return nil // un fichier de verrouillage ou un binaire sans identité n'est pas un paquet
	}
	v := inventory{index: map[Package]int{}}
	pkg, ok := v.identify(c.PURL, "generic", c.Name, c.Version)
	if onlyPython && pkg.Ecosystem != "pypi" {
		return nil
	}
	if !ok {
		b.prepared.Unreadable++
		return nil
	}
	if slices.Contains(systemPackages, pkg.Ecosystem) {
		pkg = withEpoch(pkg, c.PURL)
	}
	line := kept{Component: Component{Kind: "component", Type: "library", Ecosystem: pkg.Ecosystem, Name: pkg.Name, Version: pkg.Version, PURL: pkg.PURL, Locations: []string{}}}
	for _, p := range c.Properties {
		if p.Name == trivyProperty+"FilePath" || (strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path")) {
			if l := v.clean(location(p.Value)); len(line.Locations) < 16 && text(l, 1024) && !slices.Contains(line.Locations, l) {
				line.Locations = append(line.Locations, l)
			}
		}
	}
	if v.redacted {
		b.prepared.Warnings = append(b.prepared.Warnings, "sensitive_value_redacted")
	}
	key := pkg.Ecosystem + "\x00" + pkg.Name + "\x00" + pkg.Version + "\x00" + pkg.PURL
	if i, known := b.index[key]; known {
		for _, l := range line.Locations {
			if have := &b.lines[i]; len(have.Locations) < 16 && !slices.Contains(have.Locations, l) {
				have.Locations = append(have.Locations, l)
			}
		}
		return nil
	}
	if runtime := runtimes[pkg.Name]; pkg.Ecosystem == "generic" && runtime != "" && observed.MatchString(pkg.Version) {
		b.platform(runtime, pkg.Version, line.Locations)
	}
	ref := "c" + strconv.Itoa(len(b.lines))
	b.index[key] = len(b.lines)
	entry := object{"bom-ref": ref, "type": "library", "name": pkg.Name, "version": pkg.Version, "purl": pkg.PURL}
	switch {
	case pkg.PURL == "":
		line.Reason = "identity_unreadable"
	case pkg.Version == "unknown":
		line.Reason = "version_missing"
	case slices.Contains(systemPackages, pkg.Ecosystem):
		line.Reason = b.system(c, entry)
	case pkg.Ecosystem == "pypi":
		names, complete := pythonNames(pkg.Name)
		if !complete {
			line.Reason = "python_name_ambiguous"
		}
		for i, name := range names[1:] {
			b.converted(pythonNameForms)
			b.sbom = append(b.sbom, object{"bom-ref": ref + "-" + strconv.Itoa(i+1), "type": "library", "name": name, "version": pkg.Version,
				"purl": strings.Replace(pkg.PURL, "pkg:pypi/"+pkg.Name, "pkg:pypi/"+name, 1)})
		}
	}
	b.lines = append(b.lines, line)
	if len(b.lines) > maxLines {
		return tooMany()
	}
	if pkg.PURL != "" && pkg.Version != "unknown" {
		b.sbom = append(b.sbom, entry)
	}
	return nil
}

// withEpoch range l'époque dans la version, comme Syft et dpkg. Trivy l'écrit à part : un même paquet aurait sinon deux identités.
func withEpoch(p Package, purl string) Package {
	_, query, _ := strings.Cut(purl, "?")
	for part := range strings.SplitSeq(query, "&") {
		epoch, found := strings.CutPrefix(part, "epoch=")
		if _, err := strconv.ParseUint(epoch, 10, 16); found && err == nil && epoch != "0" && !strings.Contains(p.Version, ":") {
			p.Version = epoch + ":" + p.Version
			if i := strings.LastIndex(p.PURL, "@"); i > 0 {
				p.PURL = p.PURL[:i+1] + epoch + "%3A" + p.PURL[i+1:]
			}
		}
	}
	return p
}

func (b *builder) platform(name, version string, locations []string) {
	for _, l := range b.lines {
		if l.Type == "platform" && l.Name == name && l.Version == version {
			return
		}
	}
	b.lines = append(b.lines, kept{Component: Component{Kind: "component", Type: "platform", Ecosystem: "runtime", Name: name, Version: version, Locations: locations}})
}

// pythonNames rend les noms équivalents selon PyPI. Les verrous récents écrivent « zope-interface », la base de Trivy range parfois
// les failles sous « zope.interface » : avec une seule forme, elles manqueraient sans bruit.
func pythonNames(name string) (names []string, complete bool) {
	parts := strings.Split(name, "-")
	names = []string{name}
	if n := len(parts) - 1; n <= maxPythonForms {
		for mask := 1; mask < 1<<n; mask++ {
			form := parts[0]
			for i, part := range parts[1:] {
				form += map[bool]string{true: ".", false: "-"}[mask>>i&1 == 1] + part
			}
			names = append(names, form)
		}
		return names, true
	}
	return append(names, strings.Join(parts, "."), parts[0]+"."+strings.Join(parts[1:], "-")), false
}

// system rend à un paquet du système son paquet source, pour lequel les failles sont publiées. Trivy l'écrit dans ses propriétés,
// Syft dans la purl (« upstream »), où Trivy ne le lit pas. Syft l'omet quand les deux noms sont identiques.
func (b *builder) system(c cdxComponent, entry object) (reason string) {
	_, query, _ := strings.Cut(c.PURL, "?")
	query, _, _ = strings.Cut(query, "#")
	q, err := url.ParseQuery(strings.ReplaceAll(query, "+", "%2B"))
	if err != nil {
		q = url.Values{}
	}
	var keep []string
	for _, k := range []string{"arch", "distro"} {
		if qualifier.MatchString(q.Get(k)) {
			keep = append(keep, k+"="+url.QueryEscape(q.Get(k)))
		}
	}
	if keep != nil {
		entry["purl"] = entry["purl"].(string) + "?" + strings.Join(keep, "&")
	}
	name, version := entry["name"].(string), entry["version"].(string)
	entry["name"] = name[strings.LastIndex(name, "/")+1:]
	source := map[string]string{}
	if c.property(trivyProperty+"SrcName") != "" {
		for _, k := range []string{"SrcName", "SrcVersion", "SrcRelease", "SrcEpoch", "PkgType"} {
			if value := c.property(trivyProperty + k); qualifier.MatchString(value) {
				source[k] = value
			}
		}
	} else if b.syft || q.Get("upstream") != "" {
		b.converted(systemSourcePackage)
		kind, _, _ := strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "/")
		upstream := q.Get("upstream")
		if upstream == "" {
			upstream = entry["name"].(string)
		}
		var at string
		if source["SrcName"], at, _ = strings.Cut(upstream, "@"); at == "" {
			at = version
		}
		if before, rest, found := strings.Cut(at, ":"); found {
			source["SrcEpoch"], at = before, rest
		}
		source["SrcVersion"] = at
		if i := strings.LastIndex(at, "-"); i > 0 && kind != "apk" {
			source["SrcVersion"], source["SrcRelease"] = at[:i], at[i+1:]
		}
		source["PkgType"] = map[string]string{"deb": "debian", "apk": "alpine"}[kind]
		if s := b.prepared.Document.System; s != nil {
			source["PkgType"] = s.Name
		}
	}
	if g := b.prepared.Document.Generator; len(source) == 0 && g != nil && g.Name == "trivy" {
		return "" // paquet virtuel d'Alpine : Trivy lui-même n'y voit aucun paquet source
	}
	if !qualifier.MatchString(source["SrcName"]) || !qualifier.MatchString(source["SrcVersion"]) {
		return "source_package_unknown"
	}
	var properties []any
	for _, k := range slices.Sorted(maps.Keys(source)) {
		if source[k] != "" {
			properties = append(properties, object{"name": trivyProperty + k, "value": source[k]})
		}
	}
	entry["properties"] = properties
	return ""
}

type EcosystemCount struct {
	Ecosystem    string   `json:"ecosystem"`
	Packages     int      `json:"packages"`
	NotEvaluated int      `json:"not_evaluated"`
	Reasons      []string `json:"reasons"`
}

type evaluationScanner struct {
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	Status    string     `json:"status"`
	ErrorCode string     `json:"error_code,omitempty"`
	Knowledge *Knowledge `json:"knowledge,omitempty"`
}

// Evaluation suit results/sbom-evaluation.v1.json.
type Evaluation struct {
	SchemaVersion int               `json:"schema_version"`
	Profile       string            `json:"profile"`
	SHA256        string            `json:"sbom_sha256"`
	Document      Document          `json:"document"`
	Conversions   []string          `json:"conversions"`
	Ecosystems    []EcosystemCount  `json:"ecosystems"`
	Scanner       evaluationScanner `json:"scanner"`
	Artifacts     struct {
		Inventory string `json:"inventory"`
	} `json:"artifacts"`
	Counts   Counts   `json:"counts"`
	Warnings []string `json:"warnings"`
}

func readLines(dir string) ([]kept, error) {
	f, err := os.Open(filepath.Join(dir, componentsFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []kept
	d := json.NewDecoder(bufio.NewReader(f))
	for {
		var l kept
		if err := d.Decode(&l); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
}

// matched relie chaque élément du rapport de Trivy à la ligne qui l'a produit, par la référence que nous avons choisie.
// seen dit quels paquets Trivy a reconnus : un paquet absent de sa liste n'a pas été évalué, même sans erreur.
func matched(raw []byte, lines []kept) (found []Finding, seen map[int]bool, err error) {
	d, err := parseTrivy(raw, "cyclonedx")
	if err != nil {
		return nil, nil, err
	}
	line := func(ref string) (int, bool) {
		ref, _, _ = strings.Cut(strings.TrimPrefix(ref, "c"), "-")
		i, err := strconv.Atoi(ref)
		return i, err == nil && i >= 0 && i < len(lines) && lines[i].Type == "library"
	}
	v, seen, known := &inventory{}, map[int]bool{}, map[string]bool{}
	for _, r := range d.Results {
		for _, p := range r.Packages {
			if i, ok := line(p.Identifier.BOMRef); ok {
				seen[i] = true
			}
		}
		for _, x := range r.Vulnerabilities {
			i, ok := line(x.PkgIdentifier.BOMRef)
			if !ok {
				return nil, nil, errReport
			}
			one, err := x.finding(v)
			if err != nil {
				return nil, nil, err
			}
			c := lines[i].Component
			one.Component = &Package{c.Ecosystem, c.Name, c.Version, c.PURL}
			locations := c.Locations
			if len(locations) == 0 {
				locations = []string{"sbom"}
			}
			for _, l := range locations {
				key := fmt.Sprint(i, "\x00", one.RuleID, "\x00", l)
				if known[key] {
					continue // deux formes du même nom, même faille
				}
				known[key] = true
				one.Location = l
				if found = append(found, one); len(found) > maxLines {
					return nil, nil, tooMany()
				}
			}
		}
	}
	return found, seen, nil
}

func (e *Evaluation) scan(in sandbox.Result) []byte {
	e.Scanner = evaluationScanner{Name: "trivy", Version: "unknown", Status: failed, ErrorCode: "SCANNER_MISSING"}
	for _, t := range in.Tools {
		if t.Name != "trivy" {
			continue
		}
		e.Scanner.Version, e.Scanner.ErrorCode = t.Version, toolErrors[t.Status]
		if in.Database != nil {
			e.Scanner.Knowledge = &Knowledge{in.Database.ID, in.Database.UpdatedAt.UTC().Truncate(time.Second), in.Database.Stale}
		}
		if t.Status == sandbox.OK {
			e.Scanner.Status = complete
			return t.Report
		}
		if e.Scanner.ErrorCode == "" {
			e.Scanner.ErrorCode = "SCANNER_FAILED"
		}
	}
	return nil
}

// Evaluate lit le rapport et écrit l'inventaire. Chaque paquet non évalué est compté avec son motif.
func Evaluate(p Prepared, in sandbox.Result, dir string, maxArtifact int64) (Evaluation, error) {
	e := Evaluation{SchemaVersion: 1, Profile: in.Profile, Document: p.Document, Conversions: p.Conversions, Ecosystems: []EcosystemCount{}, Warnings: p.Warnings}
	lines, err := readLines(dir)
	if err != nil {
		return e, err
	}
	v, seen := &inventory{index: map[Package]int{}}, map[int]bool{}
	if raw := e.scan(in); raw != nil {
		v.findings, seen, err = matched(raw, lines)
		if limit := (*policy.Error)(nil); errors.As(err, &limit) {
			return e, err
		} else if err != nil {
			e.Scanner.Status, e.Scanner.ErrorCode, v.findings, seen = failed, ReportInvalid, nil, map[int]bool{}
		}
	}
	counts := map[string]*EcosystemCount{}
	miss := func(ecosystem, reason string, packages int) {
		c := counts[ecosystem]
		if c == nil {
			c = &EcosystemCount{Ecosystem: ecosystem, Reasons: []string{}}
			counts[ecosystem] = c
		}
		c.Packages += packages
		if reason == "" {
			return
		}
		c.NotEvaluated += packages
		if !slices.Contains(c.Reasons, reason) {
			c.Reasons = append(c.Reasons, reason)
		}
	}
	for i, l := range lines {
		v.components = append(v.components, l.Component)
		if l.Type != "library" {
			continue
		}
		reason := l.Reason
		if reason == "" && !seen[i] {
			reason = "package_not_recognised"
		}
		miss(l.Ecosystem, reason, 1)
	}
	if p.Unreadable > 0 {
		miss("unknown", "identity_unreadable", p.Unreadable)
	}
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		slices.Sort(counts[name].Reasons)
		e.Ecosystems = append(e.Ecosystems, *counts[name])
	}
	if len(e.Ecosystems) > 64 || len(v.components) > maxLines {
		return e, tooMany()
	}
	e.Counts = Counts{len(v.components), len(v.findings)}
	return e, v.write(filepath.Join(dir, inventoryFile), maxArtifact)
}

// Complement ajoute à l'inventaire d'un dépôt les failles Python que l'analyse directe ne voit pas sous le nom écrit dans le verrou.
func Complement(in sandbox.Result, database, dir string, maxArtifact int64) (Counts, error) {
	var e Evaluation
	raw := e.scan(in)
	if raw == nil || e.Scanner.Knowledge == nil || e.Scanner.Knowledge.BundleID != database {
		return Counts{}, errReport
	}
	lines, err := readLines(dir)
	if err != nil {
		return Counts{}, err
	}
	extra, _, err := matched(raw, lines)
	if err != nil {
		return Counts{}, err
	}
	path := filepath.Join(dir, inventoryFile)
	f, err := os.Open(path)
	if err != nil {
		return Counts{}, err
	}
	defer f.Close()
	v, known := &inventory{}, map[string]bool{}
	key := func(f Finding) string { return fmt.Sprint(f.RuleID, "\x00", *f.Component, "\x00", f.Location) }
	d := json.NewDecoder(bufio.NewReader(f))
	for {
		var l json.RawMessage
		if err := d.Decode(&l); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return Counts{}, err
		}
		var kind struct{ Kind string }
		_ = json.Unmarshal(l, &kind)
		var c Component
		var one Finding
		switch kind.Kind {
		case "component":
			err = json.Unmarshal(l, &c)
			v.components = append(v.components, c)
		case "finding":
			if err = json.Unmarshal(l, &one); err == nil && one.Component != nil {
				known[key(one)] = true
			}
			v.findings = append(v.findings, one)
		}
		if err != nil {
			return Counts{}, err
		}
	}
	for _, one := range extra {
		if !known[key(one)] {
			v.findings = append(v.findings, one)
		}
	}
	if len(v.findings) > maxLines {
		return Counts{}, tooMany()
	}
	if err := os.Remove(path); err != nil {
		return Counts{}, err
	}
	return Counts{len(v.components), len(v.findings)}, v.write(path, maxArtifact)
}

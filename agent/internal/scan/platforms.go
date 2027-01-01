package scan

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// platforms relève les socles déclarés par le dépôt. Une déclaration n'est pas une observation : rien ne dit que l'application
// construite ou déployée utilise cette version.
type platforms struct {
	list     []Component
	redacted bool
	overflow bool
}

const maxPlatforms = 500

var (
	plainVersion = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]{0,63}$|^lts/[a-z*]{1,32}$`)
	goVersion    = regexp.MustCompile(`(?m)^(?:go|toolchain)[ \t]+(?:go)?([0-9][0-9A-Za-z.]{0,31})[ \t]*(?://.*)?\r?$`)
	argument     = regexp.MustCompile(`^(?i:ARG)[ \t]+([A-Za-z_][A-Za-z0-9_]*)=["']?([^"'\s]+)["']?`)
	variable     = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}?`)
)

func (*platforms) Wants(name string) bool {
	switch base := path.Base(name); base {
	case "package.json", "composer.json", "go.mod", ".nvmrc", ".node-version", ".python-version", ".ruby-version", ".php-version", "global.json":
		return true
	default:
		return base == "Dockerfile" || base == "Containerfile" || strings.HasPrefix(base, "Dockerfile.") || strings.HasSuffix(base, ".Dockerfile")
	}
}

func (p *platforms) add(ecosystem, name, version, file string) {
	if len(p.list) >= maxPlatforms {
		p.overflow = true
		return
	}
	version, a := scrub(strings.TrimSpace(version))
	name, b := scrub(name)
	file, c := scrub(file)
	p.redacted = p.redacted || a || b || c
	if text(name, 512) && text(version, 256) && text(file, 1024) {
		p.list = append(p.list, Component{Type: "platform", Ecosystem: ecosystem, Name: name, Version: version, Locations: []string{file}})
	}
}

func (p *platforms) Inspect(name string, content []byte) {
	first, _, _ := strings.Cut(strings.TrimSpace(string(content)), "\n")
	plain := func(runtime string) {
		if v := strings.TrimSpace(first); plainVersion.MatchString(v) {
			p.add("runtime", runtime, v, name)
		}
	}
	switch base := path.Base(name); base {
	case "package.json":
		var d struct {
			Engines map[string]any `json:"engines"`
		}
		if json.Unmarshal(content, &d) == nil {
			if v, ok := d.Engines["node"].(string); ok {
				p.add("runtime", "node", v, name)
			}
		}
	case "composer.json":
		var d struct {
			Require map[string]any `json:"require"`
		}
		if json.Unmarshal(content, &d) == nil {
			if v, ok := d.Require["php"].(string); ok {
				p.add("runtime", "php", v, name)
			}
		}
	case "global.json":
		var d struct {
			SDK struct {
				Version string `json:"version"`
			} `json:"sdk"`
		}
		if json.Unmarshal(content, &d) == nil {
			p.add("runtime", "dotnet", d.SDK.Version, name)
		}
	case "go.mod":
		if m := goVersion.FindSubmatch(content); m != nil {
			p.add("runtime", "go", string(m[1]), name)
		}
	case ".nvmrc", ".node-version":
		plain("node")
	case ".python-version":
		plain("python")
	case ".ruby-version":
		plain("ruby")
	case ".php-version":
		plain("php")
	default:
		p.dockerfile(name, string(content))
	}
}

// dockerfile relève les images de base. Seules les valeurs par défaut des ARG sont connues hors construction.
func (p *platforms) dockerfile(file, content string) {
	arguments, stages := map[string]string{}, map[string]bool{"scratch": true}
	for line := range strings.Lines(content) {
		line = strings.TrimSpace(line)
		if m := argument.FindStringSubmatch(line); m != nil {
			arguments[m[1]] = m[2]
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		fields = fields[1:]
		for len(fields) > 0 && strings.HasPrefix(fields[0], "--") {
			fields = fields[1:]
		}
		if len(fields) == 0 {
			continue
		}
		image := variable.ReplaceAllStringFunc(fields[0], func(v string) string {
			m := variable.FindStringSubmatch(v)
			if value, known := arguments[m[1]]; known {
				return value
			}
			if m[2] != "" {
				return m[2]
			}
			return v
		})
		if !stages[strings.ToLower(image)] {
			reference, digest, pinned := strings.Cut(image, "@")
			version := "latest" // c'est ce que Docker choisirait
			if i := strings.LastIndex(reference, ":"); i > strings.LastIndex(reference, "/") {
				reference, version = reference[:i], reference[i+1:]
			} else if pinned {
				version = ""
			}
			if pinned {
				version = strings.TrimPrefix(version+"@"+digest, "@")
			}
			if strings.Contains(image, "$") {
				reference, version = fields[0], "unresolved"
			}
			p.add("oci", reference, version, file)
		}
		if len(fields) >= 3 && strings.EqualFold(fields[1], "AS") {
			stages[strings.ToLower(fields[2])] = true
		}
	}
}

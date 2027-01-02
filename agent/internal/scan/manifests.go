package scan

import (
	"maps"
	"path"
	"slices"
	"strings"
)

// locks : fichiers dont Trivy et Syft tirent des versions exactes, hors ligne.
var locks = map[string]string{
	"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm", "composer.lock": "composer",
	"poetry.lock": "pypi", "Pipfile.lock": "pypi", "uv.lock": "pypi", "go.mod": "golang", "Gemfile.lock": "gem", "Cargo.lock": "cargo",
	"packages.lock.json": "nuget", "packages.config": "nuget",
}

// manifests : dépendances déclarées dont les versions réelles exigent un fichier de verrouillage.
var manifests = map[string]string{
	"package.json": "npm", "composer.json": "composer", "Pipfile": "pypi", "pyproject.toml": "pypi", "Gemfile": "gem", "Cargo.toml": "cargo",
}

// unresolved : hors ligne, les versions transitives ne sont pas calculables de façon fiable.
var unresolved = map[string]string{"pom.xml": "maven", "build.gradle": "maven", "build.gradle.kts": "maven", "requirements.txt": "pypi"}

// maxLocks borne la liste transmise à la normalisation ; au-delà, la couverture est déclarée partielle.
const maxLocks = 2000

// lockfiles liste les fichiers que les outils doivent prouver avoir lus. Trivy et Syft ignorent sans erreur un verrou qu'ils ne savent
// pas lire : sans ce contrôle, un fichier abîmé, même volontairement, passerait pour une absence de vulnérabilité.
func lockfiles(paths []string) (found []string, truncated bool) {
	found = []string{}
	for _, p := range paths {
		if locks[path.Base(p)] == "" {
			continue
		}
		if len(found) == maxLocks {
			return found, true
		}
		found = append(found, p)
	}
	return found, false
}

// ecosystems sépare ce qui est couvert de ce qui ne l'est pas. Un manifeste sans verrou, ici ou dans un dossier parent,
// n'est jamais « sans vulnérabilité » : il est non couvert.
func ecosystems(paths []string) (covered, unsupported []string) {
	locked := map[string]bool{}
	yes, no := map[string]bool{}, map[string]bool{}
	for _, p := range paths {
		if e := locks[path.Base(p)]; e != "" {
			locked[e+"\x00"+path.Dir(p)] = true
			yes[e] = true
		}
	}
	for _, p := range paths {
		base := path.Base(p)
		e := unresolved[base]
		if strings.HasSuffix(base, ".csproj") {
			if !locked["nuget\x00"+path.Dir(p)] {
				e = "nuget"
			}
		}
		if declared := manifests[base]; declared != "" {
			e = declared
			for dir := path.Dir(p); ; dir = path.Dir(dir) {
				if locked[declared+"\x00"+dir] {
					e = ""
					break
				}
				if dir == "." {
					break
				}
			}
		}
		if e != "" {
			no[e] = true
		}
	}
	return slices.AppendSeq([]string{}, slices.Values(slices.Sorted(maps.Keys(yes)))), slices.AppendSeq([]string{}, slices.Values(slices.Sorted(maps.Keys(no))))
}

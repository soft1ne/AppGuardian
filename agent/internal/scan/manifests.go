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
	"poetry.lock": "pip", "Pipfile.lock": "pip", "uv.lock": "pip", "go.mod": "gomod", "Gemfile.lock": "bundler", "Cargo.lock": "cargo",
	"packages.lock.json": "nuget", "packages.config": "nuget",
}

// manifests : dépendances déclarées dont les versions réelles exigent un fichier de verrouillage.
var manifests = map[string]string{
	"package.json": "npm", "composer.json": "composer", "Pipfile": "pip", "pyproject.toml": "pip", "Gemfile": "bundler", "Cargo.toml": "cargo",
}

// unresolved : hors ligne, les versions transitives ne sont pas calculables de façon fiable.
var unresolved = map[string]string{"pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle", "requirements.txt": "pip"}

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

package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"github.com/soft1ne/appguardian/agent/internal/relay"
	"github.com/soft1ne/appguardian/agent/internal/sandbox"
)

// Ce fichier tourne DANS la sandbox de résolution. Tout ce qu'il rend est recontrôlé dehors.

const (
	insideRelay = "/relay.sock"
	bridge      = "127.0.0.1:8080"
)

var knownStates = map[string]bool{sandbox.Solved: true, sandbox.Unresolvable: true, relay.TooRecent: true, relay.NoDate: true, relay.Absent: true, relay.Down: true}

// RunResolution lit la demande, lance npm ou Composer sans script ni greffon, et écrit le verrou obtenu.
func RunResolution(out io.Writer) error {
	raw, err := os.ReadFile("/input/request.json")
	if err != nil {
		return err
	}
	var q sandbox.Resolution
	if err := json.Unmarshal(raw, &q); err != nil {
		return err
	}
	l, err := net.Listen("tcp", bridge)
	if err != nil {
		return err
	}
	go serveBridge(l)
	base := "http://" + bridge
	if q.AllowRecent {
		base += "/recent/" + q.Ecosystem + "/" + q.Package + "=" + q.Version + "/="
	}
	state := stateOf(base + "/status/" + q.Ecosystem + "/" + q.Package + "=" + q.Version)
	answer := sandbox.Resolved{State: state}
	if state == relay.Available {
		solve := composerLock
		if q.Ecosystem == "npm" {
			solve = npmLock
		}
		if lock, err := solve(q, base); err != nil {
			answer.State = sandbox.Unresolvable
		} else {
			answer = sandbox.Resolved{State: sandbox.Solved, Lock: lock}
		}
	}
	return json.NewEncoder(out).Encode(answer)
}

// serveBridge donne à npm et à Composer l'adresse locale qu'ils savent joindre ; derrière, il n'y a que le relais.
func serveBridge(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			up, err := net.Dial("unix", insideRelay)
			if err != nil {
				return
			}
			defer up.Close()
			go func() { _, _ = io.Copy(up, c); _ = up.(*net.UnixConn).CloseWrite() }()
			_, _ = io.Copy(c, up)
		}()
	}
}

func stateOf(url string) string {
	resp, err := (&http.Client{Timeout: time.Minute}).Get(url)
	if err != nil {
		return relay.Down
	}
	defer resp.Body.Close()
	var s struct{ State string }
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&s) != nil || (s.State != relay.Available && !knownStates[s.State]) {
		return relay.Down
	}
	return s.State
}

const work = "/tmp/work"

func write(files map[string][]byte) error {
	errs := []error{os.MkdirAll(work, 0o700)}
	for name, raw := range files {
		errs = append(errs, os.WriteFile(filepath.Join(work, name), raw, 0o600))
	}
	return errors.Join(errs...)
}

func execute(env []string, argv ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Dir, c.Env = work, append([]string{"HOME=/tmp/home", "TMPDIR=/tmp", "NO_COLOR=1", "CI=1"}, env...)
	return c.Run() // la sortie, qui peut citer le projet, n'est pas conservée
}

func npmLock(q sandbox.Resolution, base string) ([]byte, error) {
	npm := func(args ...string) error {
		return execute([]string{"npm_config_registry=" + base + "/npm/", "npm_config_replace_registry_host=always", "npm_config_cache=/tmp/npm", "npm_config_audit=false", "npm_config_fund=false",
			"npm_config_update_notifier=false", "npm_config_ignore_scripts=true", "npm_config_git=/nonexistent", "npm_config_loglevel=silent", "npm_config_userconfig=/nonexistent", "npm_config_globalconfig=/nonexistent-global"},
			append([]string{"/usr/local/bin/node", "/usr/local/lib/node_modules/npm/bin/npm-cli.js", "--package-lock-only", "--ignore-scripts"}, args...)...)
	}
	files := map[string][]byte{"package.json": q.Manifest, "package-lock.json": q.Lock}
	if !q.Direct {
		if err := errors.Join(write(files), npm("update", q.Package)); err != nil {
			return nil, err
		}
		return os.ReadFile(filepath.Join(work, "package-lock.json"))
	}
	// Premier passage avec la version exacte, pour l'obtenir elle et non la plus récente ; second avec la contrainte du projet.
	var manifest map[string]any
	if err := json.Unmarshal(q.Manifest, &manifest); err != nil {
		return nil, err
	}
	for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		if s, ok := manifest[section].(map[string]any); ok && s[q.Package] != nil {
			s[q.Package] = q.Version
		}
	}
	exact, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	files["package.json"] = exact
	if err := errors.Join(write(files), npm("install")); err != nil {
		return nil, err
	}
	if err := errors.Join(write(map[string][]byte{"package.json": q.Manifest}), npm("install")); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(work, "package-lock.json"))
}

func composerLock(q sandbox.Resolution, base string) ([]byte, error) {
	var manifest struct {
		Config struct {
			Platform map[string]any `json:"platform"`
		} `json:"config"`
	}
	_ = json.Unmarshal(q.Manifest, &manifest)
	// Réglages globaux : le manifeste du projet reste intact, et avec lui l'empreinte que Composer écrit dans le verrou.
	config := map[string]any{"secure-http": false} // seul hôte joignable : le relais, qui parle https au registre
	_, chosen := manifest.Config.Platform["php"]
	if !chosen {
		config["platform"] = map[string]any{"php": q.PHP}
	}
	global, err := json.Marshal(map[string]any{"config": config, "repositories": []any{map[string]any{"type": "composer", "url": base + "/composer"}, map[string]any{"packagist.org": false}}})
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.MkdirAll("/tmp/composer", 0o700), os.WriteFile("/tmp/composer/config.json", global, 0o600), write(map[string][]byte{"composer.json": q.Manifest, "composer.lock": q.Lock})); err != nil {
		return nil, err
	}
	if err := execute([]string{"COMPOSER_HOME=/tmp/composer", "COMPOSER_CACHE_DIR=/tmp/composer-cache", "COMPOSER_ROOT_VERSION=1.0.0", "COMPOSER_DISABLE_XDEBUG_WARN=1", "COMPOSER_MEMORY_LIMIT=1G"},
		// Aucun processus fils : Composer ne peut lancer ni git, ni shell, même s'il le voulait.
		"/usr/local/bin/php", "-d", "disable_functions=exec,shell_exec,system,passthru,popen,proc_open,pcntl_exec", "/usr/bin/composer", "--no-interaction", "--no-plugins", "--no-scripts", "update", q.Package, "--with", q.Package+":"+q.Version,
		"--with-dependencies", "--minimal-changes", "--no-install", "--no-audit", "--ignore-platform-req=ext-*", "--ignore-platform-req=lib-*"); err != nil {
		return nil, err
	}
	lock, err := os.ReadFile(filepath.Join(work, "composer.lock"))
	if err != nil {
		return nil, err
	}
	if !chosen {
		if len(manifest.Config.Platform) == 0 {
			lock = regexp.MustCompile(`,\s*"platform-overrides": \{[^{}]*\}`).ReplaceAll(lock, nil)
		} else {
			lock = regexp.MustCompile(`\s*"php": "`+regexp.QuoteMeta(q.PHP)+`",?(\s*["}])`).ReplaceAll(lock, []byte("$1"))
		}
	}
	return lock, nil
}

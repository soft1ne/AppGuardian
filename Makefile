# Commandes du dépôt. Docker, Node 26, pnpm et Go suffisent ; PHP tourne dans l'image de développement.
SHELL := /bin/bash
.DEFAULT_GOAL := help
include versions.lock
export
ROOT := $(CURDIR)
# Derrière un proxy d'entreprise : make … PROXY_CA_FILE=/chemin/ca.pem BUILD_NETWORK=host
PROXY_CA_FILE ?= /dev/null
BUILD_NETWORK ?= default
DOCKER_BUILD = docker build -q --network $(BUILD_NETWORK) --secret id=proxy_ca,src=$(PROXY_CA_FILE) --build-arg HTTPS_PROXY --build-arg HTTP_PROXY --build-arg NO_PROXY
PHP = docker run --rm --network host --user $(shell id -u):$(shell id -g) --tmpfs /tmp:mode=1777 --env-file .cache/dev-services.env -v $(ROOT):/repo -w /repo/backend pereniq-php-dev
COMPOSER = docker run --rm --network $(subst default,bridge,$(BUILD_NETWORK)) --user $(shell id -u):$(shell id -g) -e COMPOSER_HOME=/tmp/composer -e HTTPS_PROXY -e SSL_CERT_FILE=$(if $(filter /dev/null,$(PROXY_CA_FILE)),,/ca.pem) -v $(PROXY_CA_FILE):/ca.pem:ro -v $(ROOT)/backend:/app -w /app $(COMPOSER_IMAGE) composer
COMPOSE = docker compose -f deploy/compose.yaml
.PHONY: help doctor setup services contracts lint test test-contract test-backend test-agent test-frontend test-e2e demo demo-scan demo-maintenance demo-remediation restore-check test-sandbox test-resolver build build-demo check-images up down spike licences

help: ## Liste les commandes
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-15s %s\n", $$1, $$2}'

doctor: ## Vérifie les outils et l'épinglage des versions
	@for t in docker node pnpm go openssl; do command -v $$t >/dev/null || { echo "manquant : $$t"; exit 1; }; done
	@docker info >/dev/null 2>&1 || { echo "le démon Docker ne répond pas"; exit 1; }
	@docker compose version >/dev/null && docker buildx version >/dev/null
	@docker info --format '{{json .Runtimes}}' | grep -q runsc && echo "gVisor : présent" || echo "gVisor : absent (nécessaire à « make spike » et à la phase 3)"
	@scripts/check-versions.sh

setup: ## Installe les dépendances verrouillées et l'image PHP de développement
	pnpm install --frozen-lockfile
	$(COMPOSER) install --no-interaction --no-progress --no-scripts
	$(DOCKER_BUILD) -f deploy/images/server.Dockerfile --target dev -t pereniq-php-dev --build-arg FRANKENPHP_IMAGE --build-arg COMPOSER_IMAGE --build-arg LIBPQ_IMAGE --build-arg POSTGRES_IMAGE .
	cd agent && go mod download

services: ## Démarre PostgreSQL et Valkey jetables pour les tests
	@deploy/scripts/dev-services.sh up

contracts: ## Régénère les fichiers dérivés des contrats
	cd contracts && pnpm run lint && pnpm run build

lint: services ## Style, types et analyse statique
	$(PHP) vendor/bin/pint --test
	$(PHP) vendor/bin/phpstan analyse --no-progress --memory-limit=1G
	cd frontend && pnpm run lint --max-warnings 0 && pnpm run typecheck
	cd agent && test -z "$$(gofmt -l .)" && go vet ./... && go vet -tags devhandlers ./...

test: test-contract test-backend test-agent test-frontend ## Tous les tests hors navigateur

test-contract: contracts ## Contrats : schémas, fixtures partagées, fichiers générés synchronisés
	cd contracts && pnpm test
	git diff --exit-code -- contracts/dist frontend/src/services/api-types.ts agent/internal/contracts/schemas

test-backend: services ## PHPUnit sur un vrai PostgreSQL
	$(PHP) vendor/bin/phpunit

test-agent: ## Tests Go avec détecteur de courses
	cd agent && go test -race ./... && go test -tags devhandlers ./...

test-frontend: ## Tests des vues
	cd frontend && pnpm test

build: ## Images de production
	PROXY_CA_FILE=$(PROXY_CA_FILE) BUILD_NETWORK=$(BUILD_NETWORK) deploy/scripts/build.sh prod

build-demo: ## Images de démonstration (diagnostic.ping)
	PROXY_CA_FILE=$(PROXY_CA_FILE) BUILD_NETWORK=$(BUILD_NETWORK) deploy/scripts/build.sh demo

check-images: build ## Prouve l'absence de code de développement dans les images de production
	deploy/scripts/check-prod-images.sh

demo: build-demo ## Démonstration : deux tenants, agent tué, reprise, retour tardif refusé
	cd tests/e2e && node demo.mjs

demo-scan: build-demo ## Analyse réelle depuis l'interface (root, RUNSC et TRIVY_DB_DIR requis)
	scripts/demo-scan.sh scan

demo-maintenance: build-demo ## M1 : plan de maintenance, CI, veille (root, RUNSC et TRIVY_DB_DIR requis)
	scripts/demo-scan.sh maintenance

demo-remediation: build-demo ## M2 : corrections npm et Composer (root, RUNSC et TRIVY_DB_DIR requis)
	scripts/demo-scan.sh remediation

restore-check: build-demo ## Répète sauvegarde, perte de l'hôte et restauration
	cd tests/e2e && node restore.mjs

test-e2e: check-images demo restore-check ## Images, démonstration, restauration et installation neuve
	tests/e2e/install.sh

up: ## Démarre le serveur (crée les secrets manquants)
	deploy/scripts/former-project.sh
	deploy/scripts/init-secrets.sh
	$(COMPOSE) up -d --wait

down: ## Arrête le serveur sans supprimer les données
	$(COMPOSE) down

test-sandbox: ## Lanceur avec vrais gVisor et scanners (root, RUNSC et TRIVY_DB_DIR requis)
	scripts/test-sandbox.sh

test-resolver: ## Résolveur avec vrais gVisor, npm, Composer et registres (root, RUNSC requis)
	scripts/test-resolver.sh

spike: ## Rejoue les spikes de phase 0 (TRIVY_DB_DIR et gVisor requis)
	spikes/phase0/run-scanners.sh
	cd spikes/phase0/bundle && go test ./...

licences: ## Licences des dépendances applicatives
	$(COMPOSER) licenses --no-dev
	pnpm licenses list --prod
	cd agent && go list -m -f '{{if not .Main}}{{.Path}} {{.Version}} : {{.Dir}}/LICENSE{{end}}' all

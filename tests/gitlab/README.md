# Qualification sur un vrai GitLab

Le simulateur des autres tests ne prouve rien sur GitLab lui-même. Ces tests s'exécutent contre une instance jetable, jamais contre une instance utilisée.

```bash
GITLAB_URL=https://gitlab.lab.test GITLAB_CA=ca.pem LAB_ROOT_TOKEN_FILE=root.token tests/gitlab/run.sh
```

`seed.sh` crée un groupe, trois dépôts SYNTHETIC (verrous npm et Composer, vrai objet LFS, sous-module, 31 branches), un groupe de 120 projets et neuf jetons aux droits différents.
Avec `LAB_DIR`, `GITLAB_URL` et `GITLAB_CA`, `scripts/test-sandbox.sh` rejoue l'analyse avec les vrais gVisor, Trivy, Syft et Gitleaks.

## Corrections et demandes de modification (M2)

Publication seule, avec le dépôt `correction` et son jeton de publicateur (rôle Developer, `read_api` et `write_repository`) :

```bash
cd agent && PUBLISH_PROVIDER=gitlab PUBLISH_HOST=gitlab.lab.test:8929 PUBLISH_REPOSITORY=groupe/correction PUBLISH_CA=ca.pem PUBLISH_CREDENTIAL_FILE=$LAB_DIR/tokens/fix-publish go test -count=1 -tags publish -run TestRealPublication -v ./internal/publish
```

Démonstration complète sur ce GitLab : un dossier contenant `root.token`, `ca.pem` et `demo.json` (`{"url": "https://gitlab.lab.test:8929", "container": "nom-du-conteneur"}`). Elle crée son propre groupe ; le jeton root n'y joue que la personne qui écrit et fusionne.

```bash
GUARDIAN_DEMO_GITLAB=/chemin/du/dossier scripts/demo-scan.sh remediation
```

## Versions qualifiées

| GitLab | Édition | Date | Résultat |
|---|---|---|---|
| 19.6.4 | CE, image officielle, HTTPS avec autorité privée | 1er janvier 2027 ; rejoué le 2 janvier après l'ajout de GitHub | Réussi, découverte de 120 projets sur deux pages comprise |
| 19.6.4 | Même installation : écriture, branche principale protégée, démonstration M2 complète | 2 janvier 2027 | Réussi, 60 contrôles |

## Ce que le vrai GitLab a appris
- `read_api` seul permet aussi de lire le code par Git. Retirer `read_repository` ne restreint donc rien : c'est la liste locale de dépôts de l'agent et la portée du jeton (un projet) qui limitent l'accès.
- GitLab refuse un pointeur LFS dont l'objet manque. L'agent ne lit que le pointeur et le signale (`lfs_content_skipped`).
- Un invité d'un projet privé reçoit `403` en lecture Git, classé `AUTH_INVALID`.

## Non couvert
Autres versions et éditions, GitLab.com, limites de débit réelles, espaces personnels.

# Qualification sur un vrai GitLab

Le simulateur des autres tests ne prouve rien sur GitLab lui-même. Ces tests s'exécutent contre une instance jetable, jamais contre une instance utilisée.

```bash
GITLAB_URL=https://gitlab.lab.test GITLAB_CA=ca.pem LAB_ROOT_TOKEN_FILE=root.token tests/gitlab/run.sh
```

`seed.sh` crée un groupe, deux dépôts SYNTHETIC (verrous npm et Composer, vrai objet LFS, sous-module, 31 branches), un groupe de 120 projets et sept jetons aux droits différents.
Avec `LAB_DIR`, `GITLAB_URL` et `GITLAB_CA`, `scripts/test-sandbox.sh` rejoue l'analyse avec les vrais gVisor, Trivy, Syft et Gitleaks.

## Versions qualifiées

| GitLab | Édition | Date | Résultat |
|---|---|---|---|
| 19.6.4 | CE, image officielle, HTTPS avec autorité privée | 1er janvier 2027 ; rejoué le 2 janvier après l'ajout de GitHub | Réussi, découverte de 120 projets sur deux pages comprise |

## Ce que le vrai GitLab a appris
- `read_api` seul permet aussi de lire le code par Git. Retirer `read_repository` ne restreint donc rien : c'est la liste locale de dépôts de l'agent et la portée du jeton (un projet) qui limitent l'accès.
- GitLab refuse un pointeur LFS dont l'objet manque. L'agent ne lit que le pointeur et le signale (`lfs_content_skipped`).
- Un invité d'un projet privé reçoit `403` en lecture Git, classé `AUTH_INVALID`.

## Non couvert
Autres versions et éditions, GitLab.com, limites de débit réelles, espaces personnels.

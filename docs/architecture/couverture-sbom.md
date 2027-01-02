# Couverture des SBOM : ce qui est prouvé, ce qui ne l'est pas

Une SBOM relue par Trivy ne donne pas toujours les mêmes failles que l'analyse directe de la même image. Ce document fixe les combinaisons dont l'équivalence a été **mesurée**. Hors de cette liste, AppGuardian annonce une couverture partielle.

- Outils : Trivy 0.77.0, Syft 1.58.0, base Trivy du 31 décembre 2026.
- Code : `agent/internal/scan/sbom.go` (conversions), `backend/app/Domain/Evaluation/Qualification.php` (combinaisons admises).
- Rejouer : `TRIVY_DB_DIR=… OUT=… scripts/qualify-sbom.sh [image…]`. **Toute extension de la liste exige ce passage, sans aucune perte.**

## Combinaisons qualifiées

| Provenance | Format | Système | Écosystèmes |
|---|---|---|---|
| Analyse d'un dépôt par l'agent | CycloneDX 1.6 de Syft 1.58.0 | sans objet | npm, Composer, Go, Ruby, Rust, NuGet, Python, avec fichier de verrou |
| Image, SBOM envoyée par la CI | CycloneDX **1.6** de Syft **1.58.0** | Debian, Alpine | paquets du système, npm, Composer, Python, Ruby, NuGet, Go |
| Image, SBOM envoyée par la CI | CycloneDX **1.7** de Trivy **0.77.0** | Debian, Alpine | les mêmes |

Une autre version d'outil, un autre format ou un autre système suffit à sortir de la liste.

## Conversions appliquées

| Conversion | Pourquoi |
|---|---|
| `system_source_package` | Les failles d'un système sont publiées pour le paquet source (`shadow`), pas pour le paquet installé (`passwd`). Syft note le nom source là où Trivy ne le lit pas |
| `python_name_forms` | Un même nom Python s'écrit avec point, tiret ou souligné. La base n'en connaît souvent qu'un |
| Époque Debian | Syft et Trivy ne la rangent pas au même endroit : la version est remise sous une seule forme |

## Mesures

La comparaison porte sur la faille, le paquet et la version. « Perdu » : vu par l'analyse directe, absent de la relecture.

| Images | Constats comparés | Perdus |
|---|---|---|
| php:8.4-cli, appguardian/server (Debian) | 2 249 par image | 0 |
| postgres:18-trixie (Debian, avec un binaire Go) | 471 système, 66 Go | 0 |
| composer:2, node:22-alpine, golang, nginx, Valkey, Redis (Alpine) | 14, 12 + 67 npm, 135, 18, 12, 0 | 0 |
| Deux images **SYNTHETIC** avec bibliothèques installées (Debian, Alpine) | Composer 1 835, Ruby 1 091, npm 769 et 836, NuGet 4 106, Python 1 191 | 0 |
| Deux images avec de vrais binaires Go (Debian, Alpine) | 239 | 0 |

Les deux générateurs ont été essayés sur chaque image. Python donne 2 constats de plus que l'analyse directe : ce sont de vrais équivalents, vus sous l'autre forme du nom.

**Ce que cela ne prouve pas** : les bibliothèques des images SYNTHETIC ont été choisies dans la base, donc toutes vulnérables. L'essai établit l'équivalence de deux lectures, pas le taux de détection de Trivy.

### Écart de Syft sans conversion

| Image | Système, analyse directe | SBOM de Syft telle quelle |
|---|---|---|
| php:8.4-cli | 2 249 | 204 |
| postgres:18-trixie | 471 | 74 |
| composer:2 | 14 | 4 |
| node:22-alpine | 12 | 4 |

Aucun outil ne signale cette perte.

## Les 28 constats Python perdus en M0

Tous portent sur un nom publié avec un point. Syft l'écrit avec un tiret, la base garde le point.

| Paquet | Version | Constats |
|---|---|---|
| `changedetection.io` | 0.0.1 | 18 : CVE-2023-24769, CVE-2024-32651, CVE-2024-34061, CVE-2024-51483, CVE-2024-51998, CVE-2024-56509, CVE-2025-52558, CVE-2025-62780, CVE-2026-25527, CVE-2026-27645, CVE-2026-27696, CVE-2026-29038, CVE-2026-29039, CVE-2026-29065, CVE-2026-33981, CVE-2026-35490, CVE-2026-41895, CVE-2026-43891 |
| `backend.ai` | 0.0.1 | 3 : CVE-2025-49651, CVE-2025-49652, CVE-2025-49653 |
| `docassemble.webapp` | 0.0.1 | 2 : CVE-2024-27290, CVE-2024-27291 |
| `docassemble.base` | 1.4.53 | 1 : CVE-2024-27292 |
| `autogluon.multimodal` | 0.4.0 | 1 : GHSA-6h2x-4gjf-jc5w |
| `aws-cdk.aws-codebuild` | 1.75.0 | 1 : GHSA-464c-974j-9xm6 |
| `awslabs.aws-api-mcp-server` | 0.2.13 | 1 : CVE-2026-16584 |
| `collective.task` | 0.0.1 | 1 : CVE-2022-4527 |

**L'écart touchait aussi la V1.** Poetry et uv écrivent eux-mêmes le nom avec des tirets. Trivy trouve alors 1 faille de `changedetection.io` au lieu de 18 en lisant directement le dépôt. Depuis M1, l'agent évalue chaque forme dans les deux cas. Si cette seconde lecture échoue, l'analyse devient partielle (`python_names_not_evaluated`).

Effet sur l'existant : un composant Python a désormais une seule identité, quelle que soit la forme de son nom. Un constat V1 portant sur un nom à point peut donc réapparaître une fois sous le nom normalisé ; l'ancien se résout à l'analyse suivante.

## Toujours annoncé comme non évalué

| Cas | Motif affiché |
|---|---|
| Exécutable posé hors d'un gestionnaire de paquets (`node` et `php` des images officielles) | `package_not_recognised` ; sa fin de support, elle, est évaluée |
| Extension PEAR, paquet absent des familles de Trivy | `package_not_recognised` |
| Paquet sans version, sans identifiant, ou sans paquet source | `version_missing`, `identity_unreadable`, `source_package_unknown` |
| Nom Python de plus de six séparateurs | `python_name_ambiguous` |
| Document qui ne dit pas de quelle image il parle | `subject_unverified` |

## Non essayé

- **Systèmes** : Ubuntu, Red Hat, SUSE, Amazon Linux, images distroless.
- **Écosystèmes dans une image** : Java, binaires Rust, modules Python sans métadonnées.
- **Fichiers lus par l'agent mais non comparés** : `yarn.lock`, `pnpm-lock.yaml`, `uv.lock`, `Pipfile.lock`.
- **Formats** : SPDX est refusé ; CycloneDX 1.4, 1.5 et 1.7 de Syft sont lus, mais partiels.
- Images arm64.

## Propagation

1. L'agent compte, par écosystème, les paquets non évalués et leurs motifs.
2. Le serveur n'accorde `complete` qu'à une combinaison qualifiée, avec une base récente et un inventaire entier.
3. Une exposition ou un constat n'est clos que par une évaluation `complete` de son écosystème, avec un outil et une base au moins aussi récents. Sinon il reste ouvert, avec son motif.
4. Le plan liste chaque limite sous « Ce qui n'a pas pu être évalué ».

Essais permanents : `agent/internal/scan/sbom_test.go` (fixtures réelles réduites), `backend/tests/Feature/{EvidenceImportTest,ExposureTest,MaintenancePlanTest}.php`, `tests/e2e/maintenance.mjs` (étape 7).

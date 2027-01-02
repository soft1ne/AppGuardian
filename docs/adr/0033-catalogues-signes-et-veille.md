# ADR-033 — Catalogues signés, recalcul et fins de support

Statut : **accepté** (roadmap validée) ; réalisé en M1. Précise l'ADR-011.

## Bundle
- Archive **tar sans compression externe** : `manifest.json`, `manifest.sig`, puis les fichiers dans l'ordre du manifeste. Écart au dossier (`.tar.zst`) : la base Trivy y est compressée en gzip (2 Go, 190 Mo dans le bundle). Le serveur vérifie tout sans extension, et rien n'est décompressé avant le contrôle de la signature.
- Signature Ed25519 des octets exacts du manifeste. Les clés publiques viennent d'un fichier local de l'installation ; le bundle n'apporte jamais la sienne.
- Refusé : clé inconnue, signature ou empreinte fausse, fichier en trop ou manquant, expiré, émis dans le futur, séquence inférieure, ou égale avec un autre contenu, version d'outil ou de protocole incompatible. Dans tous les cas l'actif reste en place.
- Le même fichier sert deux fois : `guardian:bundle:import` (serveur, catalogue de fins de support) et `guardian-sandbox install-bundle` (hôte de l'agent, base Trivy). Chacun vérifie lui-même.
- La table `bundles` est commune à l'installation. **L'application ne peut que la lire** : l'import exige le rôle `guardian_migrator`, comme une migration. Une API compromise ne peut pas modifier le catalogue.

## Veille
Le planificateur agit sans commit ni clic :
1. analyse du dépôt si la dernière a plus de 24 h (`GUARDIAN_SCAN_INTERVAL_HOURS`, pour toute l'installation) ;
2. recalcul de chaque SBOM suivie dès qu'un agent annonce une base plus récente ;
3. réévaluation quotidienne des fins de support, côté serveur : une comparaison de dates ne demande pas d'agent.

SBOM suivies : dernière analyse de chaque dépôt, dernière SBOM importée, toute version en service. Une clé d'idempotence (SBOM, base) empêche deux recalculs identiques.
**Une veille arrêtée est elle-même une alerte** : agent absent, base périmée, analyses en échec.

## Fins de support

| État | Sens |
|---|---|
| `ended` | Date passée |
| `ending` | Date connue dans les 365 jours |
| `supported` | Date connue au-delà, catalogue à jour |
| `unknown` | Produit ou cycle absent, intervalle de versions (`>=20`), catalogue absent, ou périmé pour tout ce qui n'est pas déjà `ended` |

Chaque évaluation garde le catalogue, sa date, la source et le caractère estimé de la date.

## Alertes
Une alerte par application et par vulnérabilité, où qu'elle se trouve. Elle se rouvre seulement si le risque disparaît puis revient. La première évaluation d'une application produit **une** synthèse, pas une alerte par faille.
L'unicité est garantie en base. L'e-mail est remis au moins une fois : un arrêt entre l'envoi et son enregistrement peut le répéter, avec le même `Message-ID`.

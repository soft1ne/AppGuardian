# ADR-032 — Durées de conservation par organisation

Statut : **accepté** (exigence posée à la validation de la phase 3).

| Donnée | Défaut | Bornes |
|---|---|---|
| Inventaire détaillé (`inventory.ndjson`) | 30 jours | 7 à 365 |
| SBOM et preuves | 365 jours | 90 à 3650, jamais moins que l'inventaire |

- Défauts de l'installation : `GUARDIAN_REPORT_DAYS`, `GUARDIAN_EVIDENCE_DAYS`. Par organisation : `guardian:retention`, audité. Bornes contrôlées aussi par la base.
- Un changement vaut pour les preuves existantes, compté depuis leur création. Réduire une durée peut donc supprimer des preuves au prochain nettoyage.
- **La SBOM courante d'un dépôt suivi n'est jamais supprimée**, même échue, tant qu'une plus récente ne la remplace pas ou que l'application n'est pas archivée. Le recalcul des
  vulnérabilités sans nouveau commit (M1) en dépend. M1 étendra cette règle aux versions déployées et aux preuves de maintenance.
- Les constats et leur historique restent en base : ils ne dépendent pas de ces durées.

Preuves : `StorageTest::test_retention_is_configurable…`, `test_the_current_sbom_outlives_its_deadline…`.

# Inventaire des licences et de la redistribution

État : inventaire technique. **Aucune revue juridique n'a été faite** ; elle bloque la commercialisation (dossier, section 20).
Les licences des dépendances applicatives se listent avec `make licences`.

| Composant | Licence | Redistribution dans une offre On-Premise | À trancher |
|---|---|---|---|
| Trivy, Syft, gVisor | Apache-2.0 | Permise avec notices | — |
| Gitleaks (binaire et règles par défaut) | MIT | Permise avec notices | — |
| **Base Trivy (`trivy-db`)** | Agrégat de sources (NVD, GHSA, distributions…) aux conditions propres | **Incertaine** | Juridique : droit d'inclure la base dans un bundle payant. En M1, chaque exploitant construit son bundle ; AppGuardian n'en distribue pas |
| PostgreSQL | PostgreSQL License | Permise | — |
| Valkey 9 | BSD-3-Clause | Permise | Retenu à la place de Redis (ADR-017) |
| Redis ≥ 8 | RSALv2 / SSPLv1 / AGPLv3 au choix | Contraignante | Non distribué |
| PHP, Laravel, Horizon, Vue, Quasar | PHP-3.01, MIT | Permise avec notices | — |
| FrankenPHP, Caddy | MIT, Apache-2.0 | Permise avec notices | — |
| nginx | BSD-2-Clause | Permise | — |
| go-git et ses dépendances (agent) | Apache-2.0, BSD, MIT ; `filepath-securejoin` : BSD-3-Clause et MPL-2.0 | Permise avec notices ; MPL : source des fichiers concernés à mettre à disposition | — |
| Paquets Debian/Alpine des images | Dont GPL/LGPL | Permise sous obligations | Offre de sources à joindre à la livraison |
| endoflife.date (catalogue des fins de support) | MIT, lue dans son dépôt GitHub | Permise avec notices | Notice à joindre au bundle |
| CISA KEV | CC0 annoncée (à revérifier à la source) | À confirmer | Idem |

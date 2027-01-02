# Décisions d'architecture

Les décisions 001 à 015 viennent du dossier (section 1). Elles sont appliquées telles quelles, sauf mention ici.
Statuts : V validé, D retenu, H hypothèse, P à prouver.

| ADR | Objet | Statut |
|---|---|---|
| 001 | Laravel, Vue 3/Quasar, PostgreSQL, Redis, agent Go | V, précisé par 016, 017, 018 |
| 002 | Même produit SaaS et On-Premise, sans IA ni service obligatoire | V |
| 003 | Monolithe Laravel modulaire, exécution séparée | D |
| 004 | PostgreSQL source de vérité des missions | D, précisé par 023 |
| 005 | Agent en mode pull, bail, fencing, idempotence | D, précisé par 023 |
| 006 | Multi-tenant par organisation avec RLS | D, précisé par 021 |
| 007 | MVP en lecture seule | D |
| 008 | Trivy, Syft, Gitleaks | D |
| 009 | CycloneDX et PURL | D, version d'import à figer avant l'import (phase 4) |
| 010 | GitLab, GitHub App, registre OCI | D |
| 011 | Bundles signés hors ligne | D |
| [012](0012-scanners-epingles-hors-ligne.md) | Scanners épinglés et redistribution | Prouvé ; revue juridique requise |
| [013](0013-sandbox-scanners.md) | Sandbox des scanners | Accepté, réalisé par 024 |
| 014 | Premier marché et tarif | H, décision produit |
| 015 | Pas de gateway, de correctif autonome ni d'IA | D |
| [016](0016-php84-laravel13.md) | Laravel 13 au lieu de 12 | Accepté le 1er janvier 2027 |
| [017](0017-valkey.md) | Valkey au lieu de Redis | Accepté le 1er janvier 2027 |
| [018](0018-frankenphp.md) | FrankenPHP en mode classique | Accepté |
| [019](0019-session-sans-sanctum.md) | Session Laravel sans Sanctum | Accepté |
| [020](0020-mission-factice.md) | `diagnostic.ping` en développement | Accepté |
| [021](0021-resolution-identite-rls.md) | Résolution d'identité sous RLS | Accepté le 1er janvier 2027 |
| [022](0022-ecarts-modele.md) | Écarts au modèle de données et à l'API | Accepté le 1er janvier 2027 |
| [023](0023-precisions-protocole.md) | Précisions du protocole agent | Accepté le 1er janvier 2027 |
| [024](0024-lanceur-de-scanners.md) | Lanceur de scanners sous gVisor | Accepté |
| [025](0025-recuperation-git.md) | Récupération Git et liste locale de dépôts | Accepté |
| [026](0026-lanceur-root-ou-rootless.md) | Lanceur root ou rootless | Accepté : pas de migration |
| [027](0027-processus-isoles-et-artefacts.md) | Processus isolés et résultats en artefacts | Accepté |
| [028](0028-inventaire-et-constats.md) | Inventaire, constats et stockage | Accepté pour le code source ; artefact et production : ADR-029 à venir |
| [029](0029-source-artefact-production.md) | Code, artefact et production | Accepté, réalisé en M1 |
| [030](0030-distributions-et-executions.md) | Attributions et exécutions comptées séparément | Accepté |
| [031](0031-restauration-et-recuperation.md) | État « restaurée » et récupération d'un propriétaire | Accepté |
| [032](0032-conservation-configurable.md) | Durées de conservation par organisation | Accepté |
| [033](0033-catalogues-signes-et-veille.md) | Catalogues signés, veille, fins de support | Accepté, réalisé en M1 |
| [034](0034-identite-ci-et-imports.md) | Identité de la CI et provenance des imports | Accepté, réalisé en M1 |
| [035](0035-resolveur-isole.md) | Résolveur de dépendances isolé | Accepté, réalisé en M2 |
| [036](0036-publicateur-et-ecriture-git.md) | Publicateur et écriture Git | Accepté, réalisé en M2 |
| [037](0037-revisions-approbations-exceptions.md) | États, révisions, approbations, exceptions | Accepté, réalisé en M2 ; règle de la seconde personne confirmée |
| [039](0039-frontiere-mvp-autonomie.md) | Frontière du MVP et autonomie | Accepté |
| [040](0040-executeur-de-build-et-de-test.md) | Exécuteur de build et de test | Principes acceptés avec réserves ; aucun code avant M3 |
| [043](0043-fournisseurs-git.md) | Fournisseurs Git en lecture | Accepté, réalisé en M1 |
| [044](0044-licences-commerciales.md) | Licences commerciales | Architecture cible ; non développé |
| [045](0045-changement-de-nom.md) | AppGuardian devient Pereniq | Accepté, réalisé |

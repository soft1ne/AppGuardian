# Analyse de l'addendum V2 et roadmap consolidée

1er janvier 2027. État analysé : `a417ab7`, phases 0 à 3 validées. **Validée le 1er janvier 2027, avec les ajustements ci-dessous.**

> **Ajustements validés.** Ils priment sur le texte d'origine, conservé pour mémoire.
> 1. **Deux modes d'exécution**, délégué et géré, partagent contrats, politiques, vérifications et preuves. Le délégué peut être livré en premier, mais **le mode géré minimal fait partie du MVP destiné aux créateurs**. La CI du client n'est jamais un prérequis.
> 2. GitLab est qualifié en premier ; **GitHub arrive assez tôt** pour montrer le parcours complet d'une application créée avec l'IA. Les fonctions sont partagées derrière une abstraction des fournisseurs Git.
> 3. Écriture Git à partir de M2, après validation de l'ADR et de ses preuves. Produire, vérifier, approuver et publier restent quatre opérations distinctes. Aucune fusion ni mise en production automatique.
> 4. Aucun critère V1 supprimé : [matrice de correspondance](correspondance-criteres.md).
> 5. Preuves de M0 : [m0.md](m0.md). Le « 508 sur 508 » du § 4 ne couvre que npm et Composer ; le périmètre exact est dans ce rapport.

Statuts employés : **[V]** validé par vous · **[R]** recommandation de cette analyse · **[H]** hypothèse à vérifier auprès de clients · **[P]** preuve technique requise avant de s'engager.

## 1. Conclusion

1. **La V2 est compatible avec le socle.** Tenants, baux, artefacts, outbox, audit et contrats se conservent sans réécriture. Les changements de schéma sont additifs.
2. **Le socle ne sait pas encore surveiller sans nouveau commit, ni relier un constat à ce qui tourne en production.** Ce sont les deux premiers manques à combler, avant toute correction automatique.
3. **Je recommande de modifier un point central de la V2 : ne pas construire d'abord notre propre exécuteur de build et de test.** Dans le premier produit vendable, la comparaison avant/après s'exécute dans la CI du client. AppGuardian prépare le correctif, impose les tests de référence et juge les résultats. Les environnements temporaires gérés par AppGuardian viennent ensuite (M3b).
4. **Le MVP commercial tient en cinq lots** : clôture V1, M0, M1, M2, M3a, suivis des vérifications avant pilote. Les images par registre, les campagnes, MCP, les environnements gérés et l'observation directe de la production attendent.
5. **16 nouvelles tables suffisent jusqu'au MVP**, au lieu des 22 de la V2. La V1 en prévoyait déjà 11.

La phrase que le MVP doit rendre vraie : *« Une faille est publiée cette nuit. Sans nouveau commit, AppGuardian sait quelles applications en production sont touchées, prépare la correction, montre que les fonctions testées marchent encore, et ne clôt le sujet qu'une fois la version corrigée déclarée en service. »*

## 2. Vos décisions sur la phase 3

| Décision [V] | Traduction proposée | Lot |
|---|---|---|
| ADR-028, distinguer source, artefact et déployé | L'ADR passe à « accepté ». Le modèle du § 5.1 complète la règle sans la modifier | M1, ADR-029 |
| Fermeture des comptes et agents après restauration | Commande de récupération réservée au propriétaire, sur la machine hôte, interactive et auditée. Tant que la reprise n'est pas déclarée terminée, l'installation reste en mode « restaurée » : aucun agent, aucune action externe. Testée dans `make restore-check` | Clôture, ADR-031 |
| Quotas et durées par défaut, configurables | Réglage par organisation, avec des bornes. Une preuve encore utile (version déployée, correctif en cours) n'est jamais purgée | Clôture, ADR-032 |
| Qualification sur un vrai GitLab | GitLab CE officiel, auto-hébergé dans un laboratoire jetable, puis l'instance d'un pilote. D'ici là, le connecteur est présenté comme « non qualifié » | Clôture |
| Distribution ≠ exécution, sans rejeu infini | Deux compteurs, deux bornes (§ 5.3) | Clôture, ADR-030 |

Aujourd'hui, `guardian:disable-user --undo --new-password` permet déjà de rouvrir un compte après restauration. Il manque le mode « restaurée », la réserve au propriétaire et le test de la procédure complète.

## 3. Compatibilité

### 3.1. Avec les invariants et les ADR

| Sujet V2 | Verdict | Suite |
|---|---|---|
| Tenant, RLS, baux, générations, audit, offline, « inconnu n'est pas sain » | Compatible | Aucune |
| Recalcul sans commit | Compatible, **déjà prévu** (dossier 9.6, contrat `sbom.rescan`) | À développer |
| États par portée | Compatible avec l'ADR-028 | ADR-029 |
| Calcul d'un verrou de dépendances corrigé | **Zone grise** : un gestionnaire de paquets peut exécuter du code (§ 6.2) | ADR-035 |
| Création de branche et de MR | **Contraire aux ADR-007 et 015 et à l'invariant 13** tant que vous ne l'autorisez pas. L'agent refuse même de démarrer avec ces options (`agent/internal/config/config.go:157`) | ADR-036, votre accord |
| Exécution du code client par AppGuardian | **Contraire à l'invariant 6** | Évitée jusqu'à M3b ; ADR-040, votre accord |
| Routes `/applications/{id}/…` | Convention du produit : `/orgs/{org}/…` | S'aligner sur l'existant |
| Lanceur de scanners | Doit rester sans réseau et sans profil de build | Composants séparés |

### 3.2. Ce qui existe et se réutilise

| Capacité | État réel | Usage en V2 |
|---|---|---|
| Organisations, RLS, rôles, audit | Prouvé | Inchangé ; nouvelles permissions |
| Missions, baux, annulation, idempotence, outbox | Prouvé | Recalcul, correctif, publication |
| Artefacts vérifiés, quotas, purge | Prouvé | SBOM, diffs, preuves de test |
| Récupération Git en lecture, listes locales | Prouvé sur une API simulée | Base du correctif |
| gVisor et sonde au démarrage | Prouvé, root, amd64 | Recalcul ; modèle pour le résolveur |
| Inventaire, constats, historique, couverture | Prouvé pour npm et Composer | Socle de M1 |
| SBOM CycloneDX 1.6 conservée 365 jours | Prouvé | **Permet la surveillance sans commit** |
| Table `environments` | Nom, type et zone seulement | Rattachement des déploiements |
| Contrats `sbom.rescan`, `eol.evaluate`, `image.scan`, `repository.discover` | Schémas seulement, **aucun traitement** | Voir § 5.3 |
| Format de bundle signé | Schéma et essai de phase 0 | Catalogues CVE et fins de support |

Absents du code : alertes, planification des analyses, politiques, exceptions, jetons CI, déploiements, fins de support, webhooks, GitHub, écriture Git.

### 3.3. Limites du socle

| Limite constatée | Conséquence | Traitement |
|---|---|---|
| Une analyse part toujours d'une demande manuelle sur un dépôt | Aucune veille | M1 |
| Contraintes limitées à GitLab, au dépôt et à la portée `source` | Artefacts refusés | Élargissement par migration, M1 |
| `snapshots` exige une tentative d'agent | Impossible d'importer une SBOM de CI | Provenance « agent **ou** import », jamais aucune, M1 |
| Un agent envoie des artefacts mais ne peut pas en recevoir | Recalcul impossible | Route de lecture liée au bail, M1 |
| Une attribution non livrée consomme une tentative | Décision 5 | Clôture |
| La fin de support n'est jamais évaluée | Toute analyse est au mieux « partielle » | M1 |
| Une mission est courte et rejouable | Inadapté à une action externe ou à un environnement de longue durée | Publication rejouable sans doublon, M2 ; nettoyage autonome, M3b |
| La base Trivy est installée à la main | Veille vide si personne ne la met à jour | Bundle minimal, M1 |
| Pas de gestion des membres ni de mot de passe oublié dans l'interface | Invendable en l'état | Avant pilote |

## 4. Preuves recueillies pendant l'analyse

Essais hors produit, avec la base Trivy du 31 décembre 2026 et des données synthétiques.

| Question | Résultat | Portée |
|---|---|---|
| Notre SBOM conservée suffit-elle à retrouver les CVE, sans le code ? | **Oui : 508 constats sur 508**, aucun en trop (69 composants npm et Composer vulnérables) | La SBOM reconstruite par l'agent, pas celle de Syft |
| À quel coût ? | Moins de 0,1 s par SBOM pour Trivy seul, sur deux autres SBOM de 3 et 99 composants | Hors démarrage de la sandbox |
| Un correctif de verrou est-il calculable sans copie du code ? | **Oui sur un cas npm** : lodash 4.17.15 → 4.18.1, les 6 alertes disparaissent | Une dépendance directe |
| Combien de ces constats annoncent une version corrigée ? | 507 sur 508 | Échantillon choisi, **pas représentatif** |
| KVM disponible ici ? | Non | Les microVM devront être essayées sur une autre machine |

Trois pièges découverts :

- **Emplacement perdu.** Trivy ne rend pas le chemin du verrou quand il lit une SBOM. Or ce chemin fait partie de l'empreinte du constat : sans le rétablir depuis l'inventaire, chaque recalcul créerait des doublons.
- **Contrainte élargie.** npm a remplacé `4.17.15` par `^4.18.1` et remis en forme `package.json`. Le correctif doit préserver le style de version du projet.
- **Télémétrie.** Trivy tente de joindre `check.trivy.dev` malgré `--skip-version-check` ; `--disable-telemetry` l'a évité dans l'essai. La sandbox n'a pas de réseau, donc rien ne sort aujourd'hui. L'option est à ajouter à la clôture.

La CI de ce lot a aussi révélé deux défauts intermittents, corrigés : un manque de mémoire parfois mal classé par l'agent (`INVALID_INPUT` au lieu de `LIMIT_EXCEEDED`, sans effet sur l'isolation), et un scénario de démonstration sensible aux attentes fantômes de la décision 5.

## 5. Impacts

### 5.1. Source, artefact, production : le modèle proposé [R]

La V2 mélange dans une même liste des états de risque (`affected_source`) et des états de travail (`fix_merged`). Je les sépare :

| Question | Où est la réponse | Quand est-ce fini ? |
|---|---|---|
| Le **code** est-il touché ? | Constat de la branche (ADR-028, inchangé) | Analyse complète et comparable sans le constat |
| L'**artefact** est-il touché ? | Observations sur la SBOM d'un digest | Jamais « corrigé » : un digest est immuable, on le remplace |
| La **production** est-elle exposée ? | Nouvelle table `exposures` : environnement × vulnérabilité × composant | La version en service n'est plus touchée **et** son évaluation est complète et récente |
| Où en est la **correction** ? | `remediations` | Exposition refermée, pas MR fusionnée |

- `finding_observations` porte déjà le snapshot : une base utile pour l'exposition.
- Chaque déploiement indique son niveau de preuve : `declared`, `ci_attested` ou `observed`. Un niveau inférieur ne remplace jamais un niveau supérieur sans le signaler.
- Sans image, le sujet déployé peut être un commit, avec un niveau de confiance plus bas et affiché.
- Un recalcul sur un ancien snapshot n'agit que sur l'exposition, jamais sur le constat de la branche courante.
- Une version déployée inconnue donne « inconnu ».

### 5.2. Données

| Lot | Nouvelles tables | Prévues en V1 |
|---|---|---|
| M1 | `deployments`, `deployment_resources`, `machine_tokens`, `bundles`, `notification_events`, **`notification_channels`, `exposures`, `evidence_imports`** | 5 sur 8 |
| M2 | `policies`, `policy_versions`, `remediations`, `approvals`, `external_actions`, **`remediation_revisions`** | 5 sur 6 |
| M3a | `verification_runs` (`test_runs` en V1), **`verification_cases`** | 1 sur 2 |

| Entité V2 | Traitement proposé |
|---|---|
| `application_profiles` | Propriétaire ajouté à `applications` ; le reste existe ou se calcule |
| `releases` | Couvert par `snapshots`, `deployments` et `deployment_resources` |
| `evidence_records` | Refusé sous cette forme : un `subject_kind/id` générique ne permet pas de clé étrangère par tenant. Tables typées et provenance commune |
| `capabilities` | Calculées depuis les connexions et les preuves ; une table si un besoin réel apparaît |
| `maintenance_candidates` | Une vue des constats et expositions regroupés ; l'enregistrement commence avec la remédiation |
| `test_suites`, `test_journeys`, `fixture_versions`, `preview_runs` | M3b |
| Campagnes, contrôles de santé, incidents | M4 à M6 |

Toutes les tables de tenant suivent les règles actuelles : `organization_id`, clés composites, RLS forcée, droits explicites. `bundles` est commune à l'installation et en lecture seule pour l'application.

### 5.3. Contrats, API et protocole agent

**Protocole v1 conservé**, avec des ajouts :

- **Distribution et exécution.** `deliveries_count` augmente à chaque attribution, `attempts_count` seulement quand l'agent démarre. La génération augmente toujours à l'attribution : un ancien agent reste écarté. Bornes proposées : 3 exécutions, 10 distributions, attente croissante, puis échec `DELIVERY_EXHAUSTED` avec alerte.
- **Lecture d'un artefact d'entrée** par l'agent : bail actif, artefact cité par la mission, même tenant, empreinte vérifiée.
- **Un agent ancien ne reçoit pas les nouveaux types** : la sélection par type, version et capacité existe déjà.

| Mission V2 | Proposition |
|---|---|
| `inventory.refresh` | `repository.scan` planifié, aucun nouveau type |
| `advisory.reconcile` | `sbom.rescan`, déjà sous contrat |
| `eol.evaluate` (V1) | Calcul côté serveur : pure comparaison de données, aucun agent nécessaire |
| `remediation.plan` | Calcul côté serveur |
| `remediation.patch` | `remediation.resolve` : paquet, version visée, commit ; rend un diff |
| `change.publish` | Retenu, rôle d'agent séparé |
| Suivi de la MR | `change.observe`, lecture seule |
| `preview.*`, `verification.run` | M3b ; en M3a, la CI du client envoie ses résultats |
| `deployment.observe`, `health.probe` | M4 |

**API**, sous `/orgs/{org}` : `…/applications/{app}/deployments`, `…/exposures`, `…/remediations`, puis `/remediations/{id}/{approve,publish,cancel}`. Routes CI du dossier (5.3) : `/ci/sboms`, `/ci/deployments`, et `/ci/verifications` en ajout. Écritures idempotentes, `If-Match`, 409 si l'approbation ne correspond plus.

### 5.4. Connecteurs

| Connecteur | Position |
|---|---|
| GitLab | Qualifié en lecture à la clôture, en écriture en M2 |
| Import CI CycloneDX et déclaration de déploiement | **M1, prioritaire.** Couvre les images sans connecteur de registre ni scan d'image par nous |
| Identité CI | Jeton machine limité à une application ; jetons OIDC GitLab ensuite. Ils portent `project_id`, `ref` et `sha` ([documentation](https://docs.gitlab.com/ci/secrets/id_token_authentication/)). Sur une instance non publique, l'accès aux clés est à prouver [P] |
| GitHub | Après le parcours GitLab complet. Lecture par jeton restreint chez l'agent [P], GitHub App avec l'offre SaaS |
| SARIF, Sonar, Checkmarx | Preuve externe affichée avec sa provenance. Pas de fusion avec nos constats : les correspondances seraient inventées |
| Registre OCI et `image.scan` | Après le MVP, sauf demande d'un pilote |

### 5.5. Interface

Les 12 pages restent. Évolutions : accueil orienté « à faire maintenant » ; fiche application en trois colonnes Code / Artefact / Production ; fiche constat avec sa présence dans chacune.
Ajouts : Remédiation (problème, changement, avant/après, limites, décision), Déploiements, Réglages (membres, jetons CI, alertes, durées). « Inconnu » et « non vérifié » ne sont jamais en vert.

## 6. Sécurité

### 6.1. Ce qui change de nature

Aujourd'hui, un AppGuardian compromis peut **lire** des dépôts. En M2, il pourrait **y écrire**. C'est le saut de risque principal, et la V2 le sous-estime. Trois rôles, trois identités, jamais réunis :

| Composant | Réseau | Secrets | Code non fiable |
|---|---|---|---|
| Lanceur de scanners (existant) | Aucun | Aucun | Lu |
| **Résolveur** (M2) | Un relais vers les registres de paquets autorisés, rien d'autre | Aucun ; le relais porte ceux du registre privé | Peut s'exécuter malgré les options |
| **Publicateur** (M2) | GitLab seul | Jeton d'écriture limité | Jamais |

Le publicateur applique une **politique locale qu'un serveur compromis ne peut pas lever** : projets listés, branche `appguardian/…` uniquement, création sans écrasement, manifestes et verrous seulement, MR en brouillon. Le pire cas reste une proposition de dépendance, visible et à relire.

### 6.2. Risques et parades

| Risque | Parade |
|---|---|
| **Calculer un verrou exécute du code.** Des anomalies npm décrivent le script `prepare` d'une dépendance Git lancé malgré `--ignore-scripts` ([npm #3300](https://github.com/npm/cli/issues/3300)). Mon essai local n'a rien exécuté, mais le témoin positif non plus : il **ne prouve rien** | Sandbox obligatoire, refus des dépendances Git, fichier ou URL, essai avec témoin positif [P] |
| **La mise à jour est elle-même malveillante** (absent de la V2) | Délai minimal depuis la parution, 7 jours par défaut, dérogation motivée si la faille est exploitée ; nouveaux paquets et scripts d'installation signalés |
| Double MR après une coupure | Commit déterministe : deux essais produisent le même identifiant. Branche réservée, relecture avant reprise |
| Approbation d'un contenu, publication d'un autre | Approbation liée à une empreinte : base, diff, politique, résultats, cible, échéance |
| La correction affaiblit les tests | Tests de référence pris au commit de base approuvé ; le correctif ne peut toucher ni tests, ni CI |
| Une dépendance falsifie le résultat dans la CI | Tests et application dans des conteneurs distincts ; résultat marqué `ci_attested`, jamais « vérifié par AppGuardian » |
| Ouvrir la MR déclenche un déploiement | Effet à déclarer par projet ; inconnu → publication refusée |
| Jeton GitLab trop large | Essayer `write_repository` avec les [options de push](https://gitlab.com/gitlab-org/gitlab/-/blob/7534506fd0abf9c0f0c28e7504662859a78a6b0d/doc/user/project/push_options.md), pour éviter `api` [P] |
| Restauration après une publication | Mode « restaurée » : rapprochement avant toute nouvelle action |

Ajout demandé : un **arrêt d'urgence** par organisation et par installation, qui suspend toute écriture sans arrêter la veille.

## 7. Ce que je remets en question dans la V2

| Proposition V2 | Ma recommandation | Pourquoi |
|---|---|---|
| Exécuteur de build et environnements gérés dans le MVP | CI du client d'abord (M3a), gérés ensuite (M3b) | Reconstruire l'application d'autrui est le poste le plus risqué et le plus coûteux. La CI sait déjà le faire. L'invariant 6 reste intact |
| Renovate ou adaptateur, à départager | Composer et npm natifs pour les correctifs de sécurité ; Renovate en option plus tard | Il ne faut que « ce paquet, cette version ». Renovate est sous [AGPL-3.0](https://www.npmjs.com/package/renovate) : avis juridique avant toute distribution |
| Langage YAML de parcours dès M3 | Réutiliser d'abord les tests existants, Playwright compris | Un langage maison coûte cher et n'aide pas à vendre la première version |
| GitHub et GitLab en même temps | GitLab jusqu'au bout, puis GitHub | Un parcours complet vaut mieux que deux incomplets |
| Cinq niveaux d'autonomie | L0 à L2 seulement dans le produit | Ne pas afficher de réglage sans effet |
| Importer Sonar et Checkmarx dès que possible | Après le MVP, sauf si un pilote l'exige | La SBOM et le déploiement apportent plus à la maintenance |
| Bilan hors ligne en M6 | Mise à jour signée dès M1, essai sans Internet à chaque lot | Un hors-ligne ajouté à la fin ne fonctionne pas |
| Alertes non détaillées | En M1 | Une veille qui n'alerte personne n'a pas de valeur |

**Ce que mon option coûte.** Une application sans CI ni tests n'obtient qu'un correctif « non vérifié ». Cela concerne sans doute beaucoup de créateurs avec assistant IA [H]. Pour eux, M3b reste indispensable ; c'est un argument pour commencer par les entreprises.

## 8. Phases V1 et lots M

| Phase V1 | Devenir |
|---|---|
| 4 Parc et images | Import CI et déploiements → **M1**. Découverte, registre, scan d'image → après MVP. GitHub App → avec le SaaS |
| 5 Hors ligne | Bundle signé, CVE et fins de support, recalcul → **M1**. Miroir complet, rotation de clés, capture réseau → avant le premier client isolé |
| 6 Gouvernance | Alertes et jetons CI → **M1**. Politique et approbations → **M2**. Exceptions → **M2**. Gate CLI → après MVP |
| 7 Pilote | **Inchangée et obligatoire** avant tout client réel |
| 8 P1 | « Renovate assisté » remplacé par M2. SSO et MFA selon le pilote |

Aucun critère V1 n'est supprimé. AC-11 et AC-21 passent en M1 ; AC-13 se partage entre M1 et le pilote isolé ; AC-12 et l'image d'AC-09 suivent leurs connecteurs ; AC-14 suit les politiques, avec la CLI après le MVP.

## 9. Roadmap consolidée, ajustée le 1er janvier 2027

```mermaid
flowchart LR
  C[Clôture V1 ✓] --> M1[M1 Veille<br/>GitLab, puis GitHub en lecture]
  M0[M0 Preuves ✓] --> M1
  M1 --> M2[M2 Correctif<br/>MR GitLab, puis PR GitHub]
  M2 --> M3a[M3a Mode délégué]
  M2 --> M3b[M3b-min Mode géré minimal]
  M3a --> PI[Vérifications avant pilote]
  M3b --> PI
  PI --> E((MVP équipes))
  PI --> K((MVP créateurs))
  K --> M4[M4 à M6]
```

| Offre | Contenu |
|---|---|
| **MVP équipes** | M1, M2, M3a, vérifications avant pilote ; GitLab, sur site ou isolé |
| **MVP créateurs** | Le même socle, plus GitHub, **M3b-min** et le parcours guidé avec tests assistés ; revue d'isolation indépendante avant ouverture à plusieurs clients |

**M3b-min** : Node et PHP/Laravel, construction et parcours sous gVisor, sans hébergement ni adresse publique. Critères M07, M10 à M17, M25 et G-1 à G-4. Dépend de l'ADR-040 et de votre accord sur l'invariant 6.

Les détails des lots ci-dessous restent valables, sauf deux points : « GitHub et SaaS » et « M3b » du tableau « Après le MVP » sont remplacés par ce qui précède.

Taille relative : S, M, L. Aucune durée n'est avancée, faute de base pour l'estimer.

### Clôture V1 — priorité 1, taille S
Distribution et exécution séparées ; récupération administrateur ; durées et quotas configurables ; GitLab réel en lecture ; télémétrie Trivy coupée.

- [ ] C-1 : dix pannes avant démarrage n'épuisent aucune exécution ; la borne arrête la mission avec une alerte ; l'ancien agent reçoit toujours 409.
- [ ] C-2 : après restauration, aucun compte ni agent ne fonctionne avant la procédure ; seul un propriétaire récupère l'accès ; l'action est auditée ; rejouée dans `make restore-check`.
- [ ] C-3 : durée modifiée par organisation dans ses bornes, refus hors bornes.
- [ ] C-4 : sur GitLab CE réel, analyse, pagination, jeton insuffisant, jeton révoqué, LFS, sous-modules et coupure. Versions consignées.

### M0 Preuves — priorité 1, en parallèle de la clôture, taille M
Essais jetables. Chacun se conclut par « retenu », « rejeté » ou « à réduire ».

- [ ] P-1 : résolveur Composer et npm sous gVisor avec relais ; dépôts hostiles, **témoins positifs** obligatoires.
- [ ] P-2 : branche et MR sur GitLab réel avec les droits minimaux ; coupure après envoi ; aucune double MR.
- [ ] P-3 : SBOM d'image importée, paquets système compris, puis recalculée à l'identique.
- [ ] P-4 : avant/après dans une vraie CI sur une application Laravel/Vue ; régression volontaire détectée.
- [ ] P-5 : source, licence et couverture des fins de support. [endoflife.date](https://github.com/endoflife-date/endoflife.date/) est annoncé sous licence MIT ; couverture de PHP, Laravel et Node.js à vérifier.
- [ ] P-6 : étude de l'exécuteur M3b (microVM ou VM jetable), sans bloquer le MVP.

### M1 Veille — priorité 1, dépend de la clôture, de P-3 et de P-5, taille L
Analyses planifiées, bundle signé minimal, recalcul, fins de support, import CI, déploiements, expositions, liste d'actions, alertes dans l'application et par e-mail.

- [ ] AC-M01 à M05, AC-11, AC-21, part signature et rejet d'AC-13.
- [ ] N-1 : nouvelle base, aucun commit → constat, exposition et **une** alerte ; aucun doublon au rejeu.
- [ ] N-2 : source corrigée mais production ancienne → production toujours exposée.
- [ ] N-3 : SBOM d'une version encore déployée conservée au-delà de 365 jours.
- [ ] N-4 : même parcours sans Internet.

**Jalon présentable à des partenaires** : « voici ce qui est exposé en production, et pourquoi ».

### M2 Correctif et MR — priorité 1, dépend de M1, P-1 et P-2, taille L
Composer et npm, dépendances directes puis indirectes ; correctif borné, motif si impossible ; politique L0 à L2 ; approbation ; MR en brouillon ; exceptions avec échéance ; arrêt d'urgence.

- [ ] AC-M06 à M09, AC-M19 pour l'effet d'une MR.
- [ ] N-5 : serveur compromis simulé → le publicateur refuse projet, branche et chemin hors liste.
- [ ] N-6 : version trop récente refusée, dérogation auditée.
- [ ] N-7 : arrêt d'urgence effectif pendant une publication.
- [ ] N-8 : paquet absent du miroir interne → bloqué avec motif.

### M3a Avant/après en CI — priorité 1, dépend de M2 et P-4, taille M
Modèle de tâche CI fourni, que **le client** ajoute lui-même ; tests de référence figés ; exécution sur la base et le correctif ; verdict V2 ; suivi jusqu'au déploiement déclaré.

- [ ] AC-M10, M12, M13, M17, M18 (déploiement déclaré par la CI) et M25, adaptés à la CI du client.
- [ ] N-9 : résultat d'un autre commit, d'un autre projet ou rejoué → refusé.
- [ ] N-10 : aucun test → « preuve insuffisante », jamais « vérifié ».

### Avant pilote — obligatoire, taille L
Membres, mot de passe oublié et MFA ; sauvegarde planifiée ; charge (AC-22, AC-M26) ; restauration après action externe (AC-M24) ; AC-19 et AC-20 ; **revue de sécurité indépendante** ; **revue juridique** des licences et de la base Trivy.

### Après le MVP
| Lot | Contenu | Condition |
|---|---|---|
| GitHub et SaaS | GitHub App, agents gérés | Revue d'isolation indépendante |
| M3b | Exécuteur séparé, environnements temporaires, parcours guidés ; AC-M11, M14 à M16 | P-6, ADR-040, accord sur l'invariant 6 |
| M4 | Observation réelle, MR automatiques éligibles, retour arrière ; AC-M20 | Données de fiabilité du pilote |
| M5 | CLI puis MCP, sans fusion ni déploiement ; AC-M21 | API stable |
| M6 | Campagnes, parc ; AC-M22, M23 complet | Plusieurs clients multi-applications |
| Gateway | Étude séparée | Besoin démontré |

## 10. Le chemin le plus court

**Dedans** : GitLab auto-hébergé, npm et Composer, import de SBOM et de déploiement par la CI, CVE et fins de support, MR en brouillon approuvée, avant/après dans la CI, suivi jusqu'à la production déclarée.

**Dehors** : IA, MCP, registre, scan d'image, campagnes, environnements gérés, fusion automatique, Kubernetes, SSO, gateway.

Le scan et la MR de mise à jour existent déjà ailleurs (Renovate, Dependabot, Snyk). La différence défendable tient à quatre éléments réunis [H] : savoir ce qui est **en production**, prouver l'absence de régression sur **les tests choisis**, ne clore qu'au **déploiement**, et fonctionner **sans Internet**.

À mesurer chez 3 à 5 partenaires dès M1 : temps d'installation, part d'applications dont la version déployée est connue, part d'applications ayant des tests exploitables, temps entre parution et correction déployée, part des correctifs acceptés. **Si peu d'applications ont une CI et des tests, M3b passe avant GitHub.**

## 11. ADR nécessaires

| ADR | Sujet | V2 | Avant |
|---|---|---|---|
| 029 | Source, artefact, production et expositions | MV2-04 | M1 |
| 030 | Distribution et exécution, bornes de rejeu | — | Clôture |
| 031 | Récupération administrateur et mode « restaurée » | — | Clôture |
| 032 | Conservation configurable et preuves retenues | — | Clôture |
| 033 | Catalogues signés, recalcul, fins de support | MV2-08 | M1 |
| 034 | Identité CI et provenance des imports | MV2-04, 07 | M1 |
| 035 | Résolveur de dépendances isolé | MV2-02, 03 | M2 |
| 036 | Publicateur, droits d'écriture, actions externes | MV2-05, 07 | M2 |
| 037 | États, révisions, approbations, exceptions | MV2-05 | M2 |
| 038 | Avant/après délégué à la CI et tests de référence | MV2-06 | M3a |
| 039 | Frontière du MVP et autonomie L0 à L2 | MV2-01, 10 | M1 |
| 040 | Exécuteur de build et de test | MV2-02 | M3b |
| 041 | Observation réelle et retour arrière | MV2-10 | M4 |
| 042 | CLI, MCP et IA | MV2-09 | M5 |

Les ADR-035, 036 et 040 modifient une frontière de sécurité. Elles exigent votre accord explicite, puis une mise à jour d'`AGENTS.md`.

## 12. Ce qui est certain et ce qui ne l'est pas

| Statut | Éléments |
|---|---|
| **[V]** | Finalité V2 ; vos cinq décisions ; offre pour sites isolés ; invariants |
| **[R]** | CI du client avant environnements gérés ; GitLab d'abord ; résolveurs natifs ; 16 tables ; découpage M3a/M3b ; bornes 3 et 10 ; délai de 7 jours |
| **[H]** | Les clients ont une CI et des tests utiles ; ils déclareront leurs déploiements ; ils accepteront un jeton d'écriture ; les entreprises paieront avant les créateurs |
| **[P]** | P-1 à P-6 ; GitLab réel ; charge ; isolation des builds |

| Risque principal | Si cela arrive |
|---|---|
| Peu de tests chez les clients | M3b avancé, offre M1 vendue seule |
| Le résolveur ne peut pas être isolé correctement | Calcul du verrou dans la CI du client |
| Redistribution de la base Trivy refusée | Le client fournit sa base, mécanisme de bundle conservé |
| Correctifs indirects souvent impossibles | Conseil motivé plutôt que correctif forcé ; taux mesuré en M1 |

## 13. Décisions attendues

*Traitées : voir les ajustements en tête de document. Les décisions en cours sont dans [m0.md](m0.md#9-décisions-attendues).*

1. **Comparaison avant/après dans la CI du client pour le MVP**, environnements gérés ensuite. *Recommandé.*
2. **GitLab et entreprises d'abord**, GitHub et créateurs ensuite. *Recommandé.* L'inverse est possible, mais impose la GitHub App, la revue SaaS et M3b avant toute vente.
3. **Écriture Git à partir de M2**, limitée au publicateur du § 6.1. Accord de principe ; l'ADR-036 vous sera soumise avec ses preuves.
4. **Répartition des phases V1 4 à 6** dans les lots M (§ 8).
5. **Démarrage de la clôture V1 et de M0**, sans attendre la suite. GitLab CE sera d'abord essayé dans un laboratoire jetable ; une instance de votre organisation pourra s'y ajouter.

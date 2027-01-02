# Cadrage de M3 — Validation fonctionnelle

2 janvier 2027. **Proposition, à arbitrer (§ 8). Rien n'est développé.**
Sources relues : backlog, ADR-034 à 043, contrats, addendum (§ 8 et 17), preuves de M0, réserve R-4.

## 1. Ce que M3 doit permettre de dire

Deux questions, deux réponses, **jamais fondues en une seule note**.

| Question | Réponse donnée par | Existe |
|---|---|---|
| La faille visée a-t-elle disparu, sans en apporter d'autre ? | `remediation.verify` | M2 |
| L'application fait-elle encore ce qu'elle doit faire ? | Comparaison avant/après sur des parcours validés | **M3** |

Ce que l'écran affichera :

| Sécurité | Fonctionnement | Phrase principale |
|---|---|---|
| Vérifiée | Non lancé | « Faille corrigée. Fonctionnement **non vérifié**. » |
| Vérifiée | Insuffisant | « Faille corrigée. Nous **ne savons pas** si l'application fonctionne encore : » et le motif |
| Vérifiée | Régression | « Cette correction **casse** : » et la phrase du parcours |
| Vérifiée | Aucune régression détectée | « Faille corrigée. **Vos 4 parcours donnent le même résultat** avant et après. Le reste n'a pas été testé. » |
| Non vérifiée | Quel qu'il soit | « Correction **non retenue**. » Un bon résultat fonctionnel ne compense rien |

Les mots « fiable », « sûr », « sans risque » et « garanti » ne sont utilisés nulle part pour une correction. Un test le contrôle.

## 2. Les verdicts fonctionnels

Calculés par le serveur à partir de faits. Le premier cas qui s'applique l'emporte.

| Verdict | Quand |
|---|---|
| `not_evaluated` | Aucune validation demandée |
| `rejected` | Preuve d'un autre commit, d'une autre demande, d'une autre liste de parcours, ou rejouée |
| `insufficient` | Aucun parcours critique validé ; projet non pris en charge ; construction de la version **actuelle** impossible ; preuve incomplète ; exécuteur indisponible |
| `baseline_broken` | Un parcours critique échoue **déjà** sur la version actuelle |
| `inconclusive` | Résultats différents entre deux passages, délai dépassé, conditions non comparables |
| `regression` | La version corrigée ne se construit pas, ou un parcours réussi avant échoue après, ou une nouvelle erreur serveur ou JavaScript apparaît |
| `no_regression_detected` | **Toutes** les conditions ci-dessous |

Conditions de `no_regression_detected` :
1. au moins un parcours **critique**, validé par une personne, qui vérifie un **résultat** (valeur enregistrée, message attendu) et pas seulement qu'une page s'affiche ;
2. chaque parcours critique réussit deux fois avant et deux fois après, sur des données neuves ;
3. même environnement, mêmes données, même liste de parcours des deux côtés ;
4. preuve liée à la révision exacte, et vérification de sécurité toujours valable.

Le verdict est toujours affiché avec : les parcours testés, **ce qui ne l'est pas**, le niveau de preuve, la date. Il ne dit pas si les parcours utilisent vraiment le paquet modifié : cette limite est écrite à côté.

Deux niveaux de preuve : `observed` (exécuté par Pereniq, application et tests séparés) et `ci_attested` (affirmé par la CI du client, où l'application pourrait falsifier le résultat).

## 3. Périmètre

| Dans M3 | Détail |
|---|---|
| **Parcours validés** | Propositions sans IA, réponse du propriétaire, liste figée et versionnée, cinq actions de base plus sélectionner et recharger |
| **Juge commun** | Un seul contrat de preuve et un seul calcul du verdict pour les deux modes |
| **Mode géré** | Exécuteur séparé sous gVisor ; Node et PHP/Laravel ; construire, lancer avant et après, tester, détruire |
| **Mode délégué** | Modèle GitLab CI que **le client** ajoute ; identité signée (OIDC) ; modèle GitHub Actions essayé en simulation, réel avec R-1 |
| **Branchement sur M2** | Verdict fonctionnel dans la page, l'empreinte d'approbation, le texte de la demande et le correctif téléchargé |
| **Suivi** | Jusqu'au déploiement **déclaré**, comme aujourd'hui |

| Hors de M3 | |
|---|---|
| Déploiement, retour arrière, observation de la production | M4 |
| Hébergement, adresse de prévisualisation publique | Non prévu |
| Exécution mutualisée entre clients | R-3 |
| IA pour écrire des parcours ; enregistreur graphique | Après le MVP |
| Python, Java, .NET, pnpm, Yarn, plusieurs espaces de travail | R-7 ; donnent « non vérifiable » |
| Services réels : paiement, e-mail, Supabase, connexion par un tiers | « Non vérifiable », avec le motif |
| Fusion automatique, webhooks, licences | Décisions déjà prises |

## 4. Architecture

```mermaid
flowchart LR
  R[Révision M2<br/>sécurité vérifiée] --> D[Demande<br/>base, candidat, parcours]
  D --> X[Exécuteur géré<br/>machine séparée]
  D --> C[CI du client]
  X -->|observed| J[Juge<br/>serveur]
  C -->|ci_attested| J
  J --> A[Approbation<br/>humaine]
  A --> P[Publicateur<br/>brouillon]
  P -.-> C
```

**Une différence à connaître.** En mode géré, le verdict arrive **avant** l'approbation. En mode délégué, la CI teste la demande en brouillon : le verdict arrive **après** la publication et sert à décider de la fusion. Jusque-là, tout affiche « fonctionnement non vérifié ». Le publicateur n'obtient aucun droit nouveau : il ne modifie pas le texte d'une demande ouverte.

### Exécuteur géré
`pereniq-executor` : programme, compte, pool, jeton et **machine** séparés, comme le publicateur. Protocole de bail inchangé.

| Étape | Sandbox | Réseau | Code client exécuté |
|---|---|---|---|
| 1. Lire le commit, appliquer le correctif approuvable, comparer son empreinte | Aucune : Git durci, comme l'agent | Hôte Git | Non |
| 2. Télécharger les dépendances du verrou | n° 1 | Relais de registres | Non, scripts désactivés |
| 3. Construire | n° 2 | **Aucun** | Oui |
| 4. Lancer l'application, base jetable | n° 3, neuve à chaque passage | Le navigateur de test seul | Oui |
| 5. Jouer les parcours | n° 4 | L'application seule | Non |
| 6. Détruire et constater la destruction | — | — | — |

- Avant et après suivent ces étapes séparément et ne partagent rien.
- Le moteur est derrière l'interface `SandboxEngine` de l'ADR-040. gVisor aujourd'hui, microVM possible sans toucher au métier.
- L'échéance locale coupe les sandboxes avant la fin du bail ; une reprise repart de zéro.
- Hors ligne : mêmes étapes, relais vers le miroir interne.

### Contrats et données

| Élément | Nature |
|---|---|
| `application.explore.v1`, `application.validate.v1` | Missions typées, sans commande, image, chemin ni adresse |
| `journey-suite.v1`, `validation-evidence.v1` | Parcours figés ; preuve commune aux deux modes |
| Droit machine `validation.write` | Dépôt de preuve par la CI, pour une application |
| Tables | Listes de parcours et versions, validations, preuves : `organization_id`, RLS forcée, FK composites |
| API v1 | Ajout de l'objet `functional_validation`. `regression_risk` **garde** sa valeur `not_evaluated` : aucun contrat cassé, et Pereniq ne chiffre pas un risque |

ADR à écrire avant le code : verdict fonctionnel, parcours validés, exécuteur (complète l'ADR-040), preuve déléguée.

## 5. Critères d'acceptation

**Honnêteté du résultat**
- [ ] V-1 : chaque ligne du § 2 a un essai positif et un essai négatif ; aucune falsification ni preuve incomplète ne donne `no_regression_detected` (les quatorze cas de M0, plus le rejeu).
- [ ] V-2 : sécurité réussie et fonctionnement insuffisant → écran, API, demande et correctif téléchargé le disent ; aucun signe vert global.
- [ ] V-3 : fonctionnement réussi et sécurité échouée → correction non retenue.
- [ ] V-4 (M12) : régression volontaire d'un parcours critique → publication bloquée.
- [ ] V-5 (M10, M17, N-10) : aucun parcours, construction impossible, exécuteur absent ou version actuelle cassée → jamais « vérifié ».
- [ ] V-6 : un parcours instable donne `inconclusive`, après un nombre borné de reprises tracées.
- [ ] V-7 : après une approbation, un changement de parcours ou de verdict la fait tomber (409).

**Indépendance des tests**
- [ ] V-8 (M13) : un correctif ne peut ni modifier ni retirer un parcours ; toute modification redemande une personne.
- [ ] V-9 (M11, G-3) : bases distinctes avant et après ; l'application ne lit pas les parcours et n'écrit pas le résultat.
- [ ] V-10 (M14) : parcours avec rôle insuffisant et avec les données d'un autre client ; aucune donnée de production.

**Isolation**
- [ ] V-11 (M07, M15, G-2) : dépôt hostile ; Internet, relais, métadonnées, hôte et autre exécution injoignables ; saturation bornée. **Témoin positif pour chaque cas.**
- [ ] V-12 (M16) : arrêt brutal à chaque étape et bail perdu → nettoyage constaté, résultat tardif refusé.
- [ ] V-13 : isolation incomplète au démarrage → l'exécuteur refuse toute mission.
- [ ] V-14 : aucun jeton visible dans une sandbox, un journal ou une preuve.
- [ ] V-15 (M05) : accès croisé entre organisations refusé, sur PostgreSQL réel.

**Modes et usage**
- [ ] V-16 (G-1) : mêmes faits, même verdict dans les deux modes ; seul le niveau de preuve change.
- [ ] V-17 (N-9) : preuve d'un autre projet, commit ou identité CI → refusée.
- [ ] V-18 (G-4) : projet non pris en charge → motif en clair.
- [ ] V-19 : parcours complet sans Internet.
- [ ] V-20 (M25) : démonstration complète sans intervention technique. La compréhension par de vrais créateurs relève de R-2.
- [ ] V-21 : non-régression complète de V1, M1 et M2.

## 6. Découpage

| Lot | Contenu | Condition pour continuer |
|---|---|---|
| **T0 Preuves** | Avant/après sur une application **Laravel** SYNTHETIC, archives Composer comprises ; isolation de l'étape 3 ; durées et mémoire mesurées | Une preuve manquante revient vers vous, sans contournement |
| T1 Socle | ADR, contrats, migrations, juge, parcours figés | V-1, V-3, V-7, V-8, V-15 |
| T2 Exécuteur | Étapes 1 à 6, essais hostiles | V-9 à V-14 |
| T3 Parcours du créateur | Exploration, propositions, validation, page de résultat | V-2, V-18, V-20 |
| T4 Mode délégué | GitLab réel, GitHub simulé | V-16, V-17 |
| T5 Bilan | Démonstrations, hors ligne, limites | Tous |

T0 est le point restant du backlog « à prouver avant M3 ». Il n'est pas fait.

## 7. Risques principaux

| Risque | Réponse |
|---|---|
| Peu d'applications réelles se construisent sans aide | Mesurer ; « non vérifiable » expliqué plutôt que contourné. Aucune application réelle essayée à ce jour |
| Parcours trop faibles, donc fausse confiance | Condition 1 du § 2, liste de ce qui n'est pas testé |
| Application avec secrets ou services externes | Valeurs factices ; sinon « non vérifiable » |
| gVisor n'est pas une machine virtuelle | Machine dédiée, une seule organisation, R-3 avant toute mutualisation |

## 8. Décisions à prendre

### D1 — Autoriser l'exécution de code client (invariant 6)
**Recommandé : oui**, pour `pereniq-executor` seulement, sur une machine dédiée à **une** organisation, activée par son administrateur. Pendant le développement : applications SYNTHETIC uniquement.
Sinon : mode délégué seul. Les créateurs sans CI n'auraient aucune validation.

### D2 — Comment l'exécuteur obtient le code
L'ADR-040 lui interdit tout jeton Git. Or il lui faut le dépôt complet.

| Option | Effet |
|---|---|
| **A. Jeton de lecture seule, local, dans un processus hors sandbox** (recommandé) | Le code ne passe jamais par le serveur. Amende l'ADR-040 : « aucun jeton d'**écriture**, aucun jeton visible du code » |
| B. L'agent envoie le code au serveur, l'exécuteur l'y prend | ADR-040 intacte, mais le code des clients est stocké au centre |

### D3 — Seuil de « aucune régression détectée »
**Recommandé** : les quatre conditions du § 2. Les tests existants du projet peuvent révéler une régression. Ils ne suffisent à conclure que si une personne les a désignés comme référence ; ils sont alors pris dans la version **actuelle**, jamais dans le correctif.
Plus strict : exiger trois parcours critiques. Plus sûr, mais beaucoup de petites applications resteraient « insuffisant ».

### D4 — Publier sans validation fonctionnelle suffisante
Votre règle réserve la double approbation aux changements majeurs, aux programmes d'installation et aux dérogations.

| Verdict | Recommandé |
|---|---|
| `regression`, `rejected` | **Bloqué.** Seule une dérogation motivée, à deux personnes, permet un brouillon après `regression`. Jamais après `rejected` |
| `insufficient`, `baseline_broken`, `inconclusive`, `not_evaluated` | Brouillon possible avec une seule personne, qui coche « je sais que le fonctionnement n'est pas vérifié ». Le **titre** de la demande le dit |
| `no_regression_detected` | Règles actuelles |

Alternative : traiter « insuffisant » comme une dérogation. Un créateur seul ne pourrait alors plus publier.

### D5 — Bases de données du mode géré
**Recommandé : SQLite et PostgreSQL.** MySQL ensuite, si les pilotes le demandent ; d'ici là, « non vérifiable ». MySQL est courant avec Laravel : l'inclure tout de suite élargit le lot T2.

### D6 — Ordre
**Recommandé : socle, mode géré, puis mode délégué.** Le mode géré sert les créateurs, donne la preuve la plus forte et porte le plus grand risque : mieux vaut le savoir tôt. La roadmap prévoyait le délégué d'abord, utile si votre priorité est l'offre équipes.

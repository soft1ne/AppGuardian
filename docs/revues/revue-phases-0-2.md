# Revue technique des phases 0 à 2

**Validé le 1er janvier 2027, avec les six propositions.**

Date : 1er janvier 2027. Périmètre : code de la branche `claude/cool-ride-2jdtjy`, Linux amd64, données SYNTHETIC.

**Avis : le socle peut servir de base à la phase 3, sous réserve des six décisions ci-dessous. Il n'est pas prêt pour la production.**

La revue a trouvé onze défauts à corriger avant la phase 3, dont un critique. Tous sont corrigés et couverts par un test de non-régression.
Cette revue a été faite par l'auteur du code : elle ne remplace pas la revue de sécurité indépendante exigée avant le pilote.

## 1. Décisions à prendre

| # | Décision | Proposition |
|---|---|---|
| 1 | ADR-021 : quatre exceptions de lecture à la RLS | Accepter |
| 2 | ADR-022 et 023 : écarts au modèle et précisions du protocole | Accepter |
| 3 | ADR-016 et 017 : Laravel 13 et Valkey 9 | Accepter |
| 4 | PHP 8.5 | Migrer avant le pilote, pas maintenant |
| 5 | Lanceur de la sandbox (ADR-013) | Service local distinct, à interface typée. À décider au début de la phase 3 |
| 6 | Dépôts autorisés | Ajouter une liste **locale** à l'agent. Sans elle, un serveur compromis pourrait demander tout dépôt visible par la connexion |

## 2. Défauts corrigés

| # | Gravité | Défaut constaté | Correction | Test |
|---|---|---|---|---|
| 1 | **Critique** | Cent attentes longues avec un seul jeton d'agent bloquaient le serveur plus de 20 s pour **toutes** les organisations | Places limitées : 1 par agent, 16 par organisation, 40 au total ; plafond de connexions dans nginx | `test_one_agent_cannot_hold_several_long_polls`, `test_long_polls_are_bounded_*`, démonstration (80 attentes, réponse en 36 ms) |
| 2 | Élevée | Une clé JSON répétée faisait valider une valeur et exécuter une autre par l'agent | Refus de tout doublon | `TestAC08LocalRefusalsNeverReachAHandler` |
| 3 | Élevée | URL, `..`, `%2f` ou retour à la ligne acceptés dans `scope_id` et `cursor` | Liste blanche sur toute chaîne, champs futurs compris | Idem |
| 4 | Élevée | Un compte désactivé gardait sa session ouverte, et rien ne permettait de le désactiver | Contrôle à chaque requête ; commande `guardian:disable-user` | `test_disabled_account_loses_its_open_session` |
| 5 | Élevée | Une identité révoquée pendant une requête pouvait encore agir | Nouvelle vérification sous verrou | `test_a_credential_revoked_after_authentication_can_no_longer_act` |
| 6 | Élevée | Six rotations simultanées laissaient six jetons valides | Sérialisation | `test_concurrent_rotations_leave_a_single_successor` |
| 7 | Élevée | Derrière le proxy TLS obligatoire, tous les clients partageaient une adresse : 30 échecs par minute bloquaient toutes les connexions | Proxy de confiance à déclarer | `tests/e2e/install.sh` |
| 8 | Moyenne | Un agent coupé pendant son attente recevait quand même la mission, immobilisée jusqu'à la fin du bail | Mission rendue à la file | `test_an_undelivered_claim_is_requeued_*`, démonstration |
| 9 | Moyenne | Une limite locale plus basse faisait refuser la mission, alors que le dossier demande le minimum | Minimum appliqué | `TestLocalLimitsAlwaysWin` |
| 10 | Moyenne | Un jeton de rotation mal formé aurait été adopté, et le texte du serveur recopié dans les journaux | Format vérifié, texte écarté | `TestHostileServerValuesAreNotAdopted` |
| 11 | Faible | Réponses lisibles par toute origine (`Access-Control-Allow-Origin: *`, sans cookies) ; 429 sans `Retry-After` ; clés Horizon hors préfixe | Corrigé | `AuthTest`, `HorizonValkeyTest` |

Un test Go échouait aussi en CI hors root ; c'était le test, pas le produit. Il est corrigé.

## 3. ADR-021, 022 et 023

**Isolation : conforme.** Chaque table client a la RLS forcée, une clé `(organization_id, id)` et des clés étrangères composites. Les tests parcourent toutes les
routes avec les identifiants d'une autre organisation, sur un vrai PostgreSQL et avec le rôle `guardian_app`.

**Exceptions à la RLS : quatre, acceptables.** Elles n'autorisent que `SELECT`, exigent la preuve déjà détenue par l'appelant et sont sans effet dès
qu'une organisation est choisie. Un test échoue si une politique est ajoutée ou élargie.

Limites à accepter en connaissance de cause :
- La RLS protège d'un filtre oublié, pas d'une exécution de code dans l'API : l'attaquant choisirait lui-même l'organisation.
- `users` et `sessions` sont globales : le rôle applicatif lit les empreintes de mots de passe de tous.
- Il peut ajouter de fausses lignes d'audit, mais ni modifier ni supprimer les existantes.
- Une tentative d'accès à une autre organisation reçoit 404, mais n'est pas auditée.

ADR-022 et 023 sont complétés avec les écarts et règles découverts pendant la revue.

## 4. Valkey et Horizon : compatible, prouvé par test

`HorizonValkeyTest` lance un vrai Horizon 5.52 sur Valkey 9 : 20 tâches, tâche différée, trois essais puis échec, relance manuelle, métriques, arrêt
propre, aucun contexte d'organisation résiduel. Dans la démonstration, Valkey est tué puis relancé : aucune mission perdue, chaque effet publié une fois.

Réserves : Laravel ne documente pas Valkey, donc toute montée de version doit rejouer ce test. Le mode Cluster n'est pas pris en charge par Horizon.
`horizon:snapshot` n'est pas planifié : les graphiques de métriques restent vides.

## 5. Versions et support

| Composant | Fin de support | Choix |
|---|---|---|
| PHP 8.4 | Actif terminé le 31/12/2026 ; sécurité jusqu'au 31/12/2028 | Imposé par le dossier. PHP 8.5 (fin 2029) à prévoir |
| Laravel 13 | Correctifs T3 2027 ; sécurité 17/03/2028 | Laravel 12 s'arrête le 24/02/2027, avant la fin du MVP |
| PostgreSQL 18 | 14/11/2030 | Version majeure la mieux couverte |
| Valkey 9.0 | Environ octobre 2028, **selon des sources tierces** | Licence BSD, redistribuable |
| Go 1.27 | Jusqu'à la sortie de Go 1.29, vers août 2027 (déduit) | Binaire statique ; montée deux fois par an |
| Node 26 | Avril 2029 | Construction seulement. **Remplace Node 22**, qui s'arrête le 30/04/2027 |
| Trivy, Syft, Gitleaks, gVisor | Aucun engagement de durée trouvé ni vérifié | Épinglés par empreinte, à revoir régulièrement |

Le produit demandera donc une montée de Laravel et de Go avant mars 2028. Sources en fin de document.

## 6. Serveur central compromis

| L'attaquant peut | L'attaquant ne peut pas |
|---|---|
| Lire et modifier les données de toutes les organisations | Faire exécuter une commande, un script ou une URL à un agent |
| Servir une interface piégée et capter des mots de passe | Lancer un type de mission ou viser une connexion absents de la configuration locale |
| Annuler, retarder ou multiplier des missions autorisées | Dépasser les limites locales de taille et de parallélisme |
| Demander tout dépôt d'une connexion autorisée (décision 6) | Obtenir les identifiants de dépôts : ils restent chez l'agent |
| | Lire les anciennes sauvegardes chiffrées, si la clé privée est hors du serveur |

Réponse : couper l'accès, réinstaller, restaurer, neutraliser les accès, changer `app_key` et les mots de passe, réenregistrer les agents.

## 7. Agent compromis

| L'attaquant peut | L'attaquant ne peut pas |
|---|---|
| Lire les missions de son pool et les prendre | Voir un autre pool ou une autre organisation (404) |
| Inventer de **faux résultats**, indétectables par le serveur | Écrire sur la tentative d'un autre agent ou après la perte du bail (409) |
| Utiliser les identifiants locaux de dépôts | Bloquer le serveur par des attentes longues |
| Conserver l'accès en renouvelant son jeton, jusqu'à révocation | Garder l'accès après révocation (effet immédiat) |
| Remplir le disque du serveur : aucun quota par organisation | |

Recommandations : un pool par zone de confiance, identifiants de dépôts en lecture seule, mTLS sur le proxy. Le quota de stockage est à livrer en phase 3, avant tout envoi réel.

## 8. Politique locale de l'agent

Aucun contournement connu après correction. Il n'existe qu'un chemin vers un handler : schéma strict, refus des doublons, puis `policy.Apply`. Le handler
ne reçoit que la mission bornée. L'outil `guardian-cli` passe par le même contrôle. Une connexion inconnue ou du mauvais type est refusée.

Réserve : l'agent de production n'a encore **aucun handler**. Le contrôle est prouvé avec des handlers de test ; les accès réseau réels (redirection, DNS) restent à prouver en phase 3.

## 9. gVisor et scanners

**Le mécanisme est prouvé ; le produit ne contient encore aucun environnement de scan.** Les résultats portent sur le spike, rejoué le jour de la revue :

- 13 vecteurs refusés sous gVisor ; huit d'entre eux sont confirmés possibles par un témoin non confiné.
- Réseau : interface `lo` seule, aucune route, ni Internet, ni DNS, ni conteneur voisin.
- Secrets : aucune variable d'environnement, secret du lanceur absent, liste exacte des montages, secret hôte derrière un lien symbolique non lu.
- Utilisateur 65532, aucune capacité, entrées en lecture seule.
- Le secret canary détecté par Gitleaks n'apparaît dans aucune sortie ; aucun hook de dépôt exécuté.

Non prouvé : arm64, cgroup v2, AppArmor et seccomp de l'hôte cible, faille de gVisor lui-même, capture réseau en site isolé.

## 10. Sauvegarde et restauration

Stratégie et commandes : `docs/runbooks/sauvegarde-restauration.md`. Répétition : `make restore-check` (14 contrôles réussis, intégrée à `make test-e2e`).

Constat important : **restaurer réactive les agents révoqués depuis la sauvegarde.** Le test le démontre, puis vérifie que `deploy/scripts/after-restore.sql` y remédie.

Restauration en 54 s sur un jeu minuscule : cela ne valide pas l'objectif de 4 h. Ordonnancement, rétention et alerte restent à livrer en phase 7.

## 11. Critères d'acceptation

| Critère | État | Justification |
|---|---|---|
| AC-01 Isolation | **Validé** | Toutes les routes existantes |
| AC-02 RLS | **Validé** | PostgreSQL réel, rôle applicatif |
| AC-03 Enrôlement | **Validé** | |
| AC-04 Claim concurrent | **Validé** | |
| AC-05 Reprise et fencing | **Validé** | Agent tué par SIGKILL |
| AC-06 Heartbeat et annulation | **Validé** | |
| AC-07 Idempotence | **Validé** | |
| AC-08 Refus local | **Validé** | Après corrections ; à rejouer avec les vrais handlers |
| AC-09 SBOM et findings | Non validé | Outils prouvés en spike, rien dans le produit |
| AC-10 Échec de scan | Non validé | Spike : Trivy échoue bien sans base |
| AC-11 Source et production | Non validé | Phase 4 |
| AC-12 Découverte | Non validé | Phase 4 |
| AC-13 Bundle hors ligne | Non validé | Signature prouvée en spike |
| AC-14 Politiques | Non validé | Phase 6 |
| AC-15 Canary | Non validé | Prouvé en spike seulement |
| AC-16 Entrée hostile | Non validé | Prouvé en spike en partie |
| AC-17 Rôles et audit | **Partiel** | Rôles et audit faits ; politiques et exceptions absentes |
| AC-18 Perte de Redis, envoi coupé | **Partiel** | Redis validé. Coupure pendant un envoi simulée côté serveur, l'agent n'envoyant encore rien |
| AC-19 Installation et restauration | **Partiel** | Installation neuve et restauration répétées ; sauvegarde non outillée |
| AC-20 Annulation et révocation | **Partiel** | Annulation et révocation faites ; rétention complète et archivage d'organisation absents |
| AC-21 Runtime déclaré | Non validé | L'interface n'affirme rien, mais aucune déclaration n'existe |
| AC-22 Charge | Non validé | Aucune mesure |

**Total : 8 validés, 4 partiels, 10 non validés.**

## 12. Écarts avec le dossier

**Corrigé :** le backlog suivait un découpage différent du dossier pour les phases 3 à 7.

**À accepter (ADR) :** Laravel 13, Valkey, FrankenPHP, session sans Sanctum, champs et états ajoutés, clés Valkey sans préfixe d'organisation, battement de cœur sans version de bundle.

**Restant à faire, non bloquant pour la phase 3 :**
- Comptes : changement de mot de passe, retrait d'un membre, durée maximale de session, MFA (P1).
- CI : analyse de sécurité, SBOM et signature de nos images, arm64, `.gitlab-ci.yml`.
- Exploitation : métriques, alertes, sauvegarde outillée.
- L'attente longue occupe un thread PHP. Au-delà de 40 agents, certains interrogent toutes les 5 à 7 s ; à mesurer en phase 7.
- `network.offline` et un nom de mission inconnu sont acceptés dans la configuration de l'agent, sans effet ni avertissement.

## 13. Contrôles exécutés

| Contrôle | Résultat |
|---|---|
| PHPUnit sur PostgreSQL 18 et Valkey 9 | 89 tests, 1922 assertions |
| Go, avec détection de concurrence, deux variantes, et paquet `identity` hors root | Réussi |
| Contrats, lint, types, analyse statique, vues sous Node 26 | Réussi |
| Spike gVisor et scanners | 22 contrôles |
| Démonstration | 31 contrôles |
| Installation de production | 6 contrôles |
| Sauvegarde et restauration | 14 contrôles |
| Images de production sans code de développement | Réussi |

Non exécutés : charge, arm64, test d'intrusion, capture réseau en site isolé.

## Sources des durées de support

- PHP : <https://www.php.net/supported-versions.php>
- Laravel : <https://laravel.com/docs/13.x/releases>, <https://laravel-news.com/laravel-release-process>
- PostgreSQL : <https://www.postgresql.org/support/versioning>
- Node : <https://nodejs.org/ro/blog/announcements/evolving-the-nodejs-release-schedule>
- Go : <https://go.dev/doc/go1.27>, <https://endoflife.date/go>
- Valkey (tiers) : <https://endoflife.ai/valkey/9.0>
- Horizon : <https://laravel.com/docs/horizon>

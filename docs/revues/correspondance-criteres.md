# Correspondance des critères V1 et V2

Validé dans son principe le 1er janvier 2027 : **aucun critère n'est supprimé**. Un critère réparti n'est acquis que lorsque *toutes* ses parts le sont.
À chaque fin de lot, ce tableau est mis à jour avec la preuve. Les tests des critères acquis restent dans la CI : un échec bloque le lot suivant.

## Critères V1

| Critère V1 | Ancienne phase | État | Lot qui l'achève | Critères V2 liés | Ce qui reste |
|---|---|---|---|---|---|
| AC-01 Isolation entre organisations | 1 | **Acquis** | Tous | M05 | Chaque nouvelle route et table |
| AC-02 RLS et contexte | 1 | **Acquis** | Tous | M05 | Chaque nouvelle table |
| AC-03 Enrôlement | 2 | **Acquis** | — | — | — |
| AC-04 Attribution unique | 2 | **Acquis** | — | M16 | Nouveaux types de mission |
| AC-05 Agent perdu, retour tardif | 2 | **Acquis**, renforcé par la clôture | — | M16 | Idem |
| AC-06 Bail et annulation | 2 | **Acquis** | — | M16 | Idem |
| AC-07 Idempotence | 2 | **Acquis**, effets Git compris (M2) | — | M09 | — |
| AC-08 Refus local | 2 | **Acquis**, publicateur compris (M2) | — | M07, N-5 | — |
| AC-09 SBOM et constats | 3 et 4 | Source **acquise** ; image **acquise par import** (M1) | Registre après MVP | M04 | Analyse directe d'une image |
| AC-10 Panne jamais favorable | 3 | **Acquis** | Tous | M10 | Recalcul et validation |
| AC-11 Source corrigée, production ancienne | 4 | **Acquis** (M1) | — | M01, M18, N-2 | — |
| AC-12 Découverte paginée, webhooks | 4 | Refus clairs et découverte paginée **acquis sur GitLab réel** ; en essai de contrat pour GitHub | R-1 pour le vrai GitHub ; webhooks **après le MVP** (décidé) | — | Découverte sur le vrai GitHub ; webhooks |
| AC-13 Bundle hors ligne | 5 | Signature, rejet et recalcul **acquis** (M1) | **Avant le premier client isolé** | M02, M23 | Capture sur un vrai site isolé, rotation des clés |
| AC-14 Politique et codes de sortie | 6 | Politique versionnée et dérogations **acquises** (M2) | CLI après le MVP | M17 | Commande et codes de sortie |
| AC-15 Secret jamais divulgué | 3 | **Acquis** | Tous | M07 | Journaux de construction, preuves de parcours |
| AC-16 Entrée hostile | 3 | **Acquis** pour la source et le résolveur (M2) | M3b-min (exécuteur) | M07, M15 | Sandbox de construction et de test |
| AC-17 Rôles et approbations | 1 et 6 | **Acquis** (M2) | — | M08 | — ; règle de la seconde personne confirmée le 2 janvier 2027 |
| AC-18 Perte de Valkey, purge | 2 et 3 | **Acquis** | — | — | — |
| AC-19 Installation et restauration | 7 | Installation et restauration répétées | **Avant pilote** | M24 | Volume réaliste, sauvegarde planifiée |
| AC-20 Archivage, révocation, conservation | 6 et 7 | Conservation **acquise**, versions en service comprises (M1) | **Avant pilote** | N-3 | Suspension et suppression d'une organisation |
| AC-21 Déclaré n'est pas observé | 4 | **Acquis** (M1) | — | M01, M18 | — |
| AC-22 Charge | 7 | Ouvert | **Avant pilote** | M26 | Tout |

## Fonctions V1 sans critère dédié

| Fonction | Devenir |
|---|---|
| GitHub App | Lecture en fin de M1, publication en fin de M2 (avancée, et non plus « après le MVP ») |
| Registre OCI et analyse d'image | Après le MVP ; la SBOM d'image importée arrive en M1 |
| Notifications | M1 : dans l'application et par e-mail |
| Jetons machine pour la CI | M1 |
| `guardian-cli gate` | Après le MVP |
| Miroir, rotation des clés, capture réseau | Avant le premier client isolé |
| Métriques, arm64, signature de nos images, sauvegarde planifiée | Avant pilote |
| Membres, mot de passe oublié, MFA | Avant pilote |
| SSO, « Renovate assisté » | SSO selon le pilote ; Renovate remplacé par M2 |

## Critères V2

État : M01 à M05 et N-1 à N-4 acquis en M1, avec les réserves de [`m1.md`](m1.md). M06 à M09, M19 pour l'effet d'une MR et N-5 à N-8 acquis en M2, sur GitLab réel et GitHub simulé : voir [`m2.md`](m2.md).

| Lot | Critères |
|---|---|
| M1 | M01 à M04, N-1 à N-4, et pour GitHub la même suite de contrat que GitLab |
| M2 | M06 à M09, M19 pour l'effet d'une MR, N-5 à N-8 |
| M3a, mode délégué | M10, M12, M13, M17, M18, N-9, N-10 |
| **M3b-min, mode géré minimal (MVP créateurs)** | M07 et M10 à M17 en mode géré, M25, G-1 à G-4 |
| Avant pilote | M24, M26 |
| Après le MVP | M20, M21, M22, M23 complet |
| Tous | M05 |

Critères ajoutés pour le mode géré :

- **G-1** : même demande, mêmes parcours → les deux modes utilisent le même contrat et le même juge.
- **G-2** : pendant les parcours, l'application n'atteint ni Internet, ni le relais, ni une autre exécution ; témoin positif obligatoire.
- **G-3** : l'application ne peut ni lire les parcours, ni écrire le résultat.
- **G-4** : un projet non pris en charge donne « non vérifiable » avec son motif ; jamais « vérifié ».

## Clôture V1

| Critère | État | Preuve |
|---|---|---|
| C-1 Attributions et exécutions | **Acquis** | `LeaseProtocolTest`, ADR-030 |
| C-2 Récupération et état « restaurée » | **Acquis** | `RestoreTest`, `make restore-check`, ADR-031 |
| C-3 Conservation configurable | **Acquis** | `StorageTest`, ADR-032 |
| C-4 GitLab réel | **Acquis en lecture pour 19.6.4 CE** ; pagination sans objet avant la découverte (M1) | `tests/gitlab/README.md` |

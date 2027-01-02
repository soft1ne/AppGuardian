# Réserves et critères de clôture

Registre unique des réserves acceptées. Une réserve n'est close que si **tous** ses critères sont remplis, avec une preuve datée. Le temps qui passe ou une démonstration simulée ne closent rien.

« Bloque » indique ce qui ne peut pas avoir lieu tant que la réserve est ouverte.

## Décidées à la validation de M2 (2 janvier 2027)

| # | Réserve | Bloque | Responsable | État |
|---|---|---|---|---|
| R-1 | Écriture sur de vrais dépôts GitHub | **Validation finale du MVP** | Propriétaire du produit pour les accès, équipe pour les essais | Ouverte |
| R-2 | Essais des écrans par trois à cinq créateurs | **Gel des interfaces** | Propriétaire du produit | Ouverte |
| R-3 | Revue de sécurité indépendante | **Toute commercialisation en SaaS mutualisé** | Propriétaire du produit | Ouverte |
| R-4 | Validation fonctionnelle des corrections | Dire d'une correction qu'elle est fiable | Équipe, M3 | Ouverte |

### R-1 — GitHub réel
Close quand, selon `tests/github/README.md` :
- [ ] les deux Apps existent, avec les seuls droits prévus, sur deux dépôts jetables (un public, un privé) ;
- [ ] chaque ligne du tableau « Résultats attendus » est essayée et datée, pour les deux dépôts, **refus compris** ;
- [ ] la clé de l'App de lecture ne peut pas écrire ;
- [ ] un workflow `pull_request_target` fait refuser la publication ;
- [ ] la branche principale est inchangée après chaque essai ;
- [ ] la découverte paginée est essayée sur une vraie installation (reste d'AC-12) ;
- [ ] aucun jeton ni aucune clé dans les journaux ou les rapports.

### R-2 — Essais avec des créateurs
Close quand, selon `docs/essais/createurs.md` :
- [ ] trois à cinq personnes qui ne programment pas ont fait les huit tâches ;
- [ ] **aucune** ne croit l'application testée ou déjà corrigée en ligne (tâches 4 et 7) ;
- [ ] tout écran où deux personnes échouent ou hésitent est repris, puis réessayé ;
- [ ] la synthèse, sans nom, est au dépôt.

Les écrans ajoutés par M3 entrent dans ces essais. Aucune interface n'est figée avant.

### R-3 — Revue de sécurité indépendante
Close quand :
- [ ] la revue est faite par des personnes extérieures au développement ;
- [ ] elle couvre l'isolation entre organisations, le lanceur de scanners, le résolveur, le publicateur et, s'il existe, l'exécuteur de tests ;
- [ ] elle comprend des essais d'évasion, pas seulement une lecture ;
- [ ] aucun constat critique ou élevé ne reste ouvert ; les autres ont une décision écrite ;
- [ ] les corrections sont vérifiées par les mêmes personnes.

### R-4 — Validation fonctionnelle
Critères dans le périmètre de M3, à valider avant toute réalisation. D'ici là, chaque écran, réponse et demande de modification affiche « risque de régression : non évalué ».

## Limites acceptées, sans date

| # | Limite | Close quand |
|---|---|---|
| R-5 | GitHub privé gratuit : branche principale non protégeable | GitHub l'offre, ou le client change d'offre. D'ici là : correctif téléchargeable par défaut, publication sous double accord |
| R-6 | Un seul paquet par correction ; un paquet imposé par un autre est bloqué | Mise à jour du parent décidée, réalisée, essayée sur npm et Composer |
| R-7 | npm à plusieurs espaces de travail, pnpm, Yarn, registres privés par organisation, Python | Pour chacun : résolution et comparaison de versions qualifiées, essais négatifs compris |
| R-8 | Mise en production déclarée, jamais observée | Observation directe décidée (M4) |
| R-9 | Lecture de l'hôte Git toutes les 15 minutes | Webhooks, si décidés après le MVP |
| R-10 | arm64, charge, restauration sur volume réaliste | Critères AC-19 et AC-22 acquis, avant pilote |
| R-11 | Redistribution de la base Trivy, licences commerciales | Revue juridique écrite, avant la première vente |
| R-12 | Hors ligne sur un vrai site isolé, rotation des clés | AC-13 acquis, avant le premier client isolé |

## Décisions closes

| Date | Décision | Où |
|---|---|---|
| 2 janvier 2027 | Seconde personne **obligatoire seulement** pour un changement majeur, un nouveau programme d'installation ou une dérogation | ADR-037 |
| 2 janvier 2027 | Webhooks GitHub reportés après le MVP : l'hôte est relu, aucun port entrant | Backlog, AC-12 |

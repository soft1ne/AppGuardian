# ADR-039 — Frontière du MVP et niveaux d'autonomie

Statut : **accepté** (roadmap validée), avec les précisions du 2 janvier 2027.

| Niveau | AppGuardian… | Lot |
|---|---|---|
| L0 Observer | Inventorie, surveille, alerte | **M1** |
| L1 Recommander | Dit quoi faire, pourquoi, avec quelle certitude | **M1** |
| L2 Proposer | Prépare un correctif, le vérifie, ouvre une PR ou une MR après approbation | M2, M3 |
| L3 et plus | Fusionner, déployer, revenir en arrière sans humain | **Hors MVP** |

- Produire, vérifier, approuver et publier restent quatre opérations distinctes.
- Le plan de maintenance est un **calcul déterministe**, sans IA : mêmes preuves, même plan. Chaque priorité cite les règles qui l'ont produite.
- Une action porte un identifiant stable et une éligibilité à la correction (`eligible`, ou le motif contraire). M2 s'y rattachera. M1 ne contient ni bouton, ni route, ni droit de correction.
- « Inconnu » est une réponse. Il n'est jamais vert, et il figure dans le plan comme une action : apporter la preuve manquante.

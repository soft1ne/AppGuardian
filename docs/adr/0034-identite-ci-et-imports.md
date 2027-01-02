# ADR-034 — Identité de la CI et provenance des imports

Statut : **accepté** (roadmap validée) ; réalisé en M1.

## Jeton machine
- Préfixe `gci_`, 256 bits, seule l'empreinte est stockée. Limité à **une application**, à des droits (`sbom.write`, `deployment.write`) et à une durée (365 jours au plus). Révocable, audité, révoqué par toute restauration.
- Il ne lit rien, sauf l'état de ses propres imports. Il ne donne accès ni à l'API des utilisateurs, ni à celle des agents.
- Une politique RLS de plus, `machine_tokens_possession` : en lecture seule, elle ne montre que la ligne dont l'empreinte est présentée (même modèle que l'ADR-021).

## Import d'une SBOM
1. La CI envoie les octets, avec nom et digest de l'image, et le commit si elle le connaît.
2. Le serveur borne, mesure et range le fichier **sans l'interpréter**. Il crée un instantané `artifact` lié au digest.
3. Un agent relit le fichier dans un processus isolé, le convertit, puis lance Trivy dans gVisor, sans réseau.
4. Le serveur compare le sujet déclaré par la CI et celui inscrit dans le document. Un digest **contradictoire** rejette l'import. Un sujet absent est accepté et signalé : `subject_unverified`.

Un même fichier pour un même digest ne crée rien. Un autre fichier pour ce digest crée un nouvel instantané ; le plus récent sert à l'évaluation.

## Périmètre qualifié

La couverture dépend de la provenance, du format, de l'écosystème et de la conversion. Elle est `complete` seulement pour une combinaison **prouvée par un essai** ; tout le reste est `partial`, avec son motif. Le détail et les preuves sont dans [`docs/architecture/couverture-sbom.md`](../architecture/couverture-sbom.md).
Une perte de couverture ne ferme jamais un constat ni une exposition. Ses limites suivent le résultat jusqu'au plan de maintenance.

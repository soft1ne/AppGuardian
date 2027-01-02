# ADR-037 — États, révisions, approbations et exceptions

Statut : **accepté** pour M2. Les seuils par défaut restent à confirmer à la fin du lot.

```mermaid
stateDiagram-v2
  direction LR
  preparing --> verifying: correctif produit
  verifying --> verified: jugé conforme
  verified --> approved: une personne
  approved --> publishing
  publishing --> published: demande observée
  published --> merged: fusion observée
  merged --> deployed: version déclarée en production
  preparing --> blocked
  verifying --> blocked
  verified --> stale: la base a bougé
  approved --> stale
  publishing --> approved: rien n'a été écrit
```

- **Préparé, vérifié et déployé ne se confondent jamais.** « Vérifié » porte sur les fichiers et les vulnérabilités connues, **pas** sur le fonctionnement : tant que M3 n'existe pas, chaque écran, texte de MR et réponse d'API dit que le risque de régression n'est pas évalué.
- **Révision** : refaire une correction crée une nouvelle révision ; l'ancienne n'est jamais modifiée.
- **Version visée** : celle du plan. Si une vérification montre qu'elle apporte une faille connue, la révision suivante vise la version qui corrige aussi celle-là (cas réel : lodash 4.18.0, puis 4.18.1).
- **Le serveur juge**, à partir des faits de l'agent. Base périmée ou analyse incomplète : « non conclu », donc pas vérifié.
- **Approbation** : liée à une empreinte couvrant révision, dépôt, base, fichiers, contenu, verdict et politique. Un élément change, elle tombe (409). Durée limitée. Membre désactivé ou rôle perdu : elle ne vaut plus.
- **Seconde personne** : exigée si le changement est majeur, ajoute un script d'installation ou s'appuie sur une exception. Réglable : toujours, ou jamais pour les corrections. **Toujours** exigée pour une exception.
- **Exception** : une règle, un paquet, une version, un motif, une échéance de 30 jours au plus. Échue, elle ne compte plus.
- **Politique** : versionnée, jamais modifiée sur place. Chaque verdict cite sa version.
- **Arrêt d'urgence** : par organisation (écran) et par installation (commande). Il annule les publications en cours et interdit les nouvelles ; l'analyse continue.

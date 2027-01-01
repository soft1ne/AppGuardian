# ADR-031 — État « restaurée » et récupération d'un propriétaire

Statut : **accepté** (principe validé avec la phase 3).

## Problème
Une restauration ressuscite des comptes et des agents révoqués depuis la sauvegarde. Tout est donc fermé, mais il faut ensuite une façon sûre de rendre l'accès,
et la garantie qu'aucun agent ne travaille avant la fin du contrôle.

## Décision
- `after-restore.sql` place l'installation dans l'état `restored`. Toutes les routes des agents répondent alors `503 INSTALLATION_RESTORED`, enrôlement compris.
  Un agent réessaie plus tard sans perdre son identité. Une ligne d'état absente vaut « restaurée ».
- `guardian:recover-admin` rend l'accès à un propriétaire **existant** : commande interactive, confirmation de l'organisation, motif audité, nouveau mot de passe saisi
  deux fois et jamais passé en argument. Ses sessions et ses jetons d'enrôlement non utilisés sont fermés. Aucun compte ni droit n'est créé.
- `guardian:restore-complete` montre ce qui redeviendra actif, refuse s'il manque un propriétaire ou si une ancienne identité d'agent reste admise, puis rouvre après
  une confirmation exacte, auditée.

## Limites assumées
- La preuve exigée est l'accès à la machine hôte. Qui contrôle l'hôte contrôle déjà la base : une seconde validation serait illusoire. Le motif et l'audit servent à rendre des comptes.
- Aucune récupération par HTTP ni par e-mail : ce serait une nouvelle voie d'attaque.
- L'interface reste utilisable pendant le contrôle, pour annuler les missions à ne pas reprendre.

Preuves : `RestoreTest` ; `make restore-check` avec la vraie sauvegarde, le vrai script et les vraies commandes.

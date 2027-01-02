# D'AppGuardian à Pereniq

Pour une installation créée avant le 2 janvier 2027. Une installation neuve n'est pas concernée. Motifs et exceptions : ADR-045.

## Serveur

1. Faire une sauvegarde (`sauvegarde-restauration.md`).
2. Garder le nom de projet Docker, auquel sont attachées vos données. À écrire aussi dans les scripts de l'exploitant :

   ```bash
   export COMPOSE_PROJECT_NAME=guardian
   ```

3. Charger les nouvelles images, puis `make up`. Les commandes de ces guides s'écrivent alors `docker compose -p guardian …`.

Sans l'étape 2, `make up` s'arrête avec un message au lieu de créer une base vide. Un `docker compose up` lancé à la main n'a pas ce garde-fou.

Si vous utilisez l'envoi d'e-mails, renommez `GUARDIAN_MAIL_FROM` et `GUARDIAN_MAIL_NETWORK` en `PERENIQ_MAIL_FROM` et `PERENIQ_MAIL_NETWORK` ; un message l'exige sinon. Vos autres variables `GUARDIAN_*`, `deploy/secrets/` et vos scripts de sauvegarde continuent de fonctionner. Chaque personne se reconnecte une fois.

## Agents et publicateur, après le serveur

Le jeton de l'agent est dans un volume attaché au nom du projet. Le conserver :

```bash
docker compose -p guardian-agent -f deploy/compose.agent.yaml up -d
```

Pour le publicateur : `-p guardian-publisher -f deploy/compose.publisher.yaml`. Les fichiers `agent.yaml` et `publisher.yaml` restent valides.

## Hôte des scanners et du résolveur

Ces services sont installés à la main : les remplacer **avec** l'agent, qui monte désormais `/run/pereniq-sandbox` et `/run/pereniq-resolver`.

1. Arrêter et désactiver `guardian-sandbox`, `guardian-resolver` et `guardian-relay`.
2. Copier `/etc/guardian` en `/etc/pereniq`, puis y remplacer `/run/guardian-` par `/run/pereniq-` et `/var/lib/guardian-sandbox`, `/var/lib/guardian-resolver` par leurs équivalents `pereniq`. Les dossiers `/opt/guardian-*` et la base Trivy peuvent rester où ils sont.
3. Créer le compte `pereniq-relay`, compiler `pereniq-sandbox` et `pereniq-relay`, installer les trois services `pereniq-*` (`agent.md`, `corrections.md`).
4. Vérifier avec `pereniq-sandbox check` et `pereniq-sandbox resolve-check`, puis démarrer.

Tant que ce n'est pas fait, les analyses échouent avec un motif ; rien n'est déclaré sain.

## Chez l'hôte Git

- Règles ou workflows qui citent `appguardian/*` : ajouter `pereniq/*`, et garder l'ancien jusqu'à la fermeture des demandes en cours.
- Nom d'une GitHub App : libre, sans effet sur ses droits ni sur ses identifiants.

## À faire par le propriétaire du produit

| Action | Effet et précaution |
|---|---|
| Vérifier que « Pereniq » est libre : marque, domaines, organisations GitHub, npm et Docker Hub | **À faire avant toute communication publique.** Rien n'a été vérifié ici |
| Renommer le dépôt GitHub en `Pereniq` (*Settings*, *General*) | GitHub redirige les anciennes adresses. Ne jamais recréer un dépôt `AppGuardian` : il casserait la redirection |
| Mettre à jour l'accès de l'environnement de développement au dépôt | Il est nommé par son adresse |
| Nommer les deux GitHub Apps « Pereniq lecture » et « Pereniq publication » | Elles ne sont pas encore créées : réserve R-1 |
| Valider ou remplacer l'icône provisoire, un P blanc sur fond bleu-vert | `frontend/public/favicon.svg` |
| Conditions d'utilisation, mentions légales, futures licences | Nom commercial à fixer avec la revue juridique (R-11) |

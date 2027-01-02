# Tenir les connaissances à jour et brancher la CI

## Bundles de connaissances

Un bundle signé contient la base Trivy et le catalogue des fins de support. Le même fichier sert à l'hôte des scanners et au serveur. Aucune connexion Internet n'est utilisée à l'installation.

**Préparer**, sur un poste connecté :

1. Créer une clé. La clé privée reste sur ce poste ; `keys.json` est à copier, par un autre canal, sur chaque hôte.

   ```bash
   guardian-bundle keygen --key-id exploitation-2027 --private cle-privee > keys.json
   ```

2. Convertir les pages `products` d'endoflife.date.

   ```bash
   guardian-bundle catalogue --from endoflife.date/products --updated 2027-01-02 --out catalogue.json
   ```

3. Construire, avec un numéro plus grand que le précédent.

   ```bash
   guardian-bundle build --key-id exploitation-2027 --private cle-privee --sequence 2 --catalogue catalogue.json --trivy-db trivy/db --out bundle.tar
   ```

**Installer** sur l'hôte des scanners. Le lanceur n'a pas à être arrêté.

```bash
guardian-sandbox install-bundle --config /etc/guardian/sandbox.yaml --keys /etc/guardian/keys.json --archive bundle.tar
```

**Installer** sur le serveur, avec le service de migration, seul à en avoir le droit.

```bash
docker compose -p guardian -f deploy/compose.yaml run --rm -v "$PWD/bundle.tar:/bundle.tar:ro" -v "$PWD/keys.json:/keys.json:ro" migrate php artisan guardian:bundle:import /bundle.tar --keys=/keys.json
```

Un bundle modifié, expiré, signé par une clé inconnue ou plus ancien que le précédent est refusé. L'ancien reste en service.

| Situation | Effet |
|---|---|
| Base Trivy de plus de 7 jours | Les résultats restent visibles, mais aucun constat n'est clos |
| Hôte mis à jour, serveur oublié | Les failles sont réévaluées, les fins de support vieillissent |
| Aucun agent en ligne | La page Alertes annonce la surveillance interrompue |

La redistribution de la base Trivy à des tiers attend une revue juridique (`docs/licences.md`) : chaque exploitant construit son bundle.

## Surveillance

Chaque nouvelle base entraîne la réévaluation des inventaires connus, sans lire les dépôts. Le code est relu toutes les 24 h (`GUARDIAN_SCAN_INTERVAL_HOURS`). Un pool créé avant M1 doit y être autorisé : page Alertes, bouton « Autoriser ». Ajouter aussi `sbom.rescan` à `allowed_job_types` dans `agent.yaml`.

## Alertes par e-mail

Facultatif. Le planificateur n'atteint que le relais, sur un réseau Docker dédié.

1. Créer le réseau et y attacher le relais SMTP.

   ```bash
   docker network create --internal guardian-mail
   ```

2. Écrire l'adresse du relais dans `deploy/secrets/mail_dsn` (`smtp://utilisateur:motdepasse@relais:587`), lisible par l'utilisateur du conteneur.
3. Démarrer avec le second fichier Compose.

   ```bash
   GUARDIAN_MAIL_NETWORK=guardian-mail GUARDIAN_MAIL_FROM=appguardian@exemple.fr docker compose -p guardian -f deploy/compose.yaml -f deploy/compose.mail.yaml up -d
   ```

Chaque personne active ensuite l'e-mail pour elle-même, page Alertes. Le message ne contient ni chemin de fichier, ni preuve.

## CI : inventaire d'image et mises en ligne

La page « Accès CI » crée un jeton limité à une application et affiche les commandes à copier. Ranger le jeton dans les variables masquées de la CI.

- Utiliser Syft **1.58.0** en CycloneDX **1.6** : c'est la combinaison qualifiée (`docs/architecture/couverture-sbom.md`). Une autre est acceptée, mais sa couverture est partielle.
- Produire l'inventaire depuis l'image **publiée**, désignée par son digest.
- Annoncer un déploiement dit « la CI l'affirme », pas « nous l'avons vu » : AppGuardian n'observe pas la production.

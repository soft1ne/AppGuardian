# Sauvegarder et restaurer le serveur

État : méthode répétée automatiquement par `make restore-check` sur des données SYNTHETIC. L'ordonnancement, la rétention et l'alerte
« sauvegarde manquante » appartiennent à la phase 7 : **l'exploitant doit les fournir d'ici là**.

Objectifs du dossier : perte maximale 24 h (RPO), remise en service en 4 h (RTO). Le RTO n'est pas mesuré sur un volume réaliste.

## Quoi sauvegarder

| Élément | Sauvegarde | Raison |
|---|---|---|
| PostgreSQL | Oui, chiffrée | Source de vérité : comptes, missions, audit, outbox |
| Volume des artefacts | Oui, chiffrée, **après** la base | Un artefact publié dans la base a toujours déjà son fichier. L'inverse laisse au pire un fichier orphelin |
| `deploy/secrets/app_key` | Oui, **dans un coffre séparé** | Nécessaire pour relire les données chiffrées par l'application |
| Mots de passe PostgreSQL | Inutile | L'installation neuve crée les siens |
| Clé privée de sauvegarde | Coffre hors du serveur | Le serveur ne possède que la clé publique : compromis, il ne peut pas lire les anciennes sauvegardes |
| Valkey | Non | Aucun état durable ; l'outbox rejoue les effets |
| Agents | Non | Ils se réenregistrent |

Une sauvegarde contient les empreintes de mots de passe et l'audit de toutes les organisations. La traiter comme la base elle-même.
La copier hors du serveur, sur un support que le serveur ne peut ni modifier ni effacer.

## Préparer la clé (une fois, hors du serveur)

```bash
openssl req -x509 -newkey rsa:3072 -days 3650 -subj "/CN=AppGuardian sauvegarde" -keyout sauvegarde-prive.pem -out sauvegarde-public.pem
```

Copier seulement `sauvegarde-public.pem` sur le serveur.

## Sauvegarder (chaque jour, sans arrêt de service)

`pipefail` est indispensable : sans lui, un `pg_dump` interrompu produirait un fichier chiffré valide mais tronqué.

```bash
set -o pipefail; docker compose -p guardian exec -T db pg_dump -Fc -U guardian_bootstrap guardian | openssl cms -encrypt -binary -stream -aes-256-gcm -outform DER -recip sauvegarde-public.pem -out base.cms
```

```bash
set -o pipefail; docker compose -p guardian exec -T api tar -c -C /var/lib/guardian/artifacts . | openssl cms -encrypt -binary -stream -aes-256-gcm -outform DER -recip sauvegarde-public.pem -out artefacts.cms
```

Le dump utilise `guardian_bootstrap` : la RLS forcée s'applique aussi au propriétaire des tables, qui ne verrait aucune ligne.

## Restaurer (installation neuve, accès réseau fermé)

1. Installer les **mêmes versions d'images**. Créer les secrets avec `deploy/scripts/init-secrets.sh`, puis remplacer `app_key` par la clé du coffre.
2. Démarrer seulement la base et Valkey :

   ```bash
   docker compose -p guardian up -d --wait db redis
   ```

3. Déchiffrer **entièrement** dans un fichier et vérifier le code de sortie avant d'utiliser le résultat :

   ```bash
   openssl cms -decrypt -binary -inform DER -in base.cms -inkey sauvegarde-prive.pem -out base.dump
   ```

4. Restaurer la base en une transaction :

   ```bash
   docker compose -p guardian exec -T db pg_restore --exit-on-error --single-transaction -U guardian_bootstrap -d guardian < base.dump
   ```

5. **Neutraliser les accès ressuscités, avant de démarrer l'API :**

   ```bash
   docker compose -p guardian exec -T db psql -U guardian_bootstrap -d guardian < deploy/scripts/after-restore.sql
   ```

6. Déchiffrer `artefacts.cms` de la même façon, puis :

   ```bash
   docker compose -p guardian run --rm -T --no-deps api tar -x -C /var/lib/guardian/artifacts < artefacts.tar
   ```

7. Supprimer les fichiers déchiffrés et démarrer le reste (`make up`).
8. L'étape 5 a fermé tous les comptes et refuse tous les agents. Rendre d'abord l'accès à **un propriétaire par organisation** :

   ```bash
   docker compose -p guardian exec api php artisan guardian:recover-admin proprietaire@exemple
   ```

   La commande demande l'identifiant de l'organisation, un motif conservé dans l'audit et un nouveau mot de passe. Elle refuse tout compte
   qui n'est pas déjà propriétaire. Sert aussi, hors restauration, si le seul propriétaire a perdu son mot de passe.
9. Rouvrir les autres comptes légitimes, un par un. Comparer les rôles affichés avec la situation actuelle, et rabaisser ceux qui avaient été
   réduits depuis (`guardian:set-member`). Laisser fermé tout compte dont la légitimité est incertaine.

   ```bash
   docker compose -p guardian exec api php artisan guardian:disable-user personne@exemple --undo --new-password
   ```

10. Vérifier la connexion, l'isolation et les missions en attente (annuler celles qui ne doivent pas reprendre), puis rouvrir aux agents :

    ```bash
    docker compose -p guardian exec api php artisan guardian:restore-complete
    ```

    Refusé tant qu'une organisation n'a pas de propriétaire actif ou qu'une ancienne identité d'agent reste admise.
11. Rouvrir le réseau et réenregistrer chaque agent.

Adapter `-p guardian` et les fichiers `-f` à votre installation.

## Pourquoi l'étape 5 est obligatoire

Une restauration ramène ce qui a été révoqué depuis la sauvegarde. La répétition le démontre : un agent volé puis révoqué redevient
valide. De même, un compte fermé après un départ se rouvre avec son ancien mot de passe. Le script ferme tous les comptes et toutes
les sessions, invalide tous les jetons machine, place l'installation dans l'état « restaurée » et recalcule le stockage utilisé. Les missions en cours reviennent à la file.
Une annulation demandée après la sauvegarde est perdue : vérifier les missions en attente avant de rouvrir.

Pour un simple exercice, utiliser une instance isolée, sans sortie réseau, afin qu'aucune notification réelle ne parte.

## Couverture

`make restore-check` vérifie : contenu de toutes les tables, propriétaires, droits, politiques RLS, triggers et fonctions ; artefacts et
empreintes ; refus d'une mauvaise clé ou d'un fichier modifié ; neutralisation ; refus des agents avant la fin du contrôle ; récupération du propriétaire et refus pour un autre rôle ; isolation ; reprise d'une mission en cours.

Non couvert : volume réaliste, saut de version majeure de PostgreSQL, restauration à un instant donné (WAL/PITR, P1).

# Installer le serveur (hôte unique)

Installation créée sous le nom AppGuardian : lire d'abord `changement-de-nom.md`.

Prérequis : Docker avec Compose, un reverse proxy TLS devant le serveur, un nom DNS interne.

1. Construire ou charger les images : `make build`. Sur un site isolé, les transférer avec `docker save` / `docker load`, images de base comprises (`versions.lock`).
2. Démarrer : `PERENIQ_URL=https://pereniq.exemple make up`. Les secrets manquants sont créés dans `deploy/secrets/` ; aucun mot de passe par défaut n'existe.
3. Créer le premier compte (possible une seule fois) :

   ```bash
   docker compose -p pereniq exec api php artisan pereniq:bootstrap-admin
   ```

4. Ajouter un membre :

   ```bash
   docker compose -p pereniq exec api php artisan pereniq:set-member <organisation> <email> <rôle>
   ```

## TLS

Le serveur écoute en HTTP sur `127.0.0.1:8080` seulement (`PERENIQ_BIND`). Le reverse proxy doit :
- terminer TLS 1.2 ou plus, et vérifier le certificat client sur `/api/v1/agents/` si mTLS est exigé ;
- accepter des réponses de 60 s (attente longue des agents) et des corps de 21 Mio sur les artefacts et sur `/api/v1/ci/sboms` ;
- remplacer `X-Forwarded-For` par l'adresse réelle du client, sans recopier la valeur reçue.

**Déclarer ce proxy est nécessaire.** Sinon tous les clients partagent une seule adresse, et 30 connexions ratées par minute suffisent à
bloquer tout le monde. Créer un fichier puis indiquer son chemin absolu dans `PERENIQ_TRUSTED_PROXY_CONF` :

```nginx
set_real_ip_from 172.18.0.1; # adresse du proxy vue par le conteneur web ; jamais une plage large
real_ip_header X-Forwarded-For;
```

Les cookies portent `Secure` : la connexion ne fonctionne pas en HTTP hors démonstration.

## Exploiter

| Sujet | À savoir |
|---|---|
| Santé | `docker compose -p pereniq ps`. L'API est « degraded » sans Redis ; le protocole agent continue |
| Planificateur | S'il est arrêté, aucun bail perdu n'est repris. Sa sonde échoue après 45 s sans balayage |
| Mise à jour | Nouvelles images puis `make up` : le service `migrate` s'exécute avant l'API |
| Secrets | Sauvegarder `deploy/secrets/` séparément de la base. `init-secrets.sh` n'écrase jamais |
| Changer un mot de passe PostgreSQL | Remplacer le fichier, rejouer `/docker-entrypoint-initdb.d/10-roles.sh` dans `db`, recréer les services |
| Sauvegarde | `sauvegarde-restauration.md`. À ordonnancer vous-même jusqu'à la phase 7 |
| Départ d'un utilisateur | `pereniq:disable-user <email>` : ferme ses sessions et révoque ses jetons d'enrôlement. `--undo --new-password` réactive le compte avec un nouveau mot de passe |
| Quota de stockage | 5 Gio par organisation. `pereniq:storage-quota <organisation>` l'affiche, `pereniq:storage-quota <organisation> <Mio>` le change. Au-delà, l'analyse échoue avec `STORAGE_QUOTA_EXCEEDED` |
| Conservation | Inventaires 30 jours, SBOM et preuves 365 jours. `pereniq:retention <organisation>` affiche, `--reports=` (7 à 365) et `--evidence=` (90 à 3650) changent, y compris pour les preuves existantes. La SBOM courante de chaque dépôt est toujours gardée |
| Connaissances, alertes, CI | Voir `maintenance.md` |
| Nombre d'agents | 16 attentes longues par organisation, 40 au total (`PERENIQ_POLLS_PER_ORGANIZATION`, `PERENIQ_POLLS_TOTAL`). Au-delà, les agents interrogent toutes les 5 à 7 s. Rester nettement sous `PERENIQ_HTTP_MAX_THREADS` (64) |
| Pooler PostgreSQL | Mode « transaction » incompatible : les attentes utilisent des verrous de session |

# Installer un agent

L'agent ouvre toutes les connexions ; aucun port entrant n'est nécessaire. Sa configuration locale prime sur les demandes du serveur.

1. Copier `deploy/agent.example.yaml` en `deploy/agent.yaml` et restreindre les listes autorisées. Placer l'AC du serveur dans `deploy/ca.pem`.
2. Dans l'interface, page Agents, choisir « Enregistrer un agent ». Le jeton sert une fois et expire en 10 minutes.
3. Enregistrer l'agent ; le jeton se colle sur l'entrée standard, jamais en argument :

   ```bash
   docker compose -f deploy/compose.agent.yaml run --rm -T agent enroll --config /etc/guardian/agent.yaml
   ```

4. Démarrer :

   ```bash
   docker compose -f deploy/compose.agent.yaml up -d
   ```

Vérifier une configuration ou une mission sans contacter le serveur : `guardian-cli check-config`, `guardian-cli check-job`.

| Situation | Action |
|---|---|
| Code de sortie 77 | Identité révoquée ou expirée. Révoquer l'ancien agent, supprimer le fichier de jeton, réenregistrer |
| Agent arrêté plus de 30 jours | Son jeton a expiré : réenregistrer |
| Jeton compromis | Révoquer dans l'interface : effet immédiat, les missions sont reprises par un autre agent |
| Limites locales | L'agent applique le minimum entre ses limites et celles de la mission |
| Coupure réseau | L'agent abandonne avant l'expiration du bail. Rien à faire |
| « aucun type de mission exécutable » | `sandbox.socket` absent, ou type de mission non autorisé localement |
| `TARGET_FORBIDDEN` | Dépôt ou hôte hors de la configuration locale. Un projet déplacé dans GitLab change de nom |
| `STORAGE_QUOTA_EXCEEDED` | Quota de l'organisation atteint : voir `installation.md` |
| `TRANSIENT_STORAGE` répété | Lanceur de scanners arrêté ou espace local plein |
| `KNOWLEDGE_MISSING`, `knowledge_stale` | Base Trivy absente ou trop ancienne : la mettre à jour dans la zone |

## Analyser des dépôts

L'analyse demande un hôte Linux dédié à la zone, avec gVisor. L'agent reste un conteneur sans privilège ; le lanceur est un service de l'hôte.

1. Installer `runsc`, à la version de `versions.lock`, dans `/usr/local/bin`.
2. Extraire les scanners épinglés, puis les copier si l'hôte est isolé :

   ```bash
   deploy/scripts/export-scanners.sh /opt/guardian-scanners
   ```

3. Installer la base Trivy dans `/var/lib/guardian-trivy/db` avec un bundle signé (`maintenance.md`), ou y copier `trivy.db` et `metadata.json`.
4. Compiler le lanceur, puis installer `deploy/sandbox/sandbox.example.yaml` et `deploy/sandbox/guardian-sandbox.service` :

   ```bash
   cd agent && CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/guardian-sandbox ./cmd/guardian-sandbox
   ```

5. Vérifier outils et confinement. Une erreur ici ne se contourne pas :

   ```bash
   guardian-sandbox check --config /etc/guardian/sandbox.yaml
   ```

6. Dans l'interface, page Connexions, déclarer l'adresse de GitLab ou de GitHub (`github.md`). Copier le bloc affiché dans `agent.yaml`, y lister les dépôts autorisés, puis ajouter `sandbox.socket`, et `ca_file` si l'hôte utilise une AC privée. L'interface ne demande jamais le jeton.
7. Monter le socket et les jetons dans le conteneur (voir `deploy/compose.agent-scan.yaml`), puis redémarrer l'agent.
8. Choisir « Vérifier » : l'agent contrôle l'accès, les droits et l'expiration du jeton, puis publie la liste des dépôts autorisés, 200 au plus, y compris ceux d'un motif `groupe/**`.
9. Sur la page d'une application, rattacher un dépôt et lancer l'analyse.

Le jeton GitLab doit être en lecture seule : `read_api` et `read_repository`. Utiliser de préférence un jeton de projet : c'est sa portée, plus que ses droits, qui limite l'accès (sur GitLab 19.6.4, `read_api` seul lit aussi le code). Le fichier doit être lisible par l'utilisateur 10001.

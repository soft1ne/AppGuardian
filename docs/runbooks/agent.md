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
| « aucun type de mission exécutable » | Normal avec l'agent de production jusqu'à la phase 3 |

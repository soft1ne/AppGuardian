# Préparer et publier des corrections

Trois services en plus de l'agent : le **relais** joint les registres de paquets ; le **résolveur** exécute npm et Composer sous gVisor, sans script, sans réseau autre que le relais et sans le code du client ; le **publicateur** écrit dans Git. Les deux premiers suffisent pour obtenir un correctif à télécharger.

## Préparer et vérifier

Sur l'hôte de l'agent, où le lanceur de scanners fonctionne déjà (`agent.md`) :

1. Compiler et installer les programmes, créer le compte du relais :

   ```bash
   cd agent && CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/ ./cmd/guardian-relay ./cmd/guardian-sandbox
   ```

   ```bash
   useradd --system --no-create-home --shell /usr/sbin/nologin guardian-relay
   ```

2. Extraire npm et Composer, épinglés par `versions.lock`. Pour un hôte isolé, extraire ailleurs et copier avec `tar` (droits et propriétaire `root` conservés) :

   ```bash
   deploy/scripts/export-runtimes.sh /opt/guardian-runtimes
   ```

3. Copier `relay.example.yaml` et `resolver.example.yaml` (dossier `deploy/sandbox/`) dans `/etc/guardian/`, puis les deux services. Démarrer le relais, et vérifier le confinement. Une erreur ici ne se contourne pas :

   ```bash
   guardian-sandbox resolve-check --config /etc/guardian/resolver.yaml
   ```

4. Dans `agent.yaml` : ajouter `remediation.resolve`, `remediation.verify` et `change.observe` à `allowed_job_types`, et `resolver.socket`. Ajouter les mêmes types au pool dans l'interface. Redémarrer l'agent avec `compose.agent-fix.yaml`.

### Zone isolée d'Internet

Le relais s'adresse à des miroirs internes (`npm.url`, `composer.url`). Les mêmes adresses vont dans `registries` de `agent.yaml` : un verrou qui cite une autre origine est refusé. Le miroir doit contenir la version visée et sa date de publication ; sinon la correction s'arrête avec « version absente » ou « date inconnue ». Rien n'est cherché ailleurs.

## Publier

1. Créer l'accès : `docs/exploitation/github-app.md`. GitLab : jeton **de projet**, rôle Developer, droits `read_api` et `write_repository`, branche par défaut protégée.
2. Créer un pool qui n'autorise **que** `change.publish` ; l'interface refuse tout mélange.
3. Copier `deploy/publisher.example.yaml` en `deploy/publisher.yaml`, y nommer les dépôts un par un. De préférence sur une autre machine que l'agent.
4. Enregistrer le publicateur dans ce pool, puis le démarrer :

   ```bash
   docker compose -f deploy/compose.publisher.yaml run --rm -T publisher enroll --config /etc/guardian/publisher.yaml
   ```

   ```bash
   docker compose -f deploy/compose.publisher.yaml up -d
   ```

5. Dans l'application, rubrique Corrections, autoriser la publication du dépôt et déclarer ce que provoque l'ouverture d'une demande. « Je ne sais pas » interdit la publication.

## Arrêt d'urgence

Dans l'interface, pour une organisation. Pour toute l'installation :

```bash
docker compose -f deploy/compose.yaml exec api php artisan guardian:remediations stop --reason="motif"
```

```bash
docker compose -f deploy/compose.yaml exec api php artisan guardian:remediations resume
```

Les missions en attente sont annulées, celles en cours s'arrêtent avant leur prochaine écriture, et rien de nouveau ne part. L'analyse continue. Une demande déjà ouverte le reste : la fermer chez l'hôte Git. Pour couper sans le serveur, arrêter le publicateur ou révoquer son jeton.

## Comprendre un arrêt

| Motif | Signification et suite |
|---|---|
| `version_too_recent` | Publiée depuis moins de 7 jours. Attendre, ou demander une dérogation à une seconde personne |
| `version_absent`, `version_date_unknown` | Le registre ou le miroir n'a pas la version, ou pas sa date |
| `registry_unavailable` | Registre injoignable : voir le journal du relais |
| `analysis_unknown` | Base de vulnérabilités périmée, ou analyse incomplète : sans preuve, pas de verdict |
| `introduced_failed` | La version visée apporte une autre faille. Refaire la correction : la version qui corrige aussi celle-là est visée, si elle est connue |
| `blocked_by_parent` | Un autre paquet impose l'ancienne version : le mettre à jour d'abord |
| `install_scripts_failed` | Un paquet ajouté exécuterait un script : dérogation requise |
| `base_changed` | La branche a avancé. L'analyse est relancée ; refaire ensuite la correction |
| `branch_conflict` | Une branche du même nom existe avec un autre contenu. Elle n'est jamais écrasée |
| Publication « à confirmer » | Issue inconnue : l'agent relit l'hôte Git toutes les 15 minutes (`GUARDIAN_OBSERVE_MINUTES`) |
| `target_forbidden`, `local_policy_denied` | Dépôt, branche ou protection refusés par `publisher.yaml`. Rien n'a été écrit |
| `RESOLVER_MISSING` | Aucun agent en service n'a le résolveur, le lanceur et cette connexion |
| `CORRECTIONS_NOT_ALLOWED` | Le pool n'autorise pas les corrections : page Agents, « Autoriser les corrections » |

« Vérifiée » porte sur les dépendances. Le fonctionnement de l'application n'est pas testé : le risque de régression n'est pas évalué.

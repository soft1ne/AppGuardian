# ADR-027 — Traitements isolés et résultats par artefacts

Statut : **accepté**. Lève la limite mémoire signalée dans l'ADR-025 ; remplace `scan-result.v1` pour `repository.scan`.

## L'agent ne lit plus aucune donnée de dépôt
Deux processus jetables, issus du même binaire, encadrent le lanceur :

| Processus | Lit | Détient |
|---|---|---|
| `fetch` | Pack Git, API GitLab | Le jeton Git |
| `normalize` | Rapports des outils | Rien |

Limites posées par le processus lui-même avant toute lecture : mémoire (768 Mio par défaut), temps processeur, taille de fichier, descripteurs. Il est désigné
au noyau comme première victime d'un manque de mémoire, et disparaît avec l'agent. Un dépassement devient `LIMIT_EXCEEDED`, sans nouvel essai.
Sans mémoire, le moteur de Go 1.27 plante parfois (`SIGSEGV`) au lieu d'annoncer le manque : ce cas est reconnu et classé de la même façon.
Les missions voisines continuent : prouvé avec un contenu de 400 Mio très compressé et une arborescence de 30^10 chemins.

Ces processus gardent l'UID et le réseau du conteneur de l'agent. Ils bornent les ressources ; l'isolation d'un code hostile reste le rôle de gVisor.

## Résultats
- Composants et constats voyagent dans l'artefact `inventory.ndjson`, une ligne par élément ; le résultat (`scan-result.v2`) n'en donne que les comptes, la couverture et les identifiants.
- Limites : 20 Mio par artefact, 100 000 composants, 100 000 constats. Au-delà, l'analyse échoue : rien n'est tronqué.
- Envoi en flux depuis le disque, avec taille et SHA-256, sous le bail. Le serveur recalcule l'empreinte.
- L'agent ne déclare plus d'état global : seul le serveur le calcule.

## Ce que les outils recopient
Syft et Trivy recopient les adresses de téléchargement des verrous, parfois avec leurs identifiants. Le SBOM est donc **reconstruit** à partir de champs connus ;
qualificatifs de purl abandonnés, identifiants d'URL et formats de jetons remplacés, cas signalé (`sensitive_value_redacted`). Une liste de motifs n'est pas exhaustive.

## Un verrou illisible n'est pas un verrou sain
Trivy et Syft ignorent sans erreur un fichier de verrouillage invalide. Un dépôt aurait pu cacher ainsi ses vulnérabilités derrière un état complet. Chaque verrou doit
désormais apparaître dans le rapport de l'outil ; sinon la couverture est partielle (`lockfile_not_analysed`). Un verrou sans aucune dépendance est aussi concerné.

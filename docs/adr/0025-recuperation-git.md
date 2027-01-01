# ADR-025 — Récupération des dépôts GitLab

Statut : **accepté pour le mécanisme** ; la liste locale de dépôts a été validée avec le rapport de revue.

## Décision
- L'agent parle le protocole Git en HTTPS avec go-git (Go pur). Le binaire `git` n'est ni installé ni appelé.
- Un seul commit est demandé, par son identifiant. Les objets sont lus directement depuis le pack : **il n'y a jamais de copie de travail**, donc ni hook, ni filtre, ni sous-module, ni LFS.
- Liens symboliques, sous-modules, contenus LFS et noms anormaux ne sont pas transmis. Chaque cas est signalé et, sauf pour les liens, rend la couverture partielle.

## Pourquoi pas l'archive de l'API GitLab
Plus simple, mais `export-ignore` dans `.gitattributes` y retire des fichiers : un dépôt pourrait masquer ses dépendances ou ses secrets et paraître sain.

## Liste locale de dépôts
`connections.<nom>.projects` accepte `groupe/projet`, `groupe/**` ou un identifiant numérique. `**` seul est refusé, et une liste vide interdit tout.
Le contrôle a lieu deux fois : sur la demande, puis sur **le nom rendu par GitLab**, avant toute lecture. Un projet déplacé hors de la liste est donc refusé.

## Réseau et identifiants
Un seul hôte, celui de la connexion locale ; redirections refusées ; proxy de l'environnement ignoré ; AC propre possible. Le jeton est lu dans un fichier
local à chaque mission. Il n'apparaît ni dans une URL, ni dans un journal, ni chez le lanceur.

## Limites
- Dépôts au format SHA-256 non pris en charge.
- **Un pack très compressé peut épuiser la mémoire de l'agent.** Le plafond porte sur les octets reçus et sur le contenu transmis, pas sur la décompression. La mémoire du conteneur borne l'effet, mais les autres missions de l'agent seraient interrompues. À traiter avant le pilote par un processus de récupération séparé.
- Écosystèmes sans verrou (`package.json` seul, `pom.xml`, `requirements.txt`…) : déclarés non couverts, jamais sains.

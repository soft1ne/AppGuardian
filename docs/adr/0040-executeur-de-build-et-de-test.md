# ADR-040 — Exécuteur de build et de test géré

Statut : **principes acceptés** le 2 janvier 2027 : séparation du moteur, des scanners, du plan de contrôle et des composants à droits Git. **Aucun code avant le lancement de M3.**

Réserves, qui font partie de la décision :
- Aucune mise en commun de charges non fiables de plusieurs clients SaaS sans qualification indépendante.
- Le résolveur de M2 (ADR-035) n'est pas ce moteur : il n'exécute aucun code client.
- Le code client n'est jamais exécuté hors des environnements explicitement dédiés et autorisés. En M2, il n'en existe aucun.

## Ce qui est déjà décidé
gVisor est le moteur initial du développement et des prototypes. L'exception à l'invariant 6 est admise **dans son principe**, pour le seul environnement de build et de test.
Ce qui n'est **pas** autorisé : mettre en commun l'exécution de code non fiable de plusieurs clients. Une revue d'isolation indépendante est nécessaire avant tout pilote SaaS.

## Frontières de confiance

| Zone | Contient | N'a jamais |
|---|---|---|
| Plan de contrôle | Données, politiques, verdicts | Code client exécuté |
| Agents d'analyse et lanceur de scanners | Dépôts lus, bases | Code client exécuté |
| **Exécuteur**, machine séparée | Code client, en sandbox | Base de données, jeton Git, jeton d'agent visible du code |
| Publicateur (M2) | Jeton d'écriture Git | Code client, résultats interprétés |

Le résultat d'un exécuteur est une **entrée hostile** : schéma strict, taille bornée, verdict calculé par le serveur.

## Règles proposées

| Sujet | Règle |
|---|---|
| Mission | Type fermé `application.validate` : commit, verrous, profil, parcours, limites. Aucun champ commande, image, chemin ou URL |
| Machine | Dédiée à l'exécution, sans rôle cloud ni accès aux métadonnées ; en SaaS, jamais partagée entre organisations avant la revue |
| Construction | Sandbox neuve ; réseau limité à un relais de registres en lecture ; scripts d'installation désactivés |
| Exécution et tests | Deux autres sandboxes, sans réseau externe. L'application ne voit ni les parcours, ni le résultat |
| Identité du code | Utilisateur sans privilège, racine en lecture seule, aucune capacité, aucun socket de l'hôte |
| Secrets | Aucun secret client au MVP. Valeurs factices créées pour la tentative et détruites avec elle |
| Quotas | Processeur, mémoire, disque, processus, durée, sortie : par tentative. Nombre simultané et durée mensuelle : par organisation |
| Destruction | Toujours, y compris après un échec. Un balayage au démarrage supprime les restes ; s'il échoue, l'exécuteur refuse toute mission |
| Panne ou bail perdu | L'échéance locale coupe les sandboxes **avant** la fin du bail. La génération suivante part de zéro. Un résultat tardif est refusé par le serveur |
| Moteur | Interface `SandboxEngine` : préparer, exécuter, collecter, détruire, prouver l'isolation. gVisor d'abord ; microVM ensuite sans toucher au métier |
| Démarrage | Une sonde vérifie noyau, réseau, système de fichiers et limites. Une seule anomalie interdit le service |

## Preuves exigées avant acceptation
1. Témoins positifs et négatifs : évasion de fichiers, réseau, métadonnées, processus résiduels, saturation disque, mémoire et processus.
2. Arrêt brutal à chaque étape, puis nettoyage constaté.
3. Bail perdu pendant la construction et pendant les tests.
4. Trois applications représentatives, dont une Laravel, avec durées et coûts **mesurés**. Les chiffres actuels sont des hypothèses.
5. Avant tout SaaS : revue indépendante.

## Reste à décider avant M3
Les preuves ci-dessus, puis la levée effective pour le seul exécuteur de build et de test.

# ADR-024 — Lanceur de scanners

Statut : **accepté** (principe validé le 1er janvier 2027 avec le rapport de revue). Complète l'ADR-013.

## Décision
`guardian-sandbox` est un service de l'hôte, distinct de l'agent. Il exécute Syft, Trivy et Gitleaks sous gVisor.

| Choix | Raison |
|---|---|
| Il appelle `runsc` directement | Aucun socket Docker, ni chez l'agent ni chez le lanceur (invariant 6) |
| L'agent envoie un flux tar sur un socket Unix et choisit un profil | Ni commande, ni option, ni image, ni chemin dans la demande |
| Aucun dossier partagé entre agent et lanceur | Un agent compromis pourrait y échanger un dossier contre un lien juste avant le montage |
| Rapports lus sur la sortie standard | Aucun montage inscriptible depuis la sandbox |
| Un rootfs par outil, réduit à son binaire statique | Ni shell, ni bibliothèque, ni fichier d'image |
| Empreintes SHA-256 compilées dans le lanceur | Un outil remplacé sur le disque empêche le démarrage |
| UID du pair vérifié par le noyau | Seul l'utilisateur de l'agent est servi |
| Sonde exécutée à chaque démarrage | Réseau, écriture, montage, capacité ou variable inattendus : refus de démarrer. Aucun mode de repli |

Le lanceur est root et constitue donc la cible la plus sensible de la zone. Il n'a ni jeton, ni secret, ni réseau, et refuse liens,
traversées, doublons et dépassements. L'archive est lue par du code Go sans dépendance tierce.

## Un dépôt ne règle pas sa propre analyse
`.gitleaks.toml`, `.gitleaksignore`, `.trivyignore`, `trivy.yaml` et `.syft.yaml` à la racine sont retirés et signalés. Les commentaires `gitleaks:allow` sont ignorés.
Les exceptions relèveront des politiques (phase 6), avec motif et échéance.

## Base de vulnérabilités
Jusqu'aux bundles signés (phase 5), l'exploitant installe la base lui-même. `knowledge_bundle_id: installed` accepte celle de la zone ; son
identifiant réel, tiré de sa date, figure dans le résultat. Une autre valeur doit correspondre exactement, sinon Trivy est en erreur `KNOWLEDGE_MISSING`.
Au-delà de `max_db_age`, la couverture est partielle.

## Limites
- Les règles de Gitleaks excluent certains fichiers (`package-lock.json`, `go.sum`, images, binaires). L'interface l'affiche à côté de l'état de l'outil. L'historique Git n'est pas examiné.
- arm64 : empreintes épinglées, exécution non testée.
- gVisor est un point de confiance. Il se met à jour hors du produit ; son empreinte n'est pas vérifiée par le lanceur.
- Un SaaS public exige toujours une revue de sécurité indépendante.

Preuves : `make test-sandbox`.

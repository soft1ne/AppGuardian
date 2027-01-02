# ADR-035 — Résolveur de dépendances isolé

Statut : **accepté dans son principe** le 2 janvier 2027 (lancement de M2), réalisé en M2.

## Le résolveur n'est pas l'exécuteur de l'ADR-040

| | Résolveur (M2) | Exécuteur de build et de test (M3) |
|---|---|---|
| Entrée | Un manifeste et son verrou, rien d'autre du dépôt | Tout le dépôt |
| Exécute du code client | **Non, et ce n'est jamais voulu** : scripts et greffons désactivés | Oui, c'est sa fonction |
| Pourquoi une sandbox | npm et Composer lisent des données hostiles ; une faille chez eux resterait enfermée | Le code est hostile par hypothèse |
| Réseau | Relais de registres seul, en lecture | Relais pour construire, rien pour exécuter |
| Statut | Autorisé | Non développé ; M3, après validation |

L'invariant 6 est donc inchangé en M2 : aucun code client n'est exécuté.

## Composants

- **Lanceur de résolution** : `guardian-sandbox resolve-serve`, service distinct de celui des scanners (autre socket, autre compte, autre racine). gVisor, racine en lecture seule, aucun secret, mémoire et durée bornées. Sa racine (Node et npm, PHP et Composer) est vérifiée par empreinte au démarrage.
- **Relais** : `guardian-relay`, sans privilège. Seul à joindre les registres. `GET` seulement, adresses construites par lui, jamais reçues. Registre public ou miroir interne, selon la configuration locale.
- **Agent** : extrait les deux fichiers, contrôle avant et après, produit le correctif. Il ne croit pas le gestionnaire de paquets sur parole.

## Règles

1. Seules des dépendances de registre, nommées et versionnées, sont admises. URL, Git, chemin local, alias, dépôt Composer personnalisé, espaces de travail npm : refus avec motif.
2. Le manifeste ne change que sur la contrainte du paquet visé, dans le style de version du projet.
3. Une version déjà présente garde son empreinte ; tout nouveau paquet vient d'un registre autorisé avec une empreinte.
4. **Délai de prudence** : le relais cache les versions de moins de 7 jours. La dérogation exige une exception approuvée par une autre personne **et** l'accord de la configuration locale du relais.
5. Un paquet absent du miroir interne bloque la correction avec son motif. Aucun repli vers Internet.

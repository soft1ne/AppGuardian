# ADR-026 — Revue du lanceur et mode sans root

Statut : **accepté**. Complète l'ADR-024. Hypothèse de la revue : **l'agent est compromis** et parle directement au socket.

## Défauts trouvés et corrigés

| Défaut | Effet pour un agent compromis | Correction |
|---|---|---|
| `directfs`, réglage par défaut de gVisor | Le processus hôte de la sandbox gardait l'UID 0 et des capacités : une évasion donnait root | `--directfs=false` : il tourne en `nobody`, sans capacité. Durée mesurée identique (2,4 s contre 2,3 s) |
| `chown` et `chmod` suivaient les liens | Avec un dossier de socket modifiable : prise de possession d'un fichier de l'hôte | `lchown`, socket créé d'emblée en 0600, refus de tout fichier qui n'est pas un socket |
| Chemins de configuration non contrôlés | Remplacer `runsc`, un outil ou la base | Chaque chemin, **dossiers parents compris**, doit appartenir à root et n'être modifiable que par lui |
| Place tenue pendant l'envoi et pendant la réponse | Un envoi au compte-gouttes bloquait les analyses sans fin | Échéances de 30 s de silence et 5 min au total ; place rendue avant la réponse |
| Connexions et attente illimitées | Épuisement des descripteurs et de la mémoire | 16 connexions, 8 demandes en attente, puis 503 |
| Dossiers implicites non comptés | 200 000 fichiers sur 64 niveaux : des millions d'inodes | Dossiers comptés avec les fichiers ; espace et inodes vérifiés avant chaque analyse |
| Rapports gardés en mémoire et relus par root | Mémoire, et interprétation de données hostiles en root | Écrits sur disque, transmis en flux, **jamais interprétés** par le lanceur |
| Échec de destruction d'une sandbox ignoré | Sandbox survivante | Le service s'arrête ; son redémarrage nettoie et revérifie tout |
| Limite mémoire supposée active | Hôte épuisé si les cgroups sont inopérants | Preuve à chaque démarrage : 1 Gio demandé sous 192 Mio doit échouer |
| Base Trivy remplacée pendant une analyse | Identifiant de base faux | Identifiant relu après l'analyse ; s'il a changé, Trivy est en échec |

Déjà en place et vérifié : UID du pair attesté par le noyau ; aucune commande, image, option ou montage dans la demande ; arguments figés ; montages
en lecture seule ; liens, traversées, doublons, périphériques et fichiers creux refusés ; outils épinglés par empreinte.

## Un lanceur sans root est-il possible ?

Essai avec `runsc --rootless`, utilisateur `nobody`, dans un espace de noms utilisateur :

| Propriété | Résultat |
|---|---|
| Sandbox, absence de réseau et de montage | Conformes |
| **Limite mémoire** | **Ignorée en silence** : 1 Gio alloué sous une limite de 128 Mio, code de sortie 0 |
| Conditions sur l'hôte | Espaces de noms utilisateur non privilégiés, souvent désactivés (Ubuntu 24.04 les restreint par AppArmor) |
| Séparation avec l'agent | Il faut de toute façon un second compte, sinon l'agent pourrait remplacer les outils |

**Conclusion : pas de migration.** Elle supprimerait la seule protection contre une analyse qui épuise l'hôte et élargirait la surface du noyau ouverte à
tous ses utilisateurs. Le gain principal, ne pas donner root en cas d'évasion, est déjà obtenu par `--directfs=false`.

À réévaluer si gVisor applique les limites avec une délégation cgroup v2. Le lanceur refuserait de démarrer dans ce mode tant que sa preuve mémoire échoue.

## Ce qui reste vrai
- Tout processus de l'hôte ayant l'UID de l'agent **et** accès au socket est servi. Cet UID doit être réservé.
- `runsc` n'est pas vérifié par empreinte ; seuls ses droits le sont.
- L'unité systemd borne les capacités. La liste a été vérifiée par émulation (`setpriv`, `unshare`), **pas sous systemd** : aucun n'était disponible.
- Un agent compromis peut occuper sa propre zone d'analyse. Il ne peut pas en sortir ni l'occuper indéfiniment avec une seule demande.

Preuves : `agent/internal/sandbox/launcher/*_test.go`, `make test-sandbox`.

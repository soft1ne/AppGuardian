# ADR-045 — AppGuardian devient Pereniq

Statut : **accepté** le 2 janvier 2027. Changement de nom seulement : aucune fonction, règle ou garantie ne change.

## Règle

Le produit s'appelle **Pereniq**. Dans le code et l'exploitation, `AppGuardian`, `appguardian`, `guardian` et `GUARDIAN` deviennent `Pereniq`, `pereniq` et `PERENIQ`. Les ADR antérieures sont mises à jour sur ce seul point ; leur texte d'origine reste dans l'historique Git.

## Ce qui garde l'ancien nom

| Élément | Raison |
|---|---|
| Dossier de conception, addendum, `docs/revues/`, `docs/spikes/`, `spikes/` | Documents datés et preuves : ils décrivent ce qui a été décidé ou exécuté sous ce nom |
| Migrations déjà appliquées | Une migration publiée ne se modifie pas |
| Base `guardian`, rôles `guardian_app`, `guardian_migrator`, `guardian_bootstrap`, fonctions `guardian_*` | Portent les droits et la RLS. Les renommer demande un arrêt et un superutilisateur, pour un nom qu'aucun utilisateur ne voit |
| Préfixe `appguardian-token-v1:` de l'empreinte des jetons | Le changer invaliderait tous les jetons d'agents et de CI |
| Point de montage interne `/guardian` du résolveur | Compris dans l'empreinte vérifiée des environnements npm et Composer déjà installés |
| Préfixe `ag:` des clés Valkey | Sans signification visible ; éviter de perdre les files à la mise à jour |

## Ce qui accepte les deux noms

| Élément | Comportement |
|---|---|
| Branches `appguardian/…` | Jamais créées, toujours reconnues : une proposition ouverte avant est suivie, pas dupliquée. Toujours refusées comme branche cible |
| Variables `GUARDIAN_*` | Utilisées si `PERENIQ_*` est absente. Exception : `PERENIQ_MAIL_FROM` et `PERENIQ_MAIL_NETWORK` sont à renommer, car certaines versions de Docker Compose refusent un alias sur une variable obligatoire ; le démarrage s'arrête avec un message |
| Commandes `artisan guardian:…` | Exécutent `pereniq:…`, avec un avertissement |
| Chemins `/etc/guardian`, `/var/lib/guardian`, `/var/lib/guardian-agent`, `/run/guardian-…` dans les conteneurs | Liens vers les nouveaux |
| Volumes Docker `guardian_*` | `make up` refuse de démarrer une base vide à côté ; voir `docs/runbooks/changement-de-nom.md` |

Ces alias sont retirés au plus tôt à la première version majeure, après une annonce.

## Changements visibles d'une intégration

- Identifiants des schémas : `https://schemas.pereniq.invalid/…`. Ils ne circulent pas entre agent et serveur.
- Champ `type` des erreurs : `urn:pereniq:problem:…`. Le champ à lire est `code`, inchangé.
- Cookie de session : `pereniq_session`. Chacun se reconnecte une fois.
- **Ordre de mise à jour : serveur, puis agents et publicateur.** Un ancien serveur refuserait les branches du nouveau nom ; un nouveau serveur accepte les deux.

## À faire hors du dépôt

Voir la liste dans `docs/runbooks/changement-de-nom.md`.

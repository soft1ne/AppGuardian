# ADR-044 — Licences commerciales

Statut : **architecture cible**. Seuls les points d'intégration sont posés en M2. Portail, facturation et licences signées : lot L de la feuille de route.

## Trois choses à ne pas mélanger

| | Question | Décidé par | Exemple de refus |
|---|---|---|---|
| **Permission** | Cette personne a-t-elle le droit ? | Rôle, politique, approbation | 403 |
| **Droit commercial** | L'organisation a-t-elle souscrit ceci ? | Licence | 402 `ENTITLEMENT_REQUIRED` |
| **Quota technique** | L'installation peut-elle l'absorber ? | Exploitant | 413, 429, 507 |

Une licence n'accorde jamais une permission et n'assouplit jamais une règle de sécurité. Une permission ne contourne pas une licence. L'ordre des contrôles est fixe : permission, droit commercial, politique de sécurité, quota.

## Licence signée

Fichier JSON signé en Ed25519 (`sodium`, déjà utilisé pour les bundles), vérifié sur place, sans aucun appel réseau.

| Champ | Rôle |
|---|---|
| `license_id`, `sequence` | Identité ; un renouvellement porte une séquence supérieure, une plus ancienne est refusée |
| `installation_id`, `organization` | Liaison à une installation, ou à une organisation en SaaS |
| `features` | `remediation`, `git_publication`, `functional_validation`… |
| `limits` | `applications`, `agents`, `concurrent_jobs` |
| `not_before`, `expires_at`, `grace_days` | Validité |
| `key_id`, `signature` | Rotation des clés ; liste de clés publiques fournie avec le produit |

- **Clé privée** : chez l'éditeur seulement, dans un HSM ou un coffre, hors du dépôt, de la CI, des images et des installations. Le produit ne contient que des clés publiques. Clé distincte de celle des bundles.
- **Renouvellement hors ligne** : l'administrateur exporte une demande (identifiant et compteurs, sans donnée client), reçoit un fichier, l'importe. Aucune connexion.
- **SaaS** : même format et même code ; la licence est émise par la facturation au lieu d'être importée.

## Échéance et dépassement

1. Avant l'échéance : alertes à 60, 30 et 7 jours.
2. Période de grâce : tout fonctionne, avec un bandeau.
3. Ensuite : lecture, analyse, veille, alertes, export et sauvegarde **continuent**. Préparer, publier, ajouter une application ou un agent est refusé. Une licence échue ne rend jamais un client aveugle sur ses failles et ne supprime rien.
4. Dépassement après baisse des droits : l'existant reste, l'ajout est refusé.

## Horloge et limites honnêtes

Hors ligne, l'horloge appartient au client. On retient la plus grande date déjà vue (travaux, bundles signés) et on signale un recul. **Un client maître de sa machine peut modifier le code ou la base : aucune protection absolue n'existe.** L'objectif est l'usage loyal et la preuve contractuelle, pas le verrouillage. Aucun contrôle de licence ne sera placé dans l'agent, ni dans une sandbox, ni d'une façon qui fragilise la sécurité.

## Point d'intégration : `App\Domain\Entitlements\Entitlements`

Tout le code métier pose ses questions à cette interface, côté serveur ; l'interface web ne fait qu'afficher la réponse.

```php
interface Entitlements
{
    public function allows(Feature $feature): bool;      // fonction souscrite
    public function limit(Limit $limit): ?int;           // null : illimité
}
```

`EntitlementGate` porte les refus (402) et les comptages sous verrou. En M2, l'implémentation est `Unrestricted` : tout est permis. Le lot L n'aura qu'à fournir `SignedLicense`, sans toucher au métier.

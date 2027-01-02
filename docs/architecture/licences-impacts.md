# Licences : impacts sur l'existant et préparation

Complément de l'ADR-044. « Prêt » : le point d'appel existe et est testé, avec des droits illimités.

| Droit commercial | Où il s'applique | Contrôle | État |
|---|---|---|---|
| Nombre d'applications | Création d'application | Compte des applications non archivées, sous verrou | Prêt |
| Nombre d'agents | Enrôlement | Compte des agents actifs, sous verrou | Prêt |
| Traitements simultanés | Attribution d'une mission | Plafond par organisation, en plus de ceux du pool et de l'agent | Prêt |
| Remédiation | Préparer une correction | Fonction `remediation` | Prêt |
| Publication Git | Publier une correction | Fonction `git_publication` | Prêt |
| Validation fonctionnelle | M3 | Fonction `functional_validation` | Nom réservé |
| Durée de validité | Partout, par la même interface | `SignedLicense` | Lot L |

## Ce qui ne change pas
- Rôles, politiques, approbations, RLS, leases et agents : aucune dépendance à la licence.
- Quotas de stockage, rétention, files d'attente : restent des réglages d'exploitation (`config/guardian.php`, commandes).
- Données : rien n'est supprimé ni masqué quand un droit disparaît.

## Ce que le lot L devra traiter
| Sujet | Impact |
|---|---|
| Table `licenses` et commande d'import | Nouvelle table, hors tenant en On-Premise ; comme `bundles` |
| Sauvegarde et restauration | Une licence restaurée plus ancienne ne doit pas bloquer : la dernière séquence fait foi |
| Identifiant d'installation | À créer à l'installation ; conservé par la sauvegarde |
| Agrégat multi-organisations | Une installation On-Premise à plusieurs organisations : répartir ou partager les limites |
| Écran « Abonnement » | Droits, consommation, échéance, demande de renouvellement |
| Plusieurs serveurs web | Aucun état en mémoire : lecture en base, signature revérifiée au chargement |
| Juridique | Conditions d'audit, données de la demande de renouvellement, clauses sur la période de grâce |

## Écart connu
Les comptes d'usage sont exacts à l'instant du contrôle. Désarchiver n'existe pas aujourd'hui ; le jour où cette action existera, elle devra passer par le même contrôle.

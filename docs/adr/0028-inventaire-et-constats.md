# ADR-028 — Inventaire, constats et stockage

Statut : **accepté** le 1er janvier 2027, avec une réserve : cette règle ne vaut que pour le **code source**.
La résolution dans un artefact construit et dans une version déployée fera l'objet de l'ADR-029 (proposition : `docs/revues/analyse-v2.md`, 5.1).

## Quand un constat est-il résolu ?
Une absence ne prouve rien par elle-même. Un constat passe à « résolu » seulement si **toutes** ces conditions sont réunies :

| Condition | Évite |
|---|---|
| Même application, même dépôt, même référence, même outil | Une branche qui en efface une autre |
| Outil en état `complete`, écosystème du composant couvert | Une panne, un délai ou un verrou illisible pris pour une correction |
| Version d'outil et date de base au moins égales à celles de la dernière présence | Un retour en arrière de la base pris pour une correction |
| Analyse commencée après la fin de celle qui a vu le constat | Deux analyses simultanées ingérées dans le désordre |

Sinon, le constat garde son état et reçoit une observation « sans conclusion », avec son motif. Une présence rouvre toujours un constat, sauf si elle est plus ancienne que la résolution.
« Résolu » pour un secret signifie « absent du code », jamais « révoqué » : l'interface le rappelle.

## Ingestion
- Une transaction par analyse, déclenchée par l'outbox. Rejouée, elle ne change rien : clés d'unicité et état de l'analyse verrouillé.
- Le serveur relit l'artefact ligne à ligne, le valide contre le contrat et recalcule couverture et comptes. Un désaccord avec l'agent fait échouer l'analyse.
- Les observations ne sont jamais réécrites. La fin de support étant hors phase, l'analyse est au mieux « partielle » jusqu'à la phase 5.

## Stockage
- Un compteur par organisation, verrouillé **en dernier**. L'envoi réserve la taille annoncée avant d'écrire ; un échec ou une purge la rend.
- Quota de 5 Gio par défaut, modifiable par `guardian:storage-quota`. Conservation : inventaire 30 jours, SBOM 365 jours. Les données normalisées restent après la purge.

## Écarts au dossier
| Écart | Raison |
|---|---|
| Vulnérabilités enregistrées par organisation, et non partagées | Une table commune écrite par les agents laisserait un tenant influencer les données d'un autre |
| La référence Git fait partie de l'unicité d'un constat | Sans elle, deux branches se contrediraient |
| `credential_ref` absent de l'API des connexions | Le serveur n'a pas à connaître l'emplacement d'un secret de l'agent |
| Sur les tables de masse, seule `UNIQUE (organization_id, id)` commence par `organization_id` | Juste après un gros chargement, PostgreSQL choisissait l'index par organisation et l'ingestion devenait quadratique : 43 s, contre 9 s pour 20 000 composants et 20 000 constats. RLS et clés composites sont inchangées |
| Après restauration, tous les comptes sont fermés | Une sauvegarde ignore les révocations postérieures. L'exploitant rouvre chaque compte avec un nouveau mot de passe |

## Confidentialité des journaux
Une erreur SQL cite les valeurs en cause. L'application n'en garde que la classe, le code et l'emplacement ; PostgreSQL n'écrit plus ni requête, ni paramètre, ni détail en cas d'erreur.
Contrepartie : un diagnostic demande de reproduire l'erreur.

Preuves : `InventoryTest`, `LargeInventoryTest`, `StorageTest`, `LogConfidentialityTest`, `make demo-scan`, `make restore-check`.

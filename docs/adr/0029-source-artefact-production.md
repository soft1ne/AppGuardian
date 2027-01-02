# ADR-029 — Code, artefact et production : trois questions, trois réponses

Statut : **accepté dans son principe** (analyse V2, 5.1) ; précisé et réalisé en M1.

| Question | Réponse | Quand est-ce fini ? |
|---|---|---|
| Le **code** est-il touché ? | `findings`, par branche (ADR-028 inchangé) | Analyse complète et comparable sans le constat |
| L'**artefact** est-il touché ? | `snapshot_vulnerabilities`, par SBOM et digest | Jamais « corrigé » : un digest se remplace |
| L'**environnement** est-il exposé ? | `exposures` : environnement × composant déployable × vulnérabilité × paquet | Aucune version en service n'est touchée **et** chacune a une évaluation exploitable et récente |

## Niveaux de preuve d'un déploiement

| Niveau | Producteur | Ce que cela prouve |
|---|---|---|
| `declared` | Une personne, dans l'interface | Ce qu'elle dit |
| `ci_attested` | Un jeton machine de la CI | Ce que le pipeline dit avoir déployé |
| `observed` | **Aucun producteur en M1** | Réservé à une lecture de la plateforme (ADR-041) |

- Le niveau est déduit de l'identité de l'appelant. Aucune requête ne peut le choisir.
- Une preuve plus faible ne remplace pas une plus forte. Une déclaration postérieure à une attestation différente ouvre une **divergence** : les deux versions sont tenues pour en service, et les risques des deux comptent, jusqu'à une preuve de niveau au moins égal.
- Le sujet est un digest (image) ou un commit (application déployée depuis son dépôt). Pour un commit, l'évaluation porte sur les fichiers de verrouillage : la limite « construction non observée » est affichée.
- Version inconnue, SBOM absente ou évaluation inexploitable : **inconnu**, jamais « sain ».

## Le recalcul

`sbom.rescan` relit une SBOM conservée avec une base plus récente (ADR-033). Il agit :
- sur l'artefact et donc sur les expositions ;
- sur les constats de la branche, seulement si la SBOM est celle de sa **dernière** analyse, et seulement pour **ouvrir ou confirmer**. Il ne résout jamais un constat de code : une analyse du dépôt est nécessaire.

Une exposition se ferme après une évaluation `complete` pour l'écosystème concerné, avec un outil et une base au moins aussi récents que ceux de la dernière présence. Sinon elle reste ouverte avec son motif.

## Conservation
La SBOM d'une version en service n'est jamais purgée, quelle que soit sa durée (complète l'ADR-032).

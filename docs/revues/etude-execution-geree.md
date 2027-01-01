# Exécution gérée : solutions et coûts

Relevé du 1er janvier 2027. Prix publics hors taxes, à confirmer avant tout engagement.

## Hypothèse de calcul

Application d'essai mesurée : 15 s par exécution. Pour une application réelle, je retiens **5 minutes sur 2 processeurs et 4 Gio** [H], soit 10 minutes pour un avant/après.

| Solution | Prix public | Un avant/après | 1 000 par mois |
|---|---|---|---|
| CI du client (mode délégué) | — | 0 pour nous | 0 |
| [E2B](https://docs.e2b.dev/faq/calculate-sandbox-price), microVM Firecracker | environ 0,166 $/h | 0,028 $ | 28 $ |
| [Fly.io](https://fly.io/docs/about/pricing/), machine 2 processeurs 4 Go | 0,0861 $/h, tarif d'Ashburn | 0,014 $ | 14 $ |
| [GitHub Actions](https://docs.github.com/en/billing/reference/actions-runner-pricing), Linux 2 cœurs | 0,006 $/min | 0,06 $ | 60 $ |
| [Scaleway EM-A610R](https://www.scaleway.com/elastic-metal/aluminium/), serveur physique | 39,99 €/mois | Fixe | 39,99 € |
| [Scaleway EM-B112X](https://scaleway.com/en/elastic-metal/beryllium/), serveur physique | 94,99 €/mois | Fixe | 94,99 € |

Avec une place, un serveur traite au plus 4 300 avant/après par mois. En pratique il en faut deux pour la disponibilité.
Hetzner a fortement relevé ses prix en juin 2026 d'après [Northflank](https://northflank.com/blog/hetzner-cloud-server-price-increases) : chiffres contradictoires, non retenus.

**Le calcul n'est pas le coût principal**, quelle que soit la solution. L'exploitation, la sécurité et le support le dépassent largement.

## Comparaison

| Critère | gVisor, machine dédiée | microVM chez un fournisseur | Actions du client | Plateforme de recette (Vercel, Railway…) |
|---|---|---|---|---|
| Hors ligne | **Oui** | Non | Avec GitLab interne | Non |
| Code du client chez un tiers | Non | Oui | Déjà chez lui | Oui |
| Isolation | Forte, noyau en espace utilisateur | Plus forte, noyau séparé | Selon le client | Non maîtrisée |
| Réseau coupé pendant les tests | **Prouvé ici** | Annoncé par [E2B](https://docs.e2b.dev/network/internet-access) | Non garanti | Non |
| Exploitation à notre charge | Oui | Faible | Aucune | Faible |
| Réutilise notre lanceur | **Oui** | Non | Non | Non |
| Sans CI chez le client | Oui | Oui | Il faut ajouter une CI | Oui |

## Recommandation

1. **gVisor sur une machine dédiée** pour le MVP, en SaaS et sur site. C'est la seule solution qui couvre aussi les sites isolés, et elle réutilise notre lanceur.
2. **Interface d'exécuteur étroite** : demande en entrée, preuve en sortie. Firecracker ou un fournisseur pourra s'y brancher.
3. **Avant d'ouvrir le SaaS à plusieurs clients** : revue d'isolation indépendante, et décision sur une machine jetable par organisation ou des microVM. gVisor partagé entre clients n'est **pas** validé par M0.

Ce que nous ne construisons pas : hébergement, adresses de prévisualisation publiques, base persistante, mise à l'échelle.

À mesurer chez les pilotes : durée réelle, part d'applications construites sans aide, mémoire.

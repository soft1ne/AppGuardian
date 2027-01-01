# Création assistée des tests fonctionnels

Statut : **proposition de M0**, essayée sur une application SYNTHETIC. Rien n'est développé.

## Principe

**Ce que l'application fait n'est pas ce qu'elle devrait faire.** AppGuardian observe et propose ; seul le propriétaire décide de ce qui est attendu. Une proposition non validée ne compte jamais comme preuve.

## Parcours du créateur

1. **Explorer** la version actuelle dans l'environnement géré : pages, formulaires, messages.
2. **Proposer** 3 à 7 phrases simples. Essai réel, obtenu sans intelligence artificielle :
   - « La page d'accueil affiche *Atelier de notes* et au moins l'élément *Bienvenue*. »
   - « Envoyer le formulaire vide avec *Ajouter* affiche *Le titre est obligatoire*. »
   - « Remplir *Titre* et *Texte* puis *Ajouter* enregistre les valeurs : elles restent visibles après rechargement. »
3. **Montrer** chaque phrase avec sa capture d'écran et trois réponses : *Oui, c'est voulu* · *Non, c'est un défaut* · *Sans importance*.
4. **Demander ce qui manque** : « Quelle action ne doit jamais casser ? » (paiement, connexion, envoi). Une réponse devient un parcours à enregistrer.
5. **Figer** la liste validée : auteur, date, version, empreinte.

## Règles

| Règle | Raison |
|---|---|
| Deux passages identiques sur la version actuelle avant de proposer | Écarter les tests instables |
| « C'est un défaut » ne crée pas de test de référence | Ne pas figer un bug |
| Aucun parcours critique validé → « preuve insuffisante » | Jamais de faux « vérifié » |
| Le correctif ne peut pas modifier un parcours ; le changer demande une nouvelle validation humaine | Éviter qu'un correctif adapte ses propres tests |
| Parcours cassé avant le correctif → exclu du verdict et signalé | Ne pas accuser le correctif |
| Erreurs 500 et erreurs JavaScript toujours surveillées | Filet minimal, même avec peu de parcours |
| Données factices, aucun e-mail ni paiement réel : réseau coupé | Aucun effet de bord |

Les tests existants du client (Playwright, PHPUnit, Vitest) sont réutilisés d'abord. Les parcours assistés comblent le manque.

## Format

Cinq actions seulement : ouvrir, remplir, cliquer, voir, attendre l'absence d'erreur. Pas de condition, de boucle ni de code. Au-delà, on écrit un test Playwright.

## Intelligence artificielle

Facultative, après le MVP : reformuler ou suggérer des parcours. Elle n'agit jamais sur la décision, et le produit reste complet sans elle.

## Limites connues

- L'explorateur d'essai ne sait pas franchir une connexion, un paiement ou une interface inhabituelle. **Un compte de test fourni par le propriétaire** sera nécessaire.
- Peu de parcours couvrent peu de choses : l'interface affichera ce qui est couvert et ce qui ne l'est pas.
- La compréhension par de vrais non-développeurs n'est pas testée [H]. À vérifier avec 5 personnes avant de figer l'écran.

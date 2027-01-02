# Essais des écrans avec trois à cinq créateurs

Statut : **à mener**. Validé le 2 janvier 2027 ; **obligatoire avant de figer les interfaces** (réserve R-2). Un essai dure environ 45 minutes, avec une personne à la fois.

## But

Savoir si une personne qui ne programme pas comprend, sans aide : le problème, son urgence, la correction proposée, ce qui a été vérifié, ce qui ne l'a pas été, et quoi faire ensuite. On essaie les écrans, pas la personne.

## Qui

Trois à cinq créateurs qui ont une application en ligne faite avec un outil d'IA ou par un prestataire, et qui ne lisent pas le code. Au moins une personne peu à l'aise avec l'informatique, et une qui consulte sur téléphone. Ni développeur, ni membre de l'équipe.

## Préparer

Installation de démonstration avec les données SYNTHETIC de `tests/fixtures/correction-npm-composer` : une correction vérifiée, une bloquée, une proposée, une fusionnée mais pas en ligne. Jamais les données d'un participant. Pas d'enregistrement sans accord écrit ; notes sans nom, supprimées après la synthèse.

Dire au début : « Votre application s'appelle Boutique. Vous venez de recevoir une alerte. Pensez à voix haute. Je ne pourrai pas vous aider, c'est l'écran qui est à l'essai. »

## Tâches

| N° | Demander | Réussi si la personne… |
|---|---|---|
| 1 | « Que se passe-t-il, et est-ce pressé ? » (plan de maintenance) | dit qu'un composant a une faille connue, et donne l'urgence affichée |
| 2 | « Faites préparer la correction. » | trouve le bouton seule |
| 3 | « Qu'est-ce qui va changer ? » (correction vérifiée) | dit qu'un composant change de version, pas son code |
| 4 | « Votre application marchera-t-elle encore après ? » | répond que **ce n'est pas vérifié** et qu'il faut tester |
| 5 | « Que faites-vous maintenant ? » | approuve, refuse, ou transmet le correctif, et explique pourquoi |
| 6 | « Et ici, pourquoi est-ce arrêté ? » (correction bloquée) | redonne le motif avec ses mots |
| 7 | « Vos visiteurs ont-ils la version corrigée ? » (fusionnée, pas en ligne) | répond **non, ou pas encore** |
| 8 | « Il y a un doute, arrêtez tout. » | trouve l'arrêt d'urgence en moins d'une minute |

Après chaque tâche : « De 1 à 5, êtes-vous sûr de votre réponse ? » Une erreur dite avec assurance est plus grave qu'une hésitation.

## Relever

Par tâche : réussie seule, réussie avec hésitation, ou échouée ; mots mal compris ; premier endroit regardé ; assurance de 1 à 5. À la fin : « Qu'est-ce qui vous inquiéterait avant d'appuyer sur Approuver ? »

## Décider

- **Tâches 4 et 7 : aucune erreur admise.** Une seule personne qui croit l'application testée, ou déjà corrigée en ligne, impose de reprendre l'écran puis de refaire l'essai.
- Autres tâches : reprendre l'écran si deux personnes ou plus échouent ou hésitent.
- Un mot mal compris par deux personnes est remplacé.

Trois à cinq personnes révèlent les gros défauts ; elles ne donnent pas de statistique.

## Résultats

| Essai | Tâches réussies seules | Erreurs avec assurance | Mots mal compris | Décision |
|---|---|---|---|---|
| — | — | — | — | À faire |

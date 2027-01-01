# ADR-016 — PHP 8.4 et Laravel 13

Statut : **proposé, validation demandée**. Amende la baseline de la section 2.4.

## Contexte
Le dossier retient Laravel 12 « si encore supporté au démarrage ». Laravel 12.0.0 date du 24 février 2025 (Packagist). Avec la politique
de correctifs de sécurité de deux ans de Laravel, son support se termine vers le **24 février 2027**, soit moins de deux mois après le démarrage
et avant la fin du MVP. Livrer un produit de suivi des fins de support sur un socle bientôt en fin de support n'est pas défendable.

## Décision
Laravel 13 (13.0.0 publié le 17 mars 2026) sur PHP 8.4. PHP 8.4 reste celui du dossier.

## Complément de la revue
Le support actif de PHP 8.4 s'est terminé le 31 décembre 2026 ; les correctifs de sécurité continuent jusqu'au 31 décembre 2028. PHP 8.5 est
couvert jusqu'à fin 2029. Proposition : rester en 8.4 pour la phase 3, passer en 8.5 avant le pilote.

Node, utilisé seulement pour construire l'interface, passe de 22 (fin le 30 avril 2027) à 26 (avril 2029).

## Conséquences
Aucune dette de migration avant le pilote. Revenir à Laravel 12 resterait possible à faible coût, mais imposerait une migration immédiate.

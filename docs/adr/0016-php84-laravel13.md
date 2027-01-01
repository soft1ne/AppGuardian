# ADR-016 — PHP 8.4 et Laravel 13

Statut : **proposé, validation demandée**. Amende la baseline de la section 2.4.

## Contexte
Le dossier retient Laravel 12 « si encore supporté au démarrage ». Laravel 12.0.0 date du 24 février 2025 (Packagist). Avec la politique
de correctifs de sécurité de deux ans de Laravel, son support se termine vers le **24 février 2027**, soit moins de deux mois après le démarrage
et avant la fin du MVP. Livrer un produit de suivi des fins de support sur un socle bientôt en fin de support n'est pas défendable.

## Décision
Laravel 13 (13.0.0 publié le 17 mars 2026) sur PHP 8.4. PHP 8.4 reste celui du dossier.

## Conséquences
Aucune dette de migration avant le pilote. Revenir à Laravel 12 resterait possible à faible coût, mais imposerait une migration immédiate.

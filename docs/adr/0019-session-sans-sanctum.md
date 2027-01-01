# ADR-019 — Session Laravel sans Sanctum

Statut : accepté.

L'interface et l'API partagent la même origine. La garde de session et la protection CSRF de Laravel suffisent ; Sanctum n'ajouterait que le
support d'origines multiples et des jetons personnels, hors périmètre. Les agents ont leurs propres jetons opaques, stockés hachés.

Conséquence : les jetons machine de la CI (phase 6) réutiliseront le mécanisme des agents. MFA et SSO restent en P1.

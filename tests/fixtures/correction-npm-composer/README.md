# Fixture SYNTHETIC — corrections

Projet factice avec de vrais verrous, écrits par npm et Composer, et des versions volontairement vulnérables. Ne jamais l'installer ni l'exécuter.

- `front` : `lodash` direct ; `minimist` indirect, imposé en version exacte par `mkdirp` (correction bloquée par le parent).
- `api` : `twig/twig` direct, `guzzlehttp/psr7` indirect.

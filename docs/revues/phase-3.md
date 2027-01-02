# Rapport de la phase 3 — Inventaire source

Date : 1er janvier 2027. Périmètre : Linux amd64, données SYNTHETIC. **Validée le 1er janvier 2027, sous réserve des limites de la section 6.**

**Avis : la phase 3 est complète pour son périmètre. Un point n'est pas prouvé : aucune véritable instance GitLab n'était disponible.**
L'API GitLab est simulée par `tests/e2e/gitlab.mjs`. Sont réels : Git sur HTTPS avec AC privée et jeton, l'agent, gVisor, Trivy, Syft, Gitleaks, la base de vulnérabilités, le serveur et le navigateur.
Ce rapport est écrit par l'auteur du code ; il ne remplace pas une revue de sécurité indépendante.

## 1. Démonstration : 35 contrôles, environ 4 minutes

`make demo-scan` part de l'interface et va jusqu'aux résultats enregistrés.

| Sujet demandé | Ce qui est montré |
|---|---|
| Parcours administrateur | Connexion déclarée, agent configuré avec le bloc affiché, vérification, choix du dépôt, analyse, résultats |
| Deux organisations | Même dépôt et même commit : constats distincts. Six ressources de A demandées par B : 404 |
| Analyses simultanées | Quatre missions sur deux agents. Le dépôt hostile (200 Mio très compressés) est arrêté, les trois autres aboutissent |
| Gros résultats | 6 001 dépendances par organisation, deux artefacts de plus de 1 Mio |
| Doublons | Double envoi : une seule analyse. Même commit réanalysé : aucun constat en double, historique complété |
| Panne de scanner | Base Trivy absente, base périmée, lanceur arrêté : la CVE pourtant corrigée **reste ouverte**, avec le motif. Scanners rétablis : elle est résolue |
| Bail expiré | Agent perdu au milieu d'un envoi : mission reprise et terminée par un autre, retour tardif refusé, rien de publié |
| Quota et purge | Refus pour B sans effet sur A ; fichiers supprimés, compteur exact, résultats toujours consultables |
| Canaris | Secret du dépôt, jeton GitLab et mot de passe cherchés dans la base, les artefacts, tous les journaux et l'API : absents |

## 2. Défauts trouvés pendant cette tranche

| Défaut | Correction |
|---|---|
| Ingestion quadratique : 43 s pour 20 000 composants et 20 000 constats | Index et requêtes revus : environ 9 s, durée linéaire |
| Bloc de configuration affiché par l'interface refusé par l'agent | Noms locaux au lieu d'identifiants ; la démonstration utilise désormais ce bloc tel quel |
| Quota atteint : l'agent se taisait, la mission était rejouée trois fois | Échec signalé aussitôt ; quatre cas de test |
| « Complet » affiché pour Gitleaks alors qu'il ignore certains fichiers | Exclusions affichées à côté de l'état |
| « 0 vulnérabilité » affiché quand Trivy avait échoué | « Non évalué » ; « couverture partielle » ajouté si l'outil l'est |
| Une erreur SQL pouvait écrire des valeurs dans les journaux | Filtre dans l'application, PostgreSQL en mode laconique |

La revue du lanceur, faite plus tôt dans la tranche, a donné dix corrections : ADR-026. Elle conclut à **ne pas** passer en mode sans root.

## 3. Points soulevés lors de la revue précédente

| Point | Résultat |
|---|---|
| Identités révoquées ramenées par une restauration | Danger démontré pour un agent **et pour un compte utilisateur**, puis neutralisé. Tous les comptes sont fermés après restauration |
| Purge des artefacts | Prouvée sur disque et au compteur ; course avec un envoi et fichiers orphelins testés |
| Confidentialité des journaux | Application, agent, lanceur, nginx, PostgreSQL contrôlés |

## 4. Critères d'acceptation

| Critère | État |
|---|---|
| AC-09 SBOM et constats liés au commit (npm, Composer) | Conforme. Image OCI : phase 4 |
| AC-10 panne ou base absente, jamais résolu à tort | Conforme |
| AC-15 secret canari | Conforme |
| AC-16 entrée hostile | Conforme |
| AC-18 perte de Redis, agent perdu pendant un envoi | Conforme |

## 5. Vérifications exécutées

| Commande | Résultat |
|---|---|
| `make test-backend` | 144 tests, 6 522 assertions |
| `make test-agent`, `make test-contract`, `make test-frontend`, `make lint` | Réussis |
| `make test-sandbox` | Réussi, gVisor et scanners réels |
| `make demo` | 31 contrôles |
| `make restore-check` | 19 contrôles |
| `make check-images`, `tests/e2e/install.sh` | Réussis |
| `make demo-scan` | 35 contrôles |

## 6. Limites

**À lever avant un pilote**
- Essai sur un vrai GitLab : versions, pagination, jetons de groupe et de projet, quotas d'API, dépôts LFS et sous-modules.
- Lanceur non essayé sous systemd. arm64 non essayé.

**Limites de l'analyse**
- La fin de support n'est pas évaluée avant la phase 5 : une analyse est donc au mieux « partielle », et la conformité « non évaluée » avant la phase 6.
- Gitleaks ne lit pas `package-lock.json`, `go.sum`, les images ni l'historique Git. Un secret peut s'y trouver sans être signalé.
- « Résolu » pour un secret signifie « absent du code », pas « révoqué ».
- Couverture prouvée pour npm et Composer seulement ; un écosystème non reconnu est affiché comme tel.
- Le retrait des secrets recopiés par les outils repose sur des motifs connus. Il n'est pas exhaustif.

**Limites du produit**
- Ni détachement d'un dépôt, ni suppression d'une connexion, ni retrait d'un membre dans l'interface.
- Un agent qui s'arrête laisse une attente ouverte jusqu'à 25 s côté serveur. Une mission prise ainsi est rendue aussitôt, mais compte comme une tentative : trois arrêts rapprochés peuvent faire échouer une mission qui n'a jamais démarré. Aucun résultat n'est faussé. Correction proposée : ne plus compter ces tentatives.
- Une ingestion de 20 000 constats dure environ 9 s. La charge de 1 000 missions n'est pas mesurée (phase 7).

## 7. Décisions soumises

**Phase validée le 1er janvier 2027**, sous réserve des limites ci-dessus. Réponses : 1, acceptée, en distinguant plus tard source, artefact et production ; 2, acceptée avec une procédure de récupération administrateur documentée et testée ;
3, acceptée par défaut, à rendre configurable et compatible avec les preuves de maintenance ; 4, vrai GitLab exigé avant de déclarer le connecteur opérationnel ; 5, acceptée, avec une protection contre les rejeux infinis. Suite : `analyse-v2.md`.

1. **ADR-028** : règle de résolution et écarts au modèle de données.
2. Fermeture de **tous** les comptes après une restauration. C'est sûr, mais l'exploitant doit rouvrir chaque compte.
3. Quota de 5 Gio par organisation ; conservation de 30 jours pour l'inventaire et de 365 jours pour le SBOM.
4. Essai sur un vrai GitLab : avant la phase 4, ou au plus tard avant le pilote.
5. Protocole : ne plus compter comme tentative une mission jamais remise à l'agent (limite ci-dessus).

## 8. Captures

| | |
|---|---|
| [Connexion déclarée](captures-phase-3/01-connexion-declaree.png) | [Connexion vérifiée](captures-phase-3/02-connexion-verifiee.png) |
| [Application non évaluée](captures-phase-3/03-application-non-evaluee.png) | [Choix du dépôt](captures-phase-3/04-choix-du-depot.png) |
| [Détail d'une analyse](captures-phase-3/05-analyse-detail.png) | [Application analysée](captures-phase-3/06-application-analysee.png) |
| [Secret sans sa valeur](captures-phase-3/07-secret-sans-valeur.png) | [CVE et correctif](captures-phase-3/08-cve-et-correctif.png) |
| [Analyse sans résultat](captures-phase-3/09-analyse-sans-resultat.png) | [Panne de Trivy](captures-phase-3/10-panne-trivy.png) |
| [CVE sans conclusion](captures-phase-3/11-cve-sans-conclusion.png) | [CVE résolue, historique](captures-phase-3/12-cve-resolue-historique.png) |
| [Secret résolu](captures-phase-3/13-secret-resolu.png) | [Synthèse](captures-phase-3/14-synthese.png) |
| [Constats](captures-phase-3/15-constats.png) | |

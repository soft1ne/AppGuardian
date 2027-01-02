import { createI18n } from 'vue-i18n';

// FR initial. Ajouter « en » = ajouter un dictionnaire de même forme.
const fr = {
  nav: { overview: 'Synthèse', applications: 'Applications', findings: 'Constats', alerts: 'Alertes', ci: 'Accès CI', connections: 'Connexions', agents: 'Agents', jobs: 'Missions', logout: 'Se déconnecter', menu: 'Ouvrir le menu', organization: 'Organisation' },
  login: { title: 'Connexion', email: 'Adresse e-mail', password: 'Mot de passe', submit: 'Se connecter' },
  common: { create: 'Créer', cancel: 'Annuler', close: 'Fermer', more: 'Afficher la suite', empty: 'Aucun élément.', retry: 'Réessayer', none: '—', name: 'Nom', slug: 'Identifiant court', createdAt: 'Créé le', status: 'État', confirm: 'Confirmer', reason: 'Motif', search: 'Rechercher', required: 'Champ requis' },
  errors: {
    INVALID_CREDENTIALS: 'Adresse e-mail ou mot de passe incorrect.', RATE_LIMITED: 'Trop de tentatives. Réessayez dans une minute.', CONFLICT: 'Cet élément existe déjà.',
    FORBIDDEN: 'Votre rôle ne permet pas cette action.', NOT_FOUND: 'Élément introuvable.', VALIDATION_FAILED: 'Certains champs sont invalides.', UNAVAILABLE: 'Service temporairement indisponible.',
    PROJECT_NOT_ALLOWED: 'Ce dépôt n\'est pas autorisé par la configuration de l\'agent.', CONNECTION_NOT_VERIFIED: 'Vérifiez d\'abord cette connexion.', JOB_TYPE_FORBIDDEN: 'Le pool choisi n\'autorise pas les analyses de dépôts.',
    APPLICATION_ARCHIVED: 'Cette application est archivée.',
    TOO_MANY_SCANS: 'Trop d\'analyses en cours dans cette organisation. Réessayez plus tard.', STORAGE_QUOTA_EXCEEDED: 'Le quota de stockage de l\'organisation est atteint.',
    VERSION_CONFLICT: 'Élément modifié par quelqu\'un d\'autre. Rechargez la page.', ORGANIZATION_SUSPENDED: 'Cette organisation est suspendue.', NETWORK: 'Le serveur ne répond pas.', unknown: 'Erreur inattendue ({code}).', reference: 'Référence : {id}',
  },
  overview: {
    title: 'Synthèse', assessmentTitle: 'Conformité : non évaluée', assessment: 'Aucune politique n\'est encore appliquée. L\'absence de constat ne signifie pas que le parc est sain.',
    sources: 'Applications par état de leur analyse de source', findings: 'Constats ouverts', noFinding: 'Aucun constat ouvert enregistré. Vérifiez la couverture des analyses avant de conclure.', infrastructure: 'Parc', secrets: 'Secrets détectés', storage: 'Stockage des preuves', storageUse: '{used} sur {quota}',
    applications: 'Applications', environments: 'Environnements', online: 'Agents en ligne', offline: 'Agents hors ligne', jobs: 'Missions par état', noJobs: 'Aucune mission.',
  },
  applications: {
    compliance: 'Conformité', resources: 'Dépôts', link: 'Rattacher un dépôt', noResource: 'Aucun dépôt rattaché : l\'application ne peut pas être analysée.', noConnection: 'Aucune connexion vérifiée. Déclarez-en une dans « Connexions ».', connection: 'Connexion', project: 'Dépôt autorisé', projectHint: 'Choisissez un dépôt de la liste, ou saisissez le chemin d\'un dépôt couvert par un motif : {patterns}', role: 'Rôle', ref: 'Référence analysée', refHint: 'Vide : branche par défaut du dépôt', scan: 'Lancer une analyse', dependencies: 'Dépendances', platforms: 'Socles techniques', findings: 'Constats', lastScanFailed: 'La dernière analyse n\'a donné aucun résultat ; l\'état affiché vient de la précédente.', observedAt: 'Analysé le {date}', knowledgeAt: 'Base de vulnérabilités du {date}',
    title: 'Applications', new: 'Nouvelle application', criticality: 'Criticité', exposure: 'Exposition', environments: 'Environnements', zone: 'Zone', kind: 'Type', evidence: 'Versions et preuves',
    source: 'Source', build: 'Build', runtime: 'Runtime', notObserved: 'Non observé', notEvaluated: 'Non évalué', archived: 'Archivée', empty: 'Aucune application. Créez-en une pour commencer le suivi.', slugHint: 'Minuscules, chiffres et tirets',
  },
  evidenceState: { not_observed: 'Non observé', imported: 'Inventaire importé', declared: 'Déclaré', ci_attested: 'Annoncé par la CI', divergent: 'Versions contradictoires' },
  environmentKind: { dev: 'Développement', int: 'Intégration', staging: 'Recette', preprod: 'Préproduction', prod: 'Production', other: 'Autre' },
  plan: {
    tab: 'Plan de maintenance', versions: 'Versions en ligne', evidence: 'Preuves techniques', computedAt: 'Plan calculé le {date}', neverComputed: 'Le plan n\'a pas encore été calculé. Il le sera dans les minutes qui suivent la première analyse ou déclaration.',
    headlineNow: '{n} action à faire maintenant. | {n} actions à faire maintenant.', headlineGaps: 'Aucune urgence connue, mais {n} élément n\'a pas pu être évalué. | Aucune urgence connue, mais {n} éléments n\'ont pas pu être évalués.', headlineSoon: 'Rien d\'urgent parmi les éléments évalués. {n} action à prévoir bientôt. | Rien d\'urgent parmi les éléments évalués. {n} actions à prévoir bientôt.',
    headlineNone: 'Aucune action connue pour les éléments évalués.', headlineNote: 'Ce plan s\'appuie sur les failles et les dates publiées à ce jour. Il ne prouve pas l\'absence de risque.',
    now: 'À faire maintenant', soon: 'À prévoir bientôt', later: 'À planifier', notEvaluated: 'Non évalué', nowHelp: 'Problème grave en service, support terminé, secret exposé ou surveillance en panne.', soonHelp: 'À traiter dans les prochaines semaines.', laterHelp: 'Peut attendre une mise à jour groupée.', noneNow: 'Aucune action connue.', noneSoon: 'Aucune action connue.', noneLater: 'Aucune action connue.',
    why: 'Pourquoi', where: 'Où', limits: 'À savoir', details: 'Voir le détail et les preuves', problems: '{n} faille connue | {n} failles connues', gravity: 'Gravité', priority: 'Priorité {n} sur 100', code: 'Code', inCode: 'Code de {name}', production: 'Production', deadline: 'Date limite : {date}',
    support: 'Fins de support', supportHelp: 'Après sa fin de support, un logiciel ne reçoit plus de corrections de sécurité.', supportEmpty: 'Aucun langage, système ou cadre reconnu. Cela ne signifie pas que tout est maintenu.', product: 'Logiciel', until: 'Maintenu jusqu\'au', latest: 'Dernière version de la série', usedIn: 'Utilisé dans', estimated: 'date estimée', catalogueAt: 'Dates relevées le {date}',
    used: 'Versions utilisées', usedHelp: 'Le code, et ce qui est réellement en ligne, peuvent différer.', place: 'Lieu', version: 'Version', known: 'Comment le sait-on ?', evaluated: 'Évaluation', scanned: 'Analysé par l\'agent', sameAsCode: 'identique au dernier code analysé', differs: 'différente du dernier code analysé', cannotCompare: 'lien avec le code inconnu', unknownVersion: 'Version en ligne inconnue',
    gaps: 'Ce qui n\'a pas pu être évalué', gapsHelp: 'Un problème peut s\'y trouver sans apparaître dans ce plan.', noGap: 'Aucune lacune connue.', gapDetail: '{gap} : {detail}', completed: 'Actions terminées récemment', completedOn: 'terminée le {date}',
    eligibility: 'Correction assistée', problemsTitle: 'Failles concernées', truncated: 'Liste tronquée : voir les preuves techniques de l\'application.', rules: 'Règles appliquées', from: 'Version actuelle', to: 'Version visée', incomplete: 'Cette version ne corrige pas toutes les failles connues.', major: 'Changement de version majeure : des adaptations du code sont probables.', advisory: 'Référence', fixedIn: 'Corrigé dans', back: 'Retour au plan', firstSeen: 'Repérée le',
  },
  action: {
    upgrade_package: 'Mettre à jour {name} vers {to}', upgrade_package_unknown: 'Mettre à jour {name}', watch_package: 'Surveiller {name} : aucune correction publiée', upgrade_system: 'Reconstruire l\'image de « {name} » avec une base à jour', watch_system: 'Surveiller le système de « {name} » : aucune correction publiée',
    runtime_ended: 'Remplacer {name} {from} : plus maintenu depuis le {date}', runtime_ending: 'Préparer le remplacement de {name} {from} : maintenu jusqu\'au {date}', redeploy: 'Mettre en ligne la version déjà corrigée de « {name} »', replace_secret: 'Remplacer {n} secret trouvé dans le code | Remplacer {n} secrets trouvés dans le code',
    no_repository: 'Rattacher le code de l\'application', source_not_scanned: 'Faire analyser le code', production_unknown: 'Indiquer la version en production', version_without_inventory: 'Fournir l\'inventaire de la version en ligne', restore_watch: 'Remettre la surveillance en marche',
  },
  advice: {
    upgrade_package: 'Modifiez la version dans le projet, lancez les tests, puis mettez en ligne.', upgrade_system: 'Reconstruisez l\'image avec le code actuel et une base récente, puis mettez-la en ligne. Ces paquets sont livrés avec l\'image : modifier le code n\'y changerait rien.', upgrade_runtime: 'Choisissez une version encore maintenue, puis testez l\'application avec elle.', redeploy: 'Le code ne contient plus le problème. Il reste à mettre en ligne cette version.',
    replace_secret: 'Révoquez d\'abord le secret chez son fournisseur, puis remplacez-le. Le supprimer du code ne suffit pas.', provide_evidence: 'Sans cette information, une partie de l\'application n\'est pas surveillée.', restore_watch: 'De nouvelles failles peuvent passer inaperçues tant que ce n\'est pas rétabli.', watch: 'Il n\'y a rien à installer. Une alerte sera émise dès qu\'une correction sera publiée.',
  },
  rule: {
    severity_critical: 'Faille critique.', severity_high: 'Faille de gravité élevée.', severity_unknown: 'Gravité inconnue, traitée comme élevée.', severity_medium: 'Faille de gravité moyenne.', severity_low: 'Faille de gravité faible.', exposed_in_production: 'La version en production est touchée.', production_unknown: 'La version en production est inconnue : elle peut être touchée.',
    public_application: 'L\'application est accessible au public.', important_application: 'L\'application est déclarée importante.', fixed_in_code: 'Le code analysé ne contient plus ce problème.', no_fix_published: 'Aucune correction n\'est publiée.', secret_in_code: 'Un mot de passe ou une clé est lisible dans le code.',
    support_ended: 'Plus aucune correction de sécurité n\'est publiée.', support_ends_within_90_days: 'Le support se termine dans moins de trois mois.', support_ends_within_a_year: 'Le support se termine dans moins d\'un an.', used_in_production: 'Cette version est utilisée en production.',
    no_repository: 'Aucun dépôt n\'est rattaché.', source_not_scanned: 'Le code n\'a jamais été analysé.', version_without_inventory: 'Le contenu de la version en ligne est inconnu.', source_scan_failed: 'L\'analyse du code échoue.', source_last_scan_failed: 'La dernière analyse du code a échoué.', source_stale: 'L\'analyse du code est trop ancienne.', evaluation_stale: 'La base de vulnérabilités utilisée est trop ancienne.', evaluation_failed: 'L\'évaluation de la version en ligne échoue.',
  },
  gap: {
    no_repository: 'Aucun dépôt rattaché', source_not_scanned: 'Code jamais analysé', source_scan_failed: 'Analyse du code en échec', source_last_scan_failed: 'Dernière analyse du code en échec', source_stale: 'Analyse du code trop ancienne', source_limited: 'Code évalué en partie', environment_limited: 'Version en ligne évaluée en partie', production_unknown: 'Version en production inconnue', environment_unknown: 'Version en ligne inconnue',
    versions_divergent: 'Des sources se contredisent sur la version en ligne', version_without_inventory: 'Contenu de la version en ligne inconnu', evaluation_pending: 'Évaluation en attente', evaluation_failed: 'Évaluation en échec', evaluation_stale: 'Évaluation trop ancienne', build_not_observed: 'Évaluée d\'après le code : le système et les outils ajoutés à la construction ne sont pas vus', support_unknown: 'Fin de support inconnue',
  },
  limit: {
    version_not_comparable: 'Les numéros de version ne se comparent pas : choisissez la version corrigée dans le détail.', some_without_fix: 'Certaines failles n\'ont pas encore de correction.', revocation_not_verified: 'AppGuardian ne peut pas vérifier que le secret a été révoqué.', date_estimated: 'La date de fin de support est estimée.',
    combination_not_qualified: 'format ou outil non qualifié, des failles peuvent manquer', packages_not_evaluated: 'certains paquets n\'ont pas pu être évalués', package_not_recognised: 'certains éléments ne sont pas reconnus par la base de vulnérabilités', identity_unreadable: 'certains éléments n\'ont pas d\'identifiant exploitable', source_package_unknown: 'paquet source inconnu', version_missing: 'version absente', python_name_ambiguous: 'nom Python ambigu',
    knowledge_missing: 'base de vulnérabilités absente', knowledge_stale: 'base de vulnérabilités trop ancienne', partial_coverage: 'couverture partielle', content_skipped: 'une partie du contenu n\'a pas été lue', lockfile_not_analysed: 'un fichier de dépendances est illisible', source_inventory_partial: 'inventaire du code incomplet', ecosystem_unsupported: 'un langage présent n\'est pas pris en charge', subject_unverified: 'le document ne prouve pas de quelle image il parle', system_unknown: 'système de l\'image inconnu',
    version_not_evaluated: 'version en ligne non évaluée', evaluation_pending: 'évaluation en attente', evaluation_failed: 'évaluation en échec', ecosystem_not_covered: 'langage non couvert', coverage_partial: 'couverture partielle', scanner_older: 'outil d\'évaluation plus ancien', scanner_error: 'outil d\'évaluation en échec', knowledge_older: 'base de vulnérabilités plus ancienne', same_artifact: 'même image qu\'auparavant : elle n\'a pas pu changer', order_ambiguous: 'analyses simultanées, ordre indéterminé',
    catalogue_missing: 'aucun catalogue de dates installé', catalogue_stale: 'catalogue de dates trop ancien', product_unknown: 'logiciel absent du catalogue', version_range: 'le projet n\'indique pas une version précise', cycle_unknown: 'version absente du catalogue', date_unknown: 'pas de date annoncée',
  },
  eligibility: {
    eligible: 'Une proposition de correction pourra être préparée dans une prochaine version d\'AppGuardian. Rien n\'est modifié aujourd\'hui.', no_fix_known: 'Impossible : aucune correction applicable n\'est connue.', system_package: 'Impossible : il faut reconstruire l\'image.', runtime_change: 'Impossible : changer de version demande une décision et des tests.', deployment_required: 'Sans objet : la correction existe, il reste à la mettre en ligne.', human_only: 'Impossible : cette action demande une personne.', ecosystem_unsupported: 'Impossible : langage pas encore pris en charge.', source_unknown: 'Impossible : le code concerné n\'est pas connu.',
  },
  supportState: { ended: 'Terminé', ending: 'Se termine dans l\'année', supported: 'Maintenu', unknown: 'Inconnu' },
  evaluationState: { complete: 'Évaluée', partial: 'Évaluée en partie', stale: 'Évaluation périmée', error: 'Évaluation en échec', pending: 'Évaluation en attente', missing: 'Jamais évaluée' },
  versions: {
    title: 'Versions en ligne', help: 'Indiquez ce qui tourne réellement. Une déclaration manuelle reste une déclaration : la CI peut l\'annoncer automatiquement.', declare: 'Déclarer une version', environment: 'Environnement', newEnvironment: 'Nouvel environnement', noEnvironment: 'Aucun environnement. Créez « production » pour commencer.', component: 'Composant', componentHint: 'Par exemple : api, site ou base', subject: 'Désigné par', commit: 'Commit Git', image: 'Image de conteneur', removed: 'Retiré', digest: 'Empreinte de l\'image', imageName: 'Nom de l\'image', commitHint: '40 caractères, affichés par « git rev-parse HEAD »', digestHint: 'sha256: suivi de 64 caractères', useLastCommit: 'Utiliser le dernier commit analysé ({commit})', received: 'Choisir parmi les inventaires reçus', readable: 'Nom de version (facultatif)', invalid: 'Format invalide',
    history: 'Déploiements', empty: 'Aucune version déclarée.', inService: 'en service', replaced: 'remplacée', author: 'Par', exposures: 'Failles connues dans les versions en ligne', noExposure: 'Aucune faille connue dans les versions évaluées. Vérifiez ce qui n\'a pas pu l\'être.', reason: 'Pourquoi elle reste ouverte', imports: 'Inventaires reçus de la CI', noImport: 'Aucun inventaire reçu. Sans lui, le système et les outils contenus dans l\'image ne sont pas évalués.', generator: 'Produit par', subjectVerified: 'Image vérifiée', subjectUnverified: 'Image annoncée, non vérifiée', evaluatedWith: 'Évalué avec {tool}, base du {date}',
  },
  importStatus: { received: 'Reçu, lecture en attente', accepted: 'Accepté', rejected: 'Refusé' },
  alerts: {
    title: 'Alertes', pending: 'À lire', all: 'Toutes', empty: 'Aucune alerte.', acknowledge: 'Marquer comme lue', acknowledged: 'Lue le {date}', closed: 'Problème disparu le {date}', acknowledgeHelp: 'Marquer une alerte comme lue ne corrige pas le problème : il reste dans le plan.',
    vulnerability: 'Nouvelle faille connue', vulnerability_summary: '{n} faille connue | {n} failles connues', vulnerability_summary_new: '{n} nouvelle faille connue | {n} nouvelles failles connues', support_ending: 'Bientôt plus maintenu', support_ended: 'N\'est plus maintenu', watch: 'La surveillance ne fonctionne plus', production: 'La version en production est touchée.', fixable: 'Une version corrigée existe.', eol: 'Fin de support : {date}.',
    watchTitle: 'Surveillance', watchHelp: 'Les versions connues sont réévaluées chaque fois qu\'une nouvelle base est installée, même sans changement du code.', catalogue: 'Catalogue des fins de support', catalogueMissing: 'Aucun catalogue installé : les fins de support sont inconnues.', catalogueAt: 'Dates du {date}', knowledgeAt: 'Base de vulnérabilités du {date}', knowledgeMissing: 'Aucune base de vulnérabilités connue', stale: 'Trop ancien', agentsOnline: '{n} agent en ligne | {n} agents en ligne', allow: 'Autoriser', interval: 'Le code est réanalysé au moins toutes les {n} heures.', noInterval: 'La réanalyse périodique du code est désactivée.', noPool: 'Aucun pool d\'agents : rien n\'est surveillé.',
    email: 'Recevoir les alertes par e-mail', emailUnavailable: 'Cette installation n\'a pas de serveur d\'envoi : les alertes restent visibles ici.', minimum: 'À partir de la gravité', saved: 'Préférence enregistrée.',
  },
  recalculation: { ready: 'Réévaluation active', not_allowed: 'Réévaluation non autorisée pour ce pool', no_agent: 'Aucun agent en ligne', unsupported: 'Agent trop ancien pour réévaluer' },
  ci: {
    title: 'Accès CI', help: 'Un jeton permet à votre CI d\'envoyer l\'inventaire d\'une image et d\'annoncer un déploiement, pour une seule application. Il ne permet rien d\'autre.', new: 'Nouveau jeton', empty: 'Aucun jeton.', abilities: 'Droits', expires: 'Expire le', lastUsed: 'Dernière utilisation', days: 'Durée en jours', revoke: 'Révoquer', revokeConfirm: 'La CI qui utilise « {name} » sera refusée immédiatement.', token: 'Jeton de la CI', tokenHelp: 'Ce jeton n\'est affiché qu\'une fois. Enregistrez-le comme variable masquée et protégée de votre CI, jamais dans le code.', copied: 'Jeton copié.', example: 'Commandes à placer dans la CI', pool: 'Pool qui lira les inventaires', poolHint: 'Il doit autoriser la réévaluation.', requirement: 'Il faut au moins une application et un pool d\'agents.',
  },
  ability: { 'sbom.write': 'Envoyer un inventaire', 'deployment.write': 'Annoncer un déploiement' },
  tokenStatus: { active: 'Actif', expired: 'Expiré', revoked: 'Révoqué' },
  resourceRole: { backend: 'Backend', frontend: 'Frontend', worker: 'Traitement', db: 'Base de données', other: 'Autre' },
  assessment: { not_evaluated: 'Non évalué', error: 'En erreur', stale: 'Périmé', partial: 'Partiel', complete: 'Couverture complète' },
  assessmentHelp: {
    not_evaluated: 'Aucune analyse enregistrée : rien ne peut être conclu.', error: 'Aucun résultat exploitable : rien ne peut être conclu.', stale: 'Analyse ou base de vulnérabilités trop ancienne : des failles récentes peuvent manquer.',
    partial: 'Certains éléments n\'ont pas été couverts : voir le détail de l\'analyse.', complete: 'Tout ce que le profil prévoit a été couvert. Cela ne signifie pas absence de risque.',
  },
  connections: {
    title: 'Connexions', new: 'Nouvelle connexion', empty: 'Aucune connexion. Déclarez votre GitLab ou votre GitHub pour pouvoir analyser un dépôt.', type: 'Hébergeur du code', url: 'Adresse', urlHint: 'https://gitlab.exemple.interne ou https://github.com, sans chemin ni identifiant', pool: 'Pool d\'agents', agentsReady: 'Agents prêts', verify: 'Vérifier', verifying: 'Vérification en cours',
    tokenHelp: {
      gitlab: 'Jeton à créer dans GitLab : droits « read_api » et « read_repository », rien d\'autre.',
      github: 'Jeton à créer dans GitHub : « Fine-grained token », limité à vos dépôts, avec le seul droit « Contents : Read-only ». Pour un dépôt public, aucun jeton n\'est nécessaire : supprimez la partie « credentials ».',
    },
    noSecret: 'Le jeton n\'est jamais saisi ici : il reste sur l\'agent, dans un fichier.', setup: 'Configuration de l\'agent', setupHelp: 'À ajouter à agent.yaml, puis redémarrer l\'agent. L\'agent ne lira que les dépôts listés dans « projects », même si le serveur en demande d\'autres.', copied: 'Configuration copiée.', lastVerified: 'Dernière vérification réussie',
    provider: 'Version de l\'hébergeur', token: 'Droits du jeton', expires: 'Expiration du jeton', noExpiry: 'Aucune ou inconnue', projects: 'Dépôts autorisés', patterns: 'Motifs autorisés', noAgent: 'Aucun agent en ligne n\'annonce cette connexion. Configurez-le avant de vérifier.', noPool: 'Créez d\'abord une zone et un pool dans « Agents ».',
  },
  connectionStatus: { unverified: 'Non vérifiée', verified: 'Vérifiée', failed: 'Échec de la vérification' },
  writeAccess: { none: 'Lecture seule', present: 'Écriture possible : remplacez ce jeton', unknown: 'Droits inconnus' },
  scans: {
    title: 'Analyse', list: 'Analyses', empty: 'Aucune analyse.', commit: 'Commit', requestedRef: 'Référence demandée', job: 'Mission technique', jobHelp: 'L\'exécution sur l\'agent s\'est-elle terminée ?', coverage: 'Complétude de l\'analyse', coverageHelp: 'Tout ce qui devait être examiné l\'a-t-il été ?', complianceHelp: 'L\'application respecte-t-elle les règles ? Aucune politique n\'existe encore.',
    scanners: 'Couverture par outil', scanner: 'Outil', covered: 'Écosystèmes couverts', uncovered: 'Non couverts', knowledge: 'Base utilisée', limits: 'Limites de cette analyse', partialCount: '{count}, couverture partielle', secretsScope: 'Exclus par l\'outil : historique Git, images, binaires et certains fichiers générés, dont package-lock.json et go.sum.', noLimit: 'Aucune limite signalée.', results: 'Résultats', new: 'Nouveaux constats', resolved: 'Constats résolus', unknown: 'Constats non revus, sans conclusion possible', evidence: 'Preuves', unavailable: 'Supprimé après sa durée de conservation', download: 'Télécharger', waiting: 'Le résultat n\'est pas encore enregistré.', noResult: 'Cette analyse n\'a produit aucun résultat. L\'état précédent de l\'application est conservé.',
  },
  scanStatus: { pending: 'En attente du résultat', ingested: 'Enregistré', rejected: 'Résultat refusé', failed: 'Enregistrement impossible', aborted: 'Sans résultat' },
  completeness: { complete: 'Complète', partial: 'Partielle', error: 'En erreur', none: 'Inconnue' },
  compliance: { not_evaluated: 'Non évaluée' },
  scanner: { trivy: 'Trivy (vulnérabilités)', syft: 'Syft (inventaire)', gitleaks: 'Gitleaks (secrets)', eol: 'Fin de support' },
  scannerStatus: { complete: 'Complet', partial: 'Partiel', error: 'En erreur', unsupported: 'Non évalué' },
  artifactKind: { inventory: 'Inventaire normalisé', sbom: 'SBOM CycloneDX' },
  warning: {
    trivy_not_completed: 'Trivy n\'a pas abouti : aucune conclusion sur les vulnérabilités.', syft_not_completed: 'Syft n\'a pas abouti : inventaire absent.', gitleaks_not_completed: 'Gitleaks n\'a pas abouti : aucune conclusion sur les secrets.',
    knowledge_stale: 'Base de vulnérabilités périmée.', lockfile_not_analysed: 'Un fichier de verrouillage n\'a pas pu être lu : ses dépendances manquent.', lockfiles_truncated: 'Trop de fichiers de verrouillage : liste incomplète.', platforms_truncated: 'Trop de socles détectés : liste incomplète.',
    submodule_skipped: 'Sous-modules non analysés.', symlink_skipped: 'Liens symboliques non suivis.', lfs_content_skipped: 'Contenus Git LFS non téléchargés.', path_skipped: 'Certains chemins ont été écartés.', eol_catalog_missing: 'L\'agent n\'évalue pas les fins de support : le serveur le fait dans le plan de maintenance.',
    repository_scanner_config_ignored: 'Le dépôt contient une configuration de scanner : elle a été ignorée.', sensitive_value_redacted: 'Une valeur sensible a été retirée du résultat.', token_can_write: 'Le jeton permet d\'écrire : remplacez-le par un jeton en lecture seule.', token_rights_unknown: 'Les droits du jeton n\'ont pas pu être déterminés.',
    anonymous_access: 'Connexion sans jeton : seuls les dépôts publics sont lisibles, et GitHub limite le nombre de lectures par heure.',
    project_unavailable: 'Un dépôt autorisé est inaccessible avec ce jeton.', projects_truncated: 'Liste de dépôts tronquée.',
  },
  components: { version: 'Version', ecosystem: 'Écosystème', locations: 'Trouvé dans', open: 'Vulnérabilités ouvertes', empty: 'Aucun élément détecté. Vérifiez la couverture de la dernière analyse.', eol: 'La fin de support de ces socles est indiquée dans le plan de maintenance.' },
  findings: {
    title: 'Constats', class: 'Type', severity: 'Gravité', rule: 'Identifiant', component: 'Composant', location: 'Emplacement', fixed: 'Correctif disponible', noFix: 'Aucun connu', application: 'Application', repository: 'Dépôt', empty: 'Aucun constat enregistré pour ces critères. Cela ne prouve pas l\'absence de risque.', fixable: 'Avec correctif disponible', allClasses: 'Tous les types', allSeverities: 'Toutes les gravités', allStatuses: 'Ouverts et résolus',
    firstSeen: 'Vu pour la première fois', lastSeen: 'Vu pour la dernière fois', resolvedAt: 'Résolu le', history: 'Historique des preuves', conclusion: 'Conclusion', aliases: 'Autres identifiants', knowledge: 'Base de vulnérabilités', secretValue: 'Valeur du secret : jamais transmise ni enregistrée. Ouvrez le fichier indiqué dans le dépôt.',
    secretResolved: '« Résolu » signifie que le secret n\'est plus dans la version analysée. Il reste dans l\'historique Git : révoquez-le s\'il ne l\'est pas déjà.', lastUnknown: 'La dernière analyse ne permet pas de conclure sur ce constat : il reste ouvert.',
  },
  findingClass: { cve: 'Vulnérabilité', secret: 'Secret' },
  findingStatus: { open: 'Ouvert', resolved: 'Résolu' },
  severity: { critical: 'Critique', high: 'Élevée', medium: 'Moyenne', low: 'Faible', unknown: 'Inconnue' },
  observation: { present: 'Présent', absent: 'Absent', unknown: 'Sans conclusion' },
  reason: {
    scanner_error: 'L\'outil n\'a pas abouti', coverage_partial: 'Couverture partielle ou base périmée', ecosystem_not_covered: 'Écosystème non couvert', scanner_older: 'Outil plus ancien ou non comparable', knowledge_older: 'Base plus ancienne', order_ambiguous: 'Analyses simultanées, ordre indéterminé',
  },
  criticality: { low: 'Faible', medium: 'Moyenne', high: 'Élevée', critical: 'Critique' },
  exposure: { public: 'Publique', internal: 'Interne', unknown: 'Inconnue' },
  agents: {
    title: 'Agents', zones: 'Zones', pools: 'Pools', newZone: 'Nouvelle zone', newPool: 'Nouveau pool', networkMode: 'Mode réseau', enroll: 'Enregistrer un agent', version: 'Version', lastSeen: 'Dernier contact', pool: 'Pool',
    capacity: 'Capacité', revoke: 'Révoquer', revokeConfirm: 'L\'agent {name} perdra immédiatement son accès. Ses missions en cours seront reprises par un autre agent.', token: 'Jeton d\'enregistrement',
    tokenHelp: 'Ce jeton n\'est affiché qu\'une fois. Il sert une seule fois et expire à {time}.', copy: 'Copier', copied: 'Jeton copié.', noZone: 'Créez d\'abord une zone, puis un pool.', noAgent: 'Aucun agent enregistré.', concurrency: 'Missions simultanées',
  },
  connectivity: { online: 'En ligne', offline: 'Hors ligne', never_seen: 'Jamais vu', revoked: 'Révoqué' },
  networkMode: { connected: 'Connecté', restricted: 'Restreint', airgap: 'Isolé' },
  jobs: {
    title: 'Missions', type: 'Type', executions: 'Exécutions', deliveries: 'Attributions', created: 'Créée', completed: 'Terminée', detail: 'Mission', cancel: 'Annuler la mission', cancelConfirm: 'Une mission en cours s\'arrête dès que l\'agent confirme, ou à l\'expiration de son bail.',
    cancelRequested: 'Annulation demandée, en attente de l\'agent.', generation: 'Génération', agent: 'Agent', claimed: 'Attribuée', finished: 'Fin', error: 'Erreur', lease: 'Bail jusqu\'à', nextTry: 'Prochaine tentative',
    notCompliance: '« Réussie » signifie que l\'exécution est terminée, pas que l\'application est conforme.', all: 'Tous les états', empty: 'Aucune mission.', noAttempt: 'Aucun agent n\'a encore pris cette mission.',
  },
  jobStatus: { pending: 'En attente', leased: 'Attribuée', running: 'En cours', retry_wait: 'Nouvel essai prévu', succeeded: 'Réussie', failed: 'Échouée', cancelled: 'Annulée', expired: 'Bail expiré' },
  errorCode: {
    WORKER_LOST: 'Agent perdu', DELIVERY_EXHAUSTED: 'Jamais démarrée malgré plusieurs attributions', CANCELLED: 'Annulée', AUTH_INVALID: 'Jeton Git refusé', TARGET_FORBIDDEN: 'Cible non autorisée sur l\'agent', LOCAL_POLICY_DENIED: 'Refusé par la configuration de l\'agent', LIMIT_EXCEEDED: 'Limite de taille ou de durée atteinte', INVALID_INPUT: 'Dépôt ou référence illisible',
    NETWORK_TIMEOUT: 'Hébergeur du code injoignable', TRANSIENT_STORAGE: 'Stockage ou lanceur de scanners indisponible', STORAGE_QUOTA_EXCEEDED: 'Quota de stockage atteint', SCANNER_MISSING: 'Outil absent', SCANNER_INCOMPATIBLE: 'Environnement d\'analyse insuffisamment sûr', SCANNER_FAILED: 'Outil en échec', SCANNER_TIMEOUT: 'Outil trop long', REPORT_INVALID: 'Rapport invalide',
    KNOWLEDGE_MISSING: 'Base de connaissances absente', KNOWLEDGE_STALE: 'Base périmée', CONTENT_SKIPPED: 'Contenu non analysé', LOCKFILE_NOT_ANALYSED: 'Fichier de verrouillage illisible', ECOSYSTEM_UNSUPPORTED: 'Écosystème non pris en charge', HOST_MISMATCH: 'L\'agent a vérifié une autre adresse que celle déclarée', INGESTION_FAILED: 'Enregistrement impossible',
    ARTIFACT_CORRUPTED: 'Preuve altérée', ARTIFACT_MISSING: 'Preuve manquante', INVENTORY_INVALID: 'Inventaire invalide', COVERAGE_INCONSISTENT: 'Couverture déclarée incohérente', SCHEMA_UNSUPPORTED: 'Version de contrat non prise en charge', SBOM_INVALID: 'Document illisible', SBOM_UNSUPPORTED: 'Format non pris en charge : CycloneDX JSON 1.4 à 1.7 attendu', SUBJECT_MISMATCH: 'Le document décrit une autre image', SCOPE_MISMATCH: 'Résultat hors du périmètre demandé', ATTEMPT_INVALID: 'Résultat d\'une mission non valide', KNOWLEDGE_DATE_INVALID: 'Date de base incohérente',
  },
};

export type Messages = typeof fr;
export const i18n = createI18n({ legacy: false, locale: 'fr', fallbackLocale: 'fr', messages: { fr } });

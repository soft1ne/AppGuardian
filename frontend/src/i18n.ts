import { createI18n } from 'vue-i18n';

// FR initial. Ajouter « en » = ajouter un dictionnaire de même forme.
const fr = {
  nav: { overview: 'Synthèse', applications: 'Applications', findings: 'Constats', connections: 'Connexions', agents: 'Agents', jobs: 'Missions', logout: 'Se déconnecter', menu: 'Ouvrir le menu', organization: 'Organisation' },
  login: { title: 'Connexion', email: 'Adresse e-mail', password: 'Mot de passe', submit: 'Se connecter' },
  common: { create: 'Créer', cancel: 'Annuler', close: 'Fermer', more: 'Afficher la suite', empty: 'Aucun élément.', retry: 'Réessayer', none: '—', name: 'Nom', slug: 'Identifiant court', createdAt: 'Créé le', status: 'État', confirm: 'Confirmer', reason: 'Motif', search: 'Rechercher', required: 'Champ requis' },
  errors: {
    INVALID_CREDENTIALS: 'Adresse e-mail ou mot de passe incorrect.', RATE_LIMITED: 'Trop de tentatives. Réessayez dans une minute.', CONFLICT: 'Cet élément existe déjà.',
    FORBIDDEN: 'Votre rôle ne permet pas cette action.', NOT_FOUND: 'Élément introuvable.', VALIDATION_FAILED: 'Certains champs sont invalides.', UNAVAILABLE: 'Service temporairement indisponible.',
    PROJECT_NOT_ALLOWED: 'Ce dépôt n\'est pas autorisé par la configuration de l\'agent.', CONNECTION_NOT_VERIFIED: 'Vérifiez d\'abord cette connexion.', JOB_TYPE_FORBIDDEN: 'Le pool choisi n\'autorise pas les analyses de dépôts.',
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
  resourceRole: { backend: 'Backend', frontend: 'Frontend', worker: 'Traitement', db: 'Base de données', other: 'Autre' },
  assessment: { not_evaluated: 'Non évalué', error: 'En erreur', stale: 'Périmé', partial: 'Partiel', complete: 'Couverture complète' },
  assessmentHelp: {
    not_evaluated: 'Aucune analyse enregistrée : rien ne peut être conclu.', error: 'Aucun résultat exploitable : rien ne peut être conclu.', stale: 'Analyse ou base de vulnérabilités trop ancienne : des failles récentes peuvent manquer.',
    partial: 'Certains éléments n\'ont pas été couverts : voir le détail de l\'analyse.', complete: 'Tout ce que le profil prévoit a été couvert. Cela ne signifie pas absence de risque.',
  },
  connections: {
    title: 'Connexions', new: 'Nouvelle connexion', empty: 'Aucune connexion. Déclarez votre GitLab pour pouvoir analyser un dépôt.', url: 'Adresse de GitLab', urlHint: 'https://gitlab.exemple.interne, sans chemin ni identifiant', pool: 'Pool d\'agents', agentsReady: 'Agents prêts', verify: 'Vérifier', verifying: 'Vérification en cours',
    noSecret: 'Le jeton GitLab n\'est jamais saisi ici : il reste sur l\'agent, dans un fichier.', setup: 'Configuration de l\'agent', setupHelp: 'À ajouter à agent.yaml, puis redémarrer l\'agent. L\'agent ne lira que les dépôts listés dans « projects », même si le serveur en demande d\'autres.', copied: 'Configuration copiée.', lastVerified: 'Dernière vérification réussie',
    provider: 'Version de GitLab', token: 'Droits du jeton', expires: 'Expiration du jeton', noExpiry: 'Aucune ou inconnue', projects: 'Dépôts autorisés', patterns: 'Motifs autorisés', noAgent: 'Aucun agent en ligne n\'annonce cette connexion. Configurez-le avant de vérifier.', noPool: 'Créez d\'abord une zone et un pool dans « Agents ».',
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
    submodule_skipped: 'Sous-modules non analysés.', symlink_skipped: 'Liens symboliques non suivis.', lfs_content_skipped: 'Contenus Git LFS non téléchargés.', path_skipped: 'Certains chemins ont été écartés.', eol_catalog_missing: 'Fin de support des socles non évaluée : catalogue absent.',
    repository_scanner_config_ignored: 'Le dépôt contient une configuration de scanner : elle a été ignorée.', sensitive_value_redacted: 'Une valeur sensible a été retirée du résultat.', token_can_write: 'Le jeton permet d\'écrire : remplacez-le par un jeton en lecture seule.', token_rights_unknown: 'Les droits du jeton n\'ont pas pu être déterminés.',
    project_unavailable: 'Un dépôt autorisé est inaccessible avec ce jeton.', projects_truncated: 'Liste de dépôts tronquée.',
  },
  components: { version: 'Version', ecosystem: 'Écosystème', locations: 'Trouvé dans', open: 'Vulnérabilités ouvertes', empty: 'Aucun élément détecté. Vérifiez la couverture de la dernière analyse.', eol: 'La fin de support de ces socles n\'est pas évaluée dans cette version.' },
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
    WORKER_LOST: 'Agent perdu', DELIVERY_EXHAUSTED: 'Jamais démarrée malgré plusieurs attributions', CANCELLED: 'Annulée', AUTH_INVALID: 'Jeton GitLab refusé', TARGET_FORBIDDEN: 'Cible non autorisée sur l\'agent', LOCAL_POLICY_DENIED: 'Refusé par la configuration de l\'agent', LIMIT_EXCEEDED: 'Limite de taille ou de durée atteinte', INVALID_INPUT: 'Dépôt ou référence illisible',
    NETWORK_TIMEOUT: 'GitLab injoignable', TRANSIENT_STORAGE: 'Stockage ou lanceur de scanners indisponible', STORAGE_QUOTA_EXCEEDED: 'Quota de stockage atteint', SCANNER_MISSING: 'Outil absent', SCANNER_INCOMPATIBLE: 'Environnement d\'analyse insuffisamment sûr', SCANNER_FAILED: 'Outil en échec', SCANNER_TIMEOUT: 'Outil trop long', REPORT_INVALID: 'Rapport invalide',
    KNOWLEDGE_MISSING: 'Base de connaissances absente', KNOWLEDGE_STALE: 'Base périmée', CONTENT_SKIPPED: 'Contenu non analysé', LOCKFILE_NOT_ANALYSED: 'Fichier de verrouillage illisible', ECOSYSTEM_UNSUPPORTED: 'Écosystème non pris en charge', HOST_MISMATCH: 'L\'agent a vérifié une autre adresse que celle déclarée', INGESTION_FAILED: 'Enregistrement impossible',
    ARTIFACT_CORRUPTED: 'Preuve altérée', ARTIFACT_MISSING: 'Preuve manquante', INVENTORY_INVALID: 'Inventaire invalide', COVERAGE_INCONSISTENT: 'Couverture déclarée incohérente', SCHEMA_UNSUPPORTED: 'Version de contrat non prise en charge',
  },
};

export type Messages = typeof fr;
export const i18n = createI18n({ legacy: false, locale: 'fr', fallbackLocale: 'fr', messages: { fr } });

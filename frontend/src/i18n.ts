import { createI18n } from 'vue-i18n';

// FR initial. Ajouter « en » = ajouter un dictionnaire de même forme.
const fr = {
  nav: { overview: 'Synthèse', applications: 'Applications', agents: 'Agents', jobs: 'Missions', logout: 'Se déconnecter', menu: 'Ouvrir le menu', organization: 'Organisation' },
  login: { title: 'Connexion', email: 'Adresse e-mail', password: 'Mot de passe', submit: 'Se connecter' },
  common: { create: 'Créer', cancel: 'Annuler', close: 'Fermer', more: 'Afficher la suite', empty: 'Aucun élément.', retry: 'Réessayer', none: '—', name: 'Nom', slug: 'Identifiant court', createdAt: 'Créé le', status: 'État', confirm: 'Confirmer', reason: 'Motif', search: 'Rechercher', required: 'Champ requis' },
  errors: {
    INVALID_CREDENTIALS: 'Adresse e-mail ou mot de passe incorrect.', RATE_LIMITED: 'Trop de tentatives. Réessayez dans une minute.', CONFLICT: 'Cet élément existe déjà.',
    FORBIDDEN: 'Votre rôle ne permet pas cette action.', NOT_FOUND: 'Élément introuvable.', VALIDATION_FAILED: 'Certains champs sont invalides.', UNAVAILABLE: 'Service temporairement indisponible.',
    VERSION_CONFLICT: 'Élément modifié par quelqu\'un d\'autre. Rechargez la page.', ORGANIZATION_SUSPENDED: 'Cette organisation est suspendue.', NETWORK: 'Le serveur ne répond pas.', unknown: 'Erreur inattendue ({code}).', reference: 'Référence : {id}',
  },
  overview: {
    title: 'Synthèse', assessmentTitle: 'Risque et conformité : non évalués', assessment: 'Aucune analyse n\'a été faite. L\'absence de résultat ne signifie pas que le parc est sain.',
    applications: 'Applications', environments: 'Environnements', online: 'Agents en ligne', offline: 'Agents hors ligne', jobs: 'Missions par état', noJobs: 'Aucune mission.',
  },
  applications: {
    title: 'Applications', new: 'Nouvelle application', criticality: 'Criticité', exposure: 'Exposition', environments: 'Environnements', zone: 'Zone', kind: 'Type', evidence: 'Versions et preuves',
    source: 'Source', build: 'Build', runtime: 'Runtime', notObserved: 'Non observé', notEvaluated: 'Non évalué', archived: 'Archivée', empty: 'Aucune application. Créez-en une pour commencer le suivi.', slugHint: 'Minuscules, chiffres et tirets',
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
    title: 'Missions', type: 'Type', attempts: 'Tentatives', created: 'Créée', completed: 'Terminée', detail: 'Mission', cancel: 'Annuler la mission', cancelConfirm: 'Une mission en cours s\'arrête dès que l\'agent confirme, ou à l\'expiration de son bail.',
    cancelRequested: 'Annulation demandée, en attente de l\'agent.', generation: 'Génération', agent: 'Agent', claimed: 'Attribuée', finished: 'Fin', error: 'Erreur', lease: 'Bail jusqu\'à', nextTry: 'Prochaine tentative',
    notCompliance: '« Réussie » signifie que l\'exécution est terminée, pas que l\'application est conforme.', all: 'Tous les états', empty: 'Aucune mission.', noAttempt: 'Aucun agent n\'a encore pris cette mission.',
  },
  jobStatus: { pending: 'En attente', leased: 'Attribuée', running: 'En cours', retry_wait: 'Nouvel essai prévu', succeeded: 'Réussie', failed: 'Échouée', cancelled: 'Annulée', expired: 'Bail expiré' },
  errorCode: { WORKER_LOST: 'Agent perdu', CANCELLED: 'Annulée' },
};

export type Messages = typeof fr;
export const i18n = createI18n({ legacy: false, locale: 'fr', fallbackLocale: 'fr', messages: { fr } });

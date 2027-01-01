const formatter = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'short', timeStyle: 'medium' });
export const dateTime = (value: string | null | undefined): string => (value ? formatter.format(new Date(value)) : '—');

export type Tone = 'positive' | 'negative' | 'warning' | 'info' | 'neutral';
const TONES: Record<string, Tone> = {
  succeeded: 'positive', online: 'positive', failed: 'negative', expired: 'negative', revoked: 'negative', offline: 'warning', retry_wait: 'warning', leased: 'info', running: 'info',
};
/** Tout état non listé (inconnu, non évalué…) est neutre : jamais vert par défaut. */
export const toneOf = (status: string): Tone => TONES[status] ?? 'neutral';

import { useI18n } from 'vue-i18n';

/** Libellés de codes venus de l'agent ou du serveur : un code inconnu est affiché tel quel, jamais masqué. */
export function useLabels() {
  const { t, te } = useI18n();
  const label = (group: string, code: string | null | undefined): string => (code ? (te(`${group}.${code}`) ? t(`${group}.${code}`) : code) : '');
  const gap = (g: { code: string; detail: string | null }): string => (g.detail === null ? label('gap', g.code) : t('plan.gapDetail', { gap: label('gap', g.code), detail: label('limit', g.detail) }));
  return { correction: (code: string) => label('correctionReason', code), obstacle: (code: string) => label('obstacle', code), completeness: (code: string) => label('completeness', code), gap, rule: (code: string) => label('rule', code), limit: (code: string) => label('limit', code), error: (code: string | null | undefined) => label('errorCode', code), warning: (code: string) => label('warning', code), reason: (code: string | null | undefined) => label('reason', code) };
}

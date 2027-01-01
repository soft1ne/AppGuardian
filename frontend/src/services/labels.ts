import { useI18n } from 'vue-i18n';

/** Libellés de codes venus de l'agent ou du serveur : un code inconnu est affiché tel quel, jamais masqué. */
export function useLabels() {
  const { t, te } = useI18n();
  const label = (group: string, code: string | null | undefined): string => (code ? (te(`${group}.${code}`) ? t(`${group}.${code}`) : code) : '');
  return { error: (code: string | null | undefined) => label('errorCode', code), warning: (code: string) => label('warning', code), reason: (code: string | null | undefined) => label('reason', code) };
}

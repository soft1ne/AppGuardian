import { useI18n } from 'vue-i18n';
import type { MaintenanceAction } from './api';
import { day } from './format';

/** Une action dite en une phrase. Sans correction connue, on ne demande jamais de mettre à jour. */
export function useActionText() {
  const { t } = useI18n();
  function title(a: MaintenanceAction): string {
    const name = a.target?.label ?? '';
    switch (a.kind) {
      case 'upgrade_package': return a.rules.includes('no_fix_published') ? t('action.watch_package', { name }) : a.target?.to ? t('action.upgrade_package', { name, to: a.target.to }) : t('action.upgrade_package_unknown', { name });
      case 'upgrade_system': return t(a.rules.includes('no_fix_published') ? 'action.watch_system' : 'action.upgrade_system', { name });
      case 'upgrade_runtime': return t(a.rules.includes('support_ended') ? 'action.runtime_ended' : 'action.runtime_ending', { name, from: a.target?.from.join(', ') ?? '', date: day(a.due_at) });
      case 'redeploy': return t('action.redeploy', { name });
      case 'replace_secret': return t('action.replace_secret', { n: a.vulnerabilities }, a.vulnerabilities);
      case 'provide_evidence': return t(`action.${a.rules[0] ?? 'source_not_scanned'}`);
      case 'restore_watch': return t('action.restore_watch');
    }
  }
  const advice = (a: MaintenanceAction): string => t(a.rules.includes('no_fix_published') ? 'advice.watch' : `advice.${a.kind}`);
  const place = (p: MaintenanceAction['places'][number]): string => {
    const where = p.scope === 'code' ? t('plan.inCode', { name: p.name }) : `${t(`environmentKind.${p.environment_kind ?? 'other'}`)} (${p.name}${p.component ? ` / ${p.component}` : ''})`;
    return p.versions.length ? `${where} : ${p.versions.join(', ')}` : where;
  };
  return { title, advice, place };
}

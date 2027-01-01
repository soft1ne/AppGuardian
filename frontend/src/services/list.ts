import { ref, type Ref } from 'vue';
import type { Page } from './api';

/** Liste paginée par curseur. Une réponse dépassée par un nouveau filtre est ignorée. */
export function usePagedList<T>(fetchPage: (cursor: string | null) => Promise<Page<T>>) {
  const items = ref([]) as Ref<T[]>;
  const cursor = ref<string | null>(null);
  const loading = ref(false);
  const error = ref<unknown>(null);
  let generation = 0;
  async function load(next: boolean): Promise<void> {
    const current = ++generation;
    loading.value = true;
    error.value = null;
    try {
      const page = await fetchPage(next ? cursor.value : null);
      if (current !== generation) return;
      items.value = next ? [...items.value, ...page.data] : page.data;
      cursor.value = page.meta.next_cursor;
    } catch (e) {
      if (current === generation) error.value = e;
    } finally {
      if (current === generation) loading.value = false;
    }
  }
  return { items, cursor, loading, error, reload: () => load(false), more: () => load(true) };
}

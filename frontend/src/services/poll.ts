import { onScopeDispose } from 'vue';

/** Interrogation avec recul progressif ; s'arrête quand step() retourne false ou quand la vue disparaît. */
export function usePolling(step: () => Promise<boolean>, { initial = 2000, max = 15_000 } = {}): { start: () => void; stop: () => void } {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let run = 0;
  const stop = (): void => { run++; clearTimeout(timer); };
  const start = (): void => {
    stop();
    const current = run;
    let delay = initial;
    const tick = async (): Promise<void> => {
      const again = await step().catch(() => true);
      if (!again || current !== run) return;
      delay = Math.min(delay * 1.5, max);
      timer = setTimeout(tick, delay);
    };
    timer = setTimeout(tick, delay);
  };
  onScopeDispose(stop);
  return { start, stop };
}

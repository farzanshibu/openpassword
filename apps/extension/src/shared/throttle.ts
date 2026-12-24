/**
 * For looking at a page again when it changes: runs `fn` at most once per `ms` however often it's triggered, and less
 * often when looking is slow, so a page that changes all the time (a chart, a chat, a huge table) isn't slowed down.
 */
export function throttled(fn: () => void | Promise<void>, ms: number, opts: { share?: number; max?: number; now?: () => number } = {}): (() => void) & { stop: () => void } {
  // looking may take up to `share` of the time
  const { share = 0.05, max = 15_000, now = () => performance.now() } = opts;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let running = false;
  let again = false;
  let wait = ms;
  let stopped = false;
  const run = async () => {
    timer = null;
    running = true;
    const start = now();
    try {
      const r = fn();
      // (only the work in the page counts, not waiting for an answer)
      wait = Math.min(max, Math.max(ms, (now() - start) / share));
      await r;
    } catch {
      /* the next change tries again */
    } finally {
      running = false;
      if (again) trigger();
    }
  };
  const trigger = () => {
    if (stopped || timer !== null) return;
    if (running) {
      again = true;
      return;
    }
    again = false;
    timer = setTimeout(() => void run(), wait);
  };
  return Object.assign(trigger, {
    stop() {
      stopped = true;
      if (timer !== null) clearTimeout(timer);
      timer = null;
    },
  });
}

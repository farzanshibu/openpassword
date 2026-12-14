"use client";
/**
 * Activity outside the page (e.g. the desktop app reporting that the person is using the computer) that should
 * count for the in-window auto-lock timer. The auto-lock hook subscribes; noteActivity() resets its clock.
 */
const listeners = new Set<() => void>();

export function onActivity(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function noteActivity() {
  for (const fn of listeners) fn();
}

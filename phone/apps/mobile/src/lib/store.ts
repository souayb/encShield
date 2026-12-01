// A tiny external store (the same pattern as the desktop app): module state plus
// useSyncExternalStore, so any screen can read it and background work can update it.

import { useSyncExternalStore } from 'react';

export function createStore<T>(initial: T) {
  let state = initial;
  const listeners = new Set<() => void>();
  const subscribe = (l: () => void) => {
    listeners.add(l);
    return () => {
      listeners.delete(l);
    };
  };
  return {
    get: () => state,
    set(patch: Partial<T>) {
      state = { ...state, ...patch };
      listeners.forEach((l) => l());
    },
    use<S>(select: (s: T) => S): S {
      return useSyncExternalStore(subscribe, () => select(state));
    },
  };
}

import { useSyncExternalStore } from "react";

let entries = [];
let nextId = 1;
const listeners = new Set();

function emit() {
  entries = [...entries];
  listeners.forEach((l) => l());
}

export function addEntry(entry) {
  const id = nextId++;
  entries.push({ id, ...entry });
  emit();
  return id;
}

export function updateEntry(id, patch) {
  entries = entries.map((e) => (e.id === id ? { ...e, ...patch } : e));
  emit();
}

export function clearEntries() {
  entries = [];
  emit();
}

export function useHttpLog() {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => entries,
  );
}

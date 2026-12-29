import { create } from "zustand";

export type ToastKind = "success" | "error" | "info";

export interface ToastItem {
  id: number;
  kind: ToastKind;
  title: string;
  message?: string;
}

export const TOAST_MAX = 2;
export const TOAST_TTL_MS = 3000;

interface ToastState {
  toasts: ToastItem[];
  push: (toast: Omit<ToastItem, "id">) => number;
  dismiss: (id: number) => void;
}

let nextId = 1;

export const useToastStore = create<ToastState>((set) => ({
  toasts: [],
  push: (toast) => {
    const id = nextId++;
    set((state) => {
      const withoutSameKind = state.toasts.filter((item) => item.kind !== toast.kind);
      return { toasts: [...withoutSameKind, { ...toast, id }].slice(-TOAST_MAX) };
    });
    return id;
  },
  dismiss: (id) => set((state) => ({ toasts: state.toasts.filter((t) => t.id !== id) })),
}));

export function toast(kind: ToastKind, title: string, message?: string): void {
  useToastStore.getState().push({ kind, title, message });
}

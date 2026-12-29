import { create } from "zustand";

export type ToastKind = "success" | "error" | "info" | "warning";

export interface ToastItem {
  id: number;
  kind: ToastKind;
  title: string;
  message?: string;
  closing?: boolean;
}

interface ToastState {
  toasts: ToastItem[];
  push: (kind: ToastKind, title: string, message?: string) => number;
  dismiss: (id: number) => void;
}

let counter = 0;

export const useToastStore = create<ToastState>((set, get) => ({
  toasts: [],
  push(kind, title, message) {
    counter += 1;
    const id = counter;
    const item: ToastItem = { id, kind, title, message };
    set({ toasts: [...get().toasts.slice(-3), item] });
    window.setTimeout(() => {
      set({ toasts: get().toasts.map((t) => (t.id === id ? { ...t, closing: true } : t)) });
      window.setTimeout(() => {
        set({ toasts: get().toasts.filter((t) => t.id !== id) });
      }, 180);
    }, 4500);
    return id;
  },
  dismiss(id) {
    set({ toasts: get().toasts.map((t) => (t.id === id ? { ...t, closing: true } : t)) });
    window.setTimeout(() => {
      set({ toasts: get().toasts.filter((t) => t.id !== id) });
    }, 180);
  },
}));

export const toast = {
  success: (title: string, message?: string) => useToastStore.getState().push("success", title, message),
  error: (title: string, message?: string) => useToastStore.getState().push("error", title, message),
  info: (title: string, message?: string) => useToastStore.getState().push("info", title, message),
  warning: (title: string, message?: string) => useToastStore.getState().push("warning", title, message),
};

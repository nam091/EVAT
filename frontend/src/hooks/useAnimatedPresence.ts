import { useEffect, useRef, useState } from "react";

export interface AnimatedPresenceOptions {
  duration?: number;
  exitDuration?: number;
}

export function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function useAnimatedPresence(open: boolean, options: AnimatedPresenceOptions = {}) {
  const { duration = 180, exitDuration = duration } = options;
  const reduced = prefersReducedMotion();
  const [mounted, setMounted] = useState(open);
  const [visible, setVisible] = useState(open && reduced);
  const enterTimer = useRef<number | null>(null);
  const exitTimer = useRef<number | null>(null);

  useEffect(() => {
    if (enterTimer.current) {
      window.clearTimeout(enterTimer.current);
      enterTimer.current = null;
    }
    if (exitTimer.current) {
      window.clearTimeout(exitTimer.current);
      exitTimer.current = null;
    }
    if (open) {
      setMounted(true);
      if (reduced) {
        setVisible(true);
        return;
      }
      enterTimer.current = window.setTimeout(() => setVisible(true), 0);
      return () => {
        if (enterTimer.current) window.clearTimeout(enterTimer.current);
      };
    }
    setVisible(false);
    if (reduced) {
      setMounted(false);
      return;
    }
    if (!mounted) return;
    exitTimer.current = window.setTimeout(() => setMounted(false), exitDuration);
    return () => {
      if (exitTimer.current) window.clearTimeout(exitTimer.current);
    };
  }, [open, reduced, exitDuration, mounted]);

  return { mounted, visible, reducedMotion: reduced, duration };
}

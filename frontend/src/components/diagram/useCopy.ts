import { useEffect, useRef, useState } from "react";

export function useCopy(timeout = 1500) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);
  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);
  const copy = (key: string, value: string) => {
    try {
      void navigator.clipboard?.writeText(value);
    } catch {
      // clipboard may be unavailable in non-secure contexts
    }
    setCopiedKey(key);
    if (timerRef.current) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setCopiedKey(null), timeout);
  };
  return { copiedKey, copy };
}

import { createContext, useContext, useMemo, useState, type ReactNode } from "react";

interface FocusModeContextValue {
  focusMode: boolean;
  setFocusMode: (value: boolean) => void;
}

const FocusModeContext = createContext<FocusModeContextValue>({
  focusMode: false,
  setFocusMode: () => undefined,
});

export function FocusModeProvider({ children }: { children: ReactNode }) {
  const [focusMode, setFocusMode] = useState(false);
  const value = useMemo(() => ({ focusMode, setFocusMode }), [focusMode]);
  return <FocusModeContext.Provider value={value}>{children}</FocusModeContext.Provider>;
}

export function useFocusMode(): FocusModeContextValue {
  return useContext(FocusModeContext);
}

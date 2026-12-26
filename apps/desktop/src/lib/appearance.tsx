import { createContext, useContext, type ReactNode } from "react";
import { useAppearance, type Appearance } from "@locksmith-hq/ui/appearance";

type Choice = readonly [Appearance, (value: Appearance) => void];

const Shared = createContext<Choice>(["system", () => {}]);

/** Light, dark or the computer's setting, held once for the window: two copies would undo each other. */
export function AppearanceProvider({ children }: { children: ReactNode }) {
  return <Shared value={useAppearance({ storageKey: "locksmith.appearance" })}>{children}</Shared>;
}

export const useSharedAppearance = () => useContext(Shared);

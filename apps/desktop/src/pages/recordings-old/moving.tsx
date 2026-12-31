// How Recordings moves, beside what comes in on top, which is the kit's (`useArrivals`): what is opened fades in, and a
// line unfolds. It is short, it never makes the user wait, and it is off for one who asked the system for less motion.
import type { ReactNode } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";

const EASE = [0.2, 0, 0, 1] as const;

/** What takes the place of something else, such as another recording. */
export function Appears({ children, className }: { children: ReactNode; className?: string }) {
  const still = useReducedMotion();
  return (
    <motion.div
      className={className}
      initial={still ? false : { opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: EASE }}
    >
      {children}
    </motion.div>
  );
}

/** What a line holds, while it is open. */
export function Unfolds({ open, children }: { open: boolean; children: ReactNode }) {
  const still = useReducedMotion();
  const shut = { height: 0, opacity: 0 };
  return (
    <AnimatePresence initial={false}>
      {open && (
        <motion.div
          className="overflow-hidden"
          initial={still ? false : shut}
          animate={{ height: "auto", opacity: 1 }}
          exit={shut}
          transition={{ duration: still ? 0 : 0.2, ease: EASE }}
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  );
}

import { create } from "zustand";

type Decision = "approved" | "dismissed";

interface ActionsState {
  decisions: Record<string, Decision>;
  decide: (investigationId: string, index: number, decision: Decision) => void;
  clear: (investigationId: string, index: number) => void;
  reset: (investigationId: string) => void;
  get: (investigationId: string, index: number) => Decision | undefined;
}

function key(investigationId: string, index: number): string {
  return `${investigationId}:${index}`;
}

export const useActionsStore = create<ActionsState>((set, get) => ({
  decisions: {},

  decide(investigationId, index, decision) {
    set((state) => ({
      decisions: { ...state.decisions, [key(investigationId, index)]: decision },
    }));
  },

  clear(investigationId, index) {
    set((state) => {
      const next = { ...state.decisions };
      delete next[key(investigationId, index)];
      return { decisions: next };
    });
  },

  reset(investigationId) {
    set((state) => {
      const next: Record<string, Decision> = {};
      for (const [entryKey, value] of Object.entries(state.decisions)) {
        if (!entryKey.startsWith(`${investigationId}:`)) {
          next[entryKey] = value;
        }
      }
      return { decisions: next };
    });
  },

  get(investigationId, index) {
    return get().decisions[key(investigationId, index)];
  },
}));

export function useActionDecision(
  investigationId: string,
  index: number,
): Decision | undefined {
  return useActionsStore(
    (state) => state.decisions[key(investigationId, index)],
  );
}

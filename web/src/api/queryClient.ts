import { MutationCache, QueryCache, QueryClient } from "@tanstack/react-query";
import { reportFailure, reportSuccess } from "./connection";

/** Polling interval for live screens. TanStack Query never starts a new
 *  fetch for a query while the previous one is still running. */
export const POLL_MS = 5_000;

export const queryClient = new QueryClient({
  queryCache: new QueryCache({
    onSuccess: () => reportSuccess(),
    onError: (e) => reportFailure(e),
  }),
  mutationCache: new MutationCache(),
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 2_000,
      refetchOnWindowFocus: true,
    },
  },
});

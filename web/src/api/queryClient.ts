import { MutationCache, QueryCache, QueryClient } from "@tanstack/react-query";
import { isUnauthorized } from "./client";
import { reportFailure, reportSuccess } from "./connection";

/** Polling interval for live screens. TanStack Query never starts a new
 *  fetch for a query while the previous one is still running. */
export const POLL_MS = 5_000;

export const queryClient: QueryClient = new QueryClient({
  queryCache: new QueryCache({
    onSuccess: () => reportSuccess(),
    onError: (e, query) => {
      if (isUnauthorized(e)) {
        // The server answered, the session is just gone: re-check who we
        // are, which sends the app to the login screen.
        reportSuccess();
        if (query.queryKey[0] !== "me") void queryClient.invalidateQueries({ queryKey: ["me"] });
        return;
      }
      reportFailure(e);
    },
  }),
  mutationCache: new MutationCache(),
  defaultOptions: {
    queries: {
      retry: (n, e) => !isUnauthorized(e) && n < 1,
      staleTime: 2_000,
      refetchOnWindowFocus: true,
    },
  },
});

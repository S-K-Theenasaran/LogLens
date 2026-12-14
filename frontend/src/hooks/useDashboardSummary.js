import { useEffect, useRef, useState } from "react";

import { getHistory } from "./usePagedHistory";


export default function useDashboardSummary(
  severityLevels,
  latestLogId,
  incidents
) {

  const filterKey =
    [...severityLevels].sort().join(",");

  const [result, setResult] = useState(null);

  const [error, setError] = useState("");

  const refreshRef = useRef(null);


  useEffect(() => {

    const controller = new AbortController();

    let cancelled = false;
    let inFlight = false;
    let pending = false;
    let timer = null;

    setError("");


    async function loadSummary() {

      if (cancelled) return;

      inFlight = true;

      try {

        const params = new URLSearchParams({
          severity: filterKey,
        });

        const data = await getHistory(
          `dashboard/summary?${params}`,
          controller.signal
        );

        if (!cancelled) {

          setResult({
            filterKey,
            data,
          });

          setError("");
        }

      } catch (err) {

        if (
          !cancelled &&
          err.name !== "AbortError"
        ) {
          setError(err.message);
        }

      } finally {

        inFlight = false;

        if (!cancelled && pending) {
          pending = false;
          scheduleRefresh();
        }
      }
    }


    function scheduleRefresh() {

      if (cancelled) return;

      if (inFlight) {
        pending = true;
        return;
      }

      if (timer !== null) return;

      timer = setTimeout(() => {

        timer = null;

        loadSummary();

      }, 500);
    }


    refreshRef.current = scheduleRefresh;

    loadSummary();


    return () => {

      cancelled = true;

      controller.abort();

      if (timer !== null) {
        clearTimeout(timer);
      }

      refreshRef.current = null;
    };

  }, [filterKey]);


  // Update statistics when incoming events arrive.
  useEffect(() => {

    refreshRef.current?.();

  }, [latestLogId, incidents]);


  const summary =
    result?.filterKey === filterKey
      ? result.data
      : null;


  return {
    summary,
    loading: summary === null && !error,
    error,
    retry: () => refreshRef.current?.(),
  };
}
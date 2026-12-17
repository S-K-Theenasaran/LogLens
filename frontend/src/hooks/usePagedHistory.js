import { useEffect, useRef, useState } from "react";

const API_URL =
  (import.meta.env.VITE_API_URL ?? "http://localhost:8000").replace(/\/+$/, "");


export async function getHistory(path, signal) {

  const response = await fetch(
    `${API_URL.replace(/\/$/, "")}/api/${path}`,
    {
      credentials: "include",
      signal,
    }
  );

  if (!response.ok) {
    throw new Error(
      `Unable to retrieve records (${response.status})`
    );
  }

  return response.json();
}

export default function usePagedHistory(
  endpoint,
  pageSize,
  enabled,
  revision,
  refreshOlderPages = false,
  severityLevels = null
) {

  const filterKey =
    severityLevels === null
      ? null
      : [...severityLevels].sort().join(",");


  const [query, setQuery] = useState({
    page: 1,
    snapshot: null,
    filterKey,
  });

  const [data, setData] = useState(null);

  const [loading, setLoading] = useState(false);

  const [error, setError] = useState("");

  const refreshRef = useRef(null);

  const previousRevision = useRef(revision);


  // ========================================
  // RESET PAGINATION WHEN FILTERS CHANGE
  // ========================================

  const page =
    query.filterKey === filterKey
      ? query.page
      : 1;

  const snapshot =
    query.filterKey === filterKey
      ? query.snapshot
      : null;


  // Never display results from an old filter.

  const currentData =
    data?.filterKey === filterKey &&
    data?.page === page
      ? data
      : null;


  // ========================================
  // RETRIEVE PAGINATED DATABASE RECORDS
  // ========================================

  useEffect(() => {

    if (!enabled) return;

    const controller = new AbortController();

    let cancelled = false;

    let inFlight = false;

    let pendingRefresh = false;

    let timer = null;


    async function load() {

      if (cancelled) return;

      inFlight = true;

      setLoading(true);

      setError("");


      const params = new URLSearchParams({
        page: String(page),
        page_size: String(pageSize),
      });


      if (snapshot) {
        params.set("snapshot", snapshot);
      }


      // Apply selected severity preferences.
      // Empty selection hides all error severities.

      if (filterKey !== null) {
        params.set("severity", filterKey);
      }


      try {

        const result = await getHistory(
          `${endpoint}?${params}`,
          controller.signal
        );


        if (!cancelled) {

          setData({
            ...result,
            filterKey,
          });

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


        if (!cancelled) {

          setLoading(false);


          if (pendingRefresh) {

            pendingRefresh = false;

            scheduleRefresh();

          }

        }

      }

    }


    // ======================================
    // BATCH HISTORY REFRESH REQUESTS
    // ======================================

    function scheduleRefresh() {

      if (cancelled) return;


      if (inFlight) {

        pendingRefresh = true;

        return;

      }


      if (timer !== null) return;


      timer = setTimeout(() => {

        timer = null;

        load();

      }, 500);

    }


    refreshRef.current = scheduleRefresh;

    load();


    return () => {

      cancelled = true;

      controller.abort();


      if (timer !== null) {
        clearTimeout(timer);
      }


      refreshRef.current = null;

    };

  }, [
    endpoint,
    pageSize,
    enabled,
    page,
    snapshot,
    filterKey,
    query,
  ]);


  // ========================================
  // RESET PAGE AFTER PREFERENCE CHANGES
  // ========================================

  useEffect(() => {

    if (query.filterKey !== filterKey) {

      setQuery({
        page: 1,
        snapshot: null,
        filterKey,
      });

    }

  }, [filterKey, query.filterKey]);


  // ========================================
  // REFRESH WHEN LIVE EVENTS ARRIVE
  // ========================================

  useEffect(() => {

    if (
      previousRevision.current === revision
    ) {
      return;
    }


    previousRevision.current = revision;


    if (
      enabled &&
      (page === 1 || refreshOlderPages)
    ) {

      refreshRef.current?.();

    }

  }, [
    revision,
    enabled,
    page,
    refreshOlderPages,
  ]);


  // ========================================
  // PAGINATION NAVIGATION
  // ========================================

  function first() {

    setData(null);

    setQuery({
      page: 1,
      snapshot: null,
      filterKey,
    });

  }


  function next() {

    if (
      !currentData ||
      page >= currentData.totalPages
    ) {
      return;
    }


    setData(null);


    setQuery({
      page: page + 1,
      snapshot: currentData.snapshot,
      filterKey,
    });

  }


  function previous() {

    if (!currentData || page <= 1) {
      return;
    }


    const target = page - 1;


    setData(null);


    setQuery({

      page: target,

      snapshot:
        target === 1
          ? null
          : currentData.snapshot,

      filterKey,

    });

  }


  // ========================================
  // RETURN PAGINATION AND STATISTICS
  // ========================================

  return {

    items: currentData?.items ?? [],

    page,

    pageSize,

    total: currentData?.total ?? 0,

    totalPages: Math.max(
      1,
      currentData?.totalPages ?? 1
    ),


    // Error Patterns statistics.

    uniquePatterns:
      currentData?.uniquePatterns ?? null,

    recurringPatterns:
      currentData?.recurringPatterns ?? null,

    totalErrors:
      currentData?.totalErrors ?? null,


    // Request status.

    loading,

    error,

    ready: currentData !== null,


    // Navigation controls.

    first,

    next,

    previous,

    retry: () => refreshRef.current?.(),

  };

}
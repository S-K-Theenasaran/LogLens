import { useEffect, useState } from "react";
import { FileText } from "lucide-react";

import { getHistory } from "../hooks/usePagedHistory";


export default function SampleErrors() {

  const [samples, setSamples] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [retryKey, setRetryKey] = useState(0);


  // ========================================
  // LOAD LOCAL AI REFERENCE EXAMPLES
  // ========================================

  useEffect(() => {

    const controller = new AbortController();

    async function loadSamples() {

      setLoading(true);
      setError("");

      try {

        const result = await getHistory(
          "sample-errors",
          controller.signal
        );

        if (!controller.signal.aborted) {

          setSamples(result.items ?? []);

        }

      } catch (err) {

        if (!controller.signal.aborted) {

          setError(err.message);

        }

      } finally {

        if (!controller.signal.aborted) {

          setLoading(false);

        }

      }

    }

    loadSamples();

    return () => controller.abort();

  }, [retryKey]);


  // ========================================
  // SAMPLE ERRORS PAGE
  // ========================================

  return (

    <div className="dashboard">

      <div className="dashboard-card">

        <div className="stat-heading">

          <h3>Reference error examples</h3>

          <FileText size={20} />

        </div>

        <p>
          Reference examples used by the local AI
          for error identification and classification.
        </p>

        <div className="stat-value">

          {loading
            ? "..."
            : error
              ? "—"
              : samples.length}

        </div>

        <p>Available reference examples</p>

      </div>


      {/* REQUEST ERROR */}

      {error && (

        <div className="dashboard-card">

          <p>{error}</p>

          <button
            onClick={() => setRetryKey(
              (previous) => previous + 1
            )}
          >
            Retry
          </button>

        </div>

      )}


      {/* ERROR REFERENCE LIBRARY */}

      <div className="dashboard-card">

        <h3>Error reference library</h3>

        <p>
          Existing training examples and matching
          error detection rules.
        </p>

        <div className="log-table-container">

          <table className="log-table">

            <thead>

              <tr>

                <th>Error name</th>
                <th>Category</th>
                <th>Example log</th>
                <th>Severity</th>

              </tr>

            </thead>


            <tbody>

              {loading && (

                <tr>

                  <td colSpan={4}>
                    Loading reference examples...
                  </td>

                </tr>

              )}


              {!loading &&
                !error &&
                samples.length === 0 && (

                  <tr>

                    <td colSpan={4}>
                      No reference examples available.
                    </td>

                  </tr>

                )}


              {!loading && !error &&
                samples.map((sample) => (

                  <tr key={sample.id}>

                    <td>{sample.title}</td>

                    <td>{sample.category}</td>

                    <td>{sample.message}</td>

                    <td>{sample.severity}</td>

                  </tr>

                ))}

            </tbody>

          </table>

        </div>

      </div>

    </div>

  );

}
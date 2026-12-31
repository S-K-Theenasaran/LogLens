import { Fragment, useEffect, useRef, useState } from "react";
import { FileText, Upload, Trash2 } from "lucide-react";



import "./SampleErrors.css";


const API = (
  import.meta.env.VITE_API_URL ?? "http://localhost:8000"
).replace(/\/+$/, "");


const levels = [
  "Low",
  "Medium",
  "High",
  "Critical"
];


const emptyForm = {
  title: "",
  application: "",
  message: "",
  severity: "Medium",
  note: ""
};


const fields = {
  title: "Error name",
  application: "Application",
  message: "Example message",
  note: "Helpful note (optional)"
};


const buttonStyle = {
  display: "inline-flex",
  alignItems: "center",
  gap: 6
};


const rowStyle = {
  display: "flex",
  alignItems: "center",
  gap: 12,
  flexWrap: "wrap"
};


// ========================================
// BACKEND API
// ========================================

async function api(path, method, body, signal) {

  const response = await fetch(
    `${API}/api/${path}`,
    {
      method,
      signal,

      credentials: "include",

      headers: {
        "Content-Type": "application/json"
      },

      ...(body === undefined
        ? {}
        : { body: JSON.stringify(body) })
    }
  );

  const result = await response.json()
    .catch(() => ({}));

  if (!response.ok) {

    throw new Error(
      typeof result.detail === "string"
        ? result.detail
        : `Request failed (${response.status})`
    );

  }

  return result;

}


function example(item) {

  return Object.fromEntries(

    [
      "title",
      "application",
      "message",
      "severity",
      "note"
    ].map(key => [
      key,
      String(item[key] ?? "").trim()
    ])

  );

}


// ========================================
// SAMPLE ERRORS PAGE
// ========================================

export default function SampleErrors() {

  const input = useRef(null);

  const [file, setFile] = useState(null);
  const [fileInspection, setFileInspection] = useState(null);

  const [application, setApplication] =
    useState("");

  const [analysis, setAnalysis] =
    useState(null);

  const [candidates, setCandidates] =
    useState([]);

  const [approved, setApproved] =
    useState(false);

  const [selectedService, setSelectedService] = useState("");
  const [services, setServices] = useState([]);

  const [samples, setSamples] =
    useState([]);

  const [canEdit, setCanEdit] =
    useState(false);

  const [loading, setLoading] =
    useState(true);

  const [busy, setBusy] =
    useState("");

  const [error, setError] =
    useState("");

  const [notice, setNotice] =
    useState("");

  const [search, setSearch] =
    useState("");

  const [form, setForm] =
    useState(emptyForm);


  // ========================================
  // LOAD SAVED REFERENCES
  // ========================================

  async function load(signal) {

    setLoading(true);

    try {

      const path = selectedService
        ? `sample-errors?application=${encodeURIComponent(selectedService)}`
        : "sample-errors";

      const result = await api(path, "GET", undefined, signal);

      if (signal?.aborted) return;

      setSamples(result.items ?? []);
      setServices(result.applications ?? []);

      setCanEdit(result.canEdit === true);

    } catch (err) {

      if (!signal?.aborted) {

        setError(err.message);

        setCanEdit(false);

      }

    } finally {

      if (!signal?.aborted) {

        setLoading(false);

      }

    }

  }


  useEffect(() => {

    const controller = new AbortController();

    load(controller.signal);

    return () => controller.abort();

  }, [selectedService]);


  // ========================================
  // FILE SELECTION
  // ========================================

  function changeService(value) {

    if (busy || value === selectedService) return;

    if (
      candidates.length &&
      !window.confirm(
        "Changing service will clear the current unsaved analysis. Continue?"
      )
    ) return;

    setSelectedService(value);
    setSamples([]);
    setLoading(true);
    setForm(old => ({ ...old, application: value }));
    resetReview();
    setError("");
    setNotice("");
  }

  function resetReview() {

    setAnalysis(null);

    setCandidates([]);

    setApproved(false);

  }


  function clearFile() {

    setFile(null);
    setFileInspection(null);
    setApplication("");

    resetReview();

    if (input.current) {

      input.current.value = "";

    }

  }


  async function choose(selected) {

    if (!selected) return;

    clearFile();

    setError("");

    setNotice("");

    if (!/\.(log|txt|json)$/i.test(selected.name)) {

      setError(
        "Choose a .log, .txt or .json file."
      );

      return;

    }

    if (selected.size > 10 * 1024 * 1024) {

      setError(
        "This file exceeds the current 10 MB analysis limit."
      );

      return;

    }

    setFile(selected);
    setBusy("Detecting services...");

    try {

      const result = await api(
        "sample-errors/analyze",
        "POST",
        {
          filename: selected.name,
          content: await selected.text(),
          previewOnly: true
        }
      );

      setFileInspection(result);

      if (!selectedService) {
        setApplication(result.suggestedApplication || "");
      }

    } catch (err) {

      setError(
        "Automatic application detection failed: " + err.message
      );

    } finally {

      setBusy("");
    }

  }


  // ========================================
  // AUTOMATIC LOCAL AI FILE ANALYSIS
  // ========================================

  async function analyse() {

    if (!file || !canEdit || busy) return;

    resetReview();

    setBusy("Analysing file...");

    setError("");

    setNotice("");

    try {

      const result = await api(

        "sample-errors/analyze",

        "POST",

        {
          filename: file.name,

          content: await file.text(),

          application: selectedService || application.trim(),
          serviceOnly: Boolean(selectedService)
        }

      );

      setAnalysis(result);

      setCandidates(

        (result.candidates ?? []).map(
          (item, index) => ({
            ...item,

            key: index,

            selected: false
          })
        )

      );

    } catch (err) {

      setError(err.message);

    } finally {

      setBusy("");

    }

  }


  // ========================================
  // REVIEW SUGGESTED CLASSIFICATIONS
  // ========================================

  function update(key, patch) {

    setCandidates(old =>

      old.map(item =>

        item.key === key

          ? { ...item, ...patch }

          : item

      )

    );

    setApproved(false);

  }


  const selected = candidates.filter(
    item => item.selected
  );


  // ========================================
  // ACTIVATE REFERENCES IN BATCHES
  // ========================================

  async function save(items, source) {

    if (
      !canEdit ||
      busy ||
      !items.length ||
      (
        source === "file" &&
        (!approved || !file)
      )
    ) return;


    const examples = items.map(example);

    if (
      selectedService &&
      examples.some(item => item.application !== selectedService)
    ) {
      setError("All references must belong to the selected service.");
      return;
    }


    const invalid = examples.some(item =>

      !item.title ||

      !item.application ||

      !item.message ||

      !levels.includes(item.severity) ||

      item.title.length > 150 ||

      item.application.length > 255 ||

      item.message.length > 2000 ||

      item.note.length > 1000

    );


    if (invalid) {

      setError(
        "Check the selected examples: valid name, application, message and severity are required."
      );

      return;

    }


    let added = 0;

    let duplicates = 0;

    let processed = 0;


    setError("");

    setNotice("");

    setBusy("Activating references...");


    try {

      for (
        let index = 0;
        index < examples.length;
        index += 100
      ) {

        const batch = examples.slice(
          index,
          index + 100
        );


        setBusy(
          `Activating references: ${processed}/${examples.length}`
        );


        const result = await api(

          "sample-errors",

          "POST",

          {
            source,

            sourceFilename:
              source === "file"
                ? file.name
                : null,

            examples: batch
          }

        );


        added += result.added;

        duplicates += result.duplicates;

        processed += batch.length;


        if (source === "file") {

          const done = new Set(

            items.slice(
              index,
              index + batch.length
            ).map(item => item.key)

          );


          setCandidates(old =>

            old.filter(
              item => !done.has(item.key)
            )

          );

        }

      }


      setNotice(
        `${added} references activated; ` +
        `${duplicates} duplicates skipped.`
      );


      if (source === "file") {

        setApproved(false);

      } else {

        setForm({ ...emptyForm, application: selectedService });

      }

    } catch (err) {

      setApproved(false);

      setError(
        `${processed} of ${examples.length} examples processed. ` +
        `${added} added, ${duplicates} duplicates. ` +
        err.message
      );

    } finally {

      await load();

      setBusy("");

    }

  }


  // ========================================
  // REMOVE LEARNED REFERENCE
  // ========================================

  async function remove(item) {

    const id = String(item.id)
      .match(/^learned-(\d+)$/)?.[1];


    if (
      !id ||
      !canEdit ||
      busy ||
      !window.confirm(
        `Remove "${item.title}" from local recognition?`
      )
    ) return;


    setBusy("Removing reference...");

    setError("");

    setNotice("");


    try {

      await api(
        `sample-errors/${id}`,
        "DELETE"
      );

      setNotice(
        "Reference removed. Historical incidents are unchanged."
      );

      await load();

    } catch (err) {

      setError(err.message);

    } finally {

      setBusy("");

    }

  }


  // ========================================
  // STATISTICS AND SEARCH
  // ========================================

  const learned = samples.filter(

    item => String(item.id).startsWith("learned-")

  );


  const visible = samples.filter(item =>

    [
      item.title,

      item.application,

      item.category,

      item.message,

      item.severity
    ]

      .join(" ")

      .toLowerCase()

      .includes(search.toLowerCase().trim())

  );


  // ========================================

  const serviceChoices = [...new Set([
    ...services,
    ...(fileInspection?.detectedApplications || [])
      .map(item => item.name),
    ...(selectedService ? [selectedService] : [])
  ])].sort((a, b) => a.localeCompare(b));

  const grouped = new Map();

  for (const item of visible) {

    const name = String(item.application || "").trim();

    const key = name
      ? `service:${name.toLowerCase()}`
      : "builtin";

    if (!grouped.has(key)) {

      grouped.set(key, {
        key,
        name: name || "General built-in examples",
        items: []
      });
    }

    grouped.get(key).items.push(item);
  }

  const groups = [...grouped.values()].sort(
    (a, b) => Number(a.key === "builtin") - Number(b.key === "builtin")
  );

  // USER INTERFACE
  // ========================================

  return (

    <div className="se-page">

      <section className="se-card se-service-filter">

        <label htmlFor="sample-service">
          <strong>Service</strong>

          <select
            id="sample-service"
            value={selectedService}
            disabled={!!busy || loading}
            onChange={event => changeService(event.target.value)}
          >

            <option value="">All services</option>

            {serviceChoices.map(name => (
              <option key={name} value={name}>{name}</option>
            ))}

          </select>
        </label>

        <small>
          {selectedService
            ? "File analysis and new references use the selected service."
            : "References are grouped by service."}
        </small>

      </section>


      {/* REFERENCE STATISTICS */}

      <div className="statistics-grid">

        {[
          ["Available references", samples.length],

          ["Learned references", learned.length],

          [
            "Built-in examples",

            samples.length - learned.length
          ]

        ].map(([label, value]) => (

          <div
            className="dashboard-card"
            key={label}
          >

            <div className="stat-heading">
              {label}
            </div>

            <div className="stat-value">
              {loading ? "..." : value}
            </div>

          </div>

        ))}

      </div>


      {/* ERROR AND SUCCESS MESSAGES */}

      {error && (

        <div className="se-error" role="alert">

          {error}

          <button
            className="secondary-button"
            onClick={() => setError("")}
          >
            Dismiss
          </button>

        </div>

      )}


      {notice && (

        <div
          className="se-success"
          role="status"
        >
          {notice}
        </div>

      )}


      {!loading && !canEdit && (

        <div className="dashboard-card">

          Your account cannot edit references.

          <button
            className="secondary-button"
            onClick={() => load()}
          >
            Refresh permissions
          </button>

        </div>

      )}


      {/* ================================== */}
      {/* COMPACT FILE UPLOAD                 */}
      {/* ================================== */}

      
<section className="se-card se-import-panel">

  <div className="se-import-header">

    <div className="se-import-heading">
      <Upload size={20} />
      <div>
        <strong>Import log file</strong>
        <small>Improve local AI recognition</small>
      </div>
    </div>

    <span className="se-file-limit">
      Up to 10 MB
    </span>

  </div>

  <div className="se-body">

    <input
      ref={input}
      type="file"
      accept=".log,.txt,.json"
      hidden
      style={{ display: "none" }}
      disabled={!canEdit || !!busy}
      onChange={event =>
        choose(event.target.files?.[0])
      }
    />

    {!file ? (

      <div
        className="se-drop-zone"
        onDragOver={event => event.preventDefault()}
        onDrop={event => {
          event.preventDefault();

          if (canEdit && !busy) {
            choose(event.dataTransfer.files[0]);
          }
        }}
      >

        <div className="se-upload-icon">
          <Upload size={26} />
        </div>

        <strong>Drag and drop a log file</strong>

        <small>LOG, TXT or JSON</small>

        <button
          type="button"
          className="primary-button"
          disabled={!canEdit || !!busy}
          onClick={() => input.current?.click()}
        >
          Browse files
        </button>

      </div>

    ) : (

      <div className="se-selected-file">

        <div className="se-file-icon">
          <FileText size={26} />
        </div>

        <div className="se-file-information">

          <strong>{file.name}</strong>

          <small>
            {file.size >= 1024 * 1024
              ? `${(file.size / (1024 * 1024)).toFixed(2)} MB`
              : `${(file.size / 1024).toFixed(1)} KB`}
            {" - "}
            {analysis ? "Analysis complete" : "Ready to analyse"}
          </small>

        </div>

        <button
          type="button"
          className="se-change-file"
          disabled={!!busy}
          onClick={() => input.current?.click()}
        >
          Change
        </button>

        <button
          type="button"
          className="se-delete-file"
          aria-label="Remove selected file"
          title="Remove selected file"
          disabled={!!busy}
          onClick={() => {
            clearFile();
            setError("");
            setNotice("");
          }}
        >
          <Trash2 size={17} />
        </button>

      </div>

    )}

    {file && (

      <div className="se-import-actions">

        <label>
          {selectedService ? "Selected application" : "Application (optional)"}

          <input
            value={selectedService || application}
            maxLength={255}
            placeholder="Automatically detected where possible"
            disabled={!!busy || !!selectedService}
            onChange={event => {
              setApplication(event.target.value);
              resetReview();
            }}
          />
        </label>

        <button
          type="button"
          className="primary-button"
          disabled={!canEdit || !!busy}
          onClick={analyse}
        >
          {busy === "Analysing file..."
            ? "Analysing..."
            : "Analyse file"}
        </button>

      </div>

    )}

    {busy === "Detecting services..." && (
      <p className="se-file-detection" role="status">
        Identifying services in the uploaded file...
      </p>
    )}

    {fileInspection && (

      <div className="se-file-detection">

        {fileInspection.applicationSource === "detected" && (
          <span>
            Detected application: {fileInspection.suggestedApplication}
          </span>
        )}

        {fileInspection.applicationSource === "filename" && (
          <span>
            No explicit application found.
            Confirm or edit the suggested name from the filename.
          </span>
        )}

        {fileInspection.applicationSource === "multiple" && (
          <span>
            {fileInspection.detectedApplicationCount} services detected.
            Select a service above to analyse it separately,
            or keep All services.
          </span>
        )}

      </div>

    )}

    {busy === "Analysing file..." && (

      <div className="se-analysis-progress" role="status">

        <div className="se-progress-track">
          <span />
        </div>

        <strong>Analysing your log file</strong>

        <small>
          Identifying errors and grouping repeated messages.
        </small>

      </div>

    )}

    <div className="se-import-footer">
      <span className="se-local-dot" />
      Local processing. Historical uploads do not generate
      live alerts.
    </div>

  </div>

</section>



      {/* ================================== */}
      {/* FILE ANALYSIS RESULTS               */}
      {/* ================================== */}

      {analysis && (

        <section className="se-card">

          <h3>
      Analysis results
      {analysis.selectedApplication
        ? ` - ${analysis.selectedApplication}`
        : ""}
    </h3>


          <div className="se-body">

            <div className="statistics-grid">

              {[

                [
                  "Records analysed",
                  analysis.recordsAnalysed
                ],

                [
                  "Errors flagged",
                  analysis.errorsDetected
                ],

                [
                  "Unique candidates",
                  analysis.uniqueCandidates
                ]

              ].map(([label, value]) => (

                <div
                  className="dashboard-card"
                  key={label}
                >

                  <div className="stat-heading">
                    {label}
                  </div>

                  <div className="stat-value">
                    {value}
                  </div>

                </div>

              ))}

            </div>


            <p>

              {analysis.notFlagged} records not flagged.

              {" "}

              {analysis.skipped} skipped.

              {!!analysis.continuationLines && (
                <span>
                  {" "}{analysis.continuationLines}
                  {" "}metadata continuation lines grouped.
                </span>
              )}

              {analysis.selectedApplication && (
                <span>
                  {" "}{analysis.excludedOtherServices || 0}
                  {" "}records from other services excluded.
                </span>
              )}

              {" "}

              {analysis.candidatesOmitted || 0}
              {" "}candidates omitted.

            </p>


            {analysis.levelCounts && (

              <div className="se-level-breakdown">

                <strong>Detected log levels</strong>

                <div className="se-level-values">

                  {Object.entries(analysis.levelCounts)
                    .filter(([, count]) => count > 0)
                    .map(([level, count]) => (
                      <span key={level}>
                        {level}: {count}
                      </span>
                    ))}

                </div>

                {analysis.levelCounts.Unspecified > 0 && (
                  <small>
                    These Docker records do not contain explicit
                    severity labels. Their messages were examined
                    by the local classifier.
                  </small>
                )}

                {analysis.levelCounts.Unknown > 0 && (
                  <small>
                    Records without an explicit recognized level
                    were still examined by the local classifier.
                  </small>
                )}

              </div>

            )}

            {analysis.uniqueCandidates === 0 ? (

              <p role="status">

                Analysis complete.
                No error candidates identified.
                No references were added.
                This does not prove the file contains no errors.

              </p>

            ) : candidates.length === 0 ? (

              <p role="status">

                All selected references have been processed.

              </p>

            ) : (

              <>


                <div style={rowStyle}>

                  <strong>

                    Review suggested errors
                    ({selected.length} selected)

                  </strong>


                  <button

                    className="secondary-button"

                    disabled={!!busy}

                    onClick={() => {

                      setCandidates(old =>

                        old.map(item => ({

                          ...item,

                          selected: true

                        }))

                      );

                      setApproved(false);

                    }}

                  >

                    Select all

                  </button>


                  <button

                    className="secondary-button"

                    disabled={!!busy}

                    onClick={() => {

                      setCandidates(old =>

                        old.map(item => ({

                          ...item,

                          selected: false

                        }))

                      );

                      setApproved(false);

                    }}

                  >

                    Clear selection

                  </button>

                </div>


                <div className="la-table-scroll">

                  <table className="la-table">

                    <thead>

                      <tr>

                        <th>Include</th>

                        <th>Error and message</th>

                        <th>Application</th>

                        <th>Severity</th>

                        <th>Count</th>

                      </tr>

                    </thead>


                    <tbody>

                      {candidates.map(item => (

                        <tr key={item.key}>

                          <td>

                            <input

                              aria-label={`Include ${item.title}`}

                              type="checkbox"

                              checked={item.selected}

                              disabled={!!busy}

                              onChange={event =>
                                update(
                                  item.key,
                                  {
                                    selected:
                                      event.target.checked
                                  }
                                )
                              }

                            />

                          </td>


                          <td>

                            <input

                              aria-label="Error name"

                              value={item.title}

                              maxLength={150}

                              disabled={!!busy}

                              onChange={event =>
                                update(
                                  item.key,
                                  {
                                    title:
                                      event.target.value
                                  }
                                )
                              }

                            />

                            <p
                              style={{
                                overflowWrap: "anywhere"
                              }}
                            >
                              {item.message}
                            </p>

                            <small>
                              {item.detectionMethod}
                            </small>

                          </td>


                          <td>

                            <input

                              aria-label="Application"

                              value={item.application}

                              maxLength={255}

                              disabled={!!busy || !!selectedService}

                              onChange={event =>
                                update(
                                  item.key,
                                  {
                                    application:
                                      event.target.value
                                  }
                                )
                              }

                            />

                          </td>


                          <td>

                            <select

                              aria-label="Severity"

                              value={item.severity}

                              disabled={!!busy}

                              onChange={event =>
                                update(
                                  item.key,
                                  {
                                    severity:
                                      event.target.value
                                  }
                                )
                              }

                            >

                              {levels.map(level => (

                                <option key={level}>

                                  {level}

                                </option>

                              ))}

                            </select>

                          </td>


                          <td>

                            {item.occurrences}

                          </td>

                        </tr>

                      ))}

                    </tbody>

                  </table>

                </div>


                <label className="se-confirm">

                  <input

                    type="checkbox"

                    checked={approved}

                    disabled={!!busy}

                    onChange={event =>

                      setApproved(
                        event.target.checked
                      )

                    }

                  />

                  I reviewed the selected examples,
                  confirmed their labels and removed
                  confidential data.

                </label>


                <button

                  className="primary-button"

                  disabled={
                    !canEdit ||
                    !approved ||
                    !selected.length ||
                    !!busy
                  }

                  onClick={() =>
                    save(selected, "file")
                  }

                >

                  {busy ||

                    `Activate ${selected.length} references`}

                </button>

              </>

            )}

          </div>

        </section>

      )}


      {/* ================================== */}
      {/* COLLAPSIBLE MANUAL ENTRY            */}
      {/* ================================== */}

      <details className="se-card">

        <summary

          style={{
            padding: 16,

            cursor: "pointer",

            fontWeight: 600
          }}

        >

          Add sample manually

        </summary>


        <form

          className="se-body"

          onSubmit={event => {

            event.preventDefault();

            save([form], "manual");

          }}

        >

          {Object.entries(fields).map(
            ([key, label]) => (

              <label key={key}>

                {label}

                <input

                  required={key !== "note"}

                  maxLength={{

                    title: 150,

                    application: 255,

                    message: 2000,

                    note: 1000

                  }[key]}

                  disabled={!canEdit || !!busy || (key === "application" && !!selectedService)}

                  value={form[key]}

                  onChange={event =>

                    setForm(old => ({

                      ...old,

                      [key]: event.target.value

                    }))

                  }

                />

              </label>

            )
          )}


          <label>

            Severity

            <select

              value={form.severity}

              disabled={!canEdit || !!busy}

              onChange={event =>

                setForm(old => ({

                  ...old,

                  severity: event.target.value

                }))

              }

            >

              {levels.map(level => (

                <option key={level}>

                  {level}

                </option>

              ))}

            </select>

          </label>


          <button

            className="primary-button"

            disabled={!canEdit || !!busy}

          >

            Add reference

          </button>

        </form>

      </details>


      {/* ================================== */}
      {/* REFERENCE LIBRARY                   */}
      {/* ================================== */}

      <section className="se-card">

        <div className="se-table-heading">

          <strong>

            Reference library

          </strong>


          <div className="se-search">

            <input

              aria-label="Search references"

              placeholder="Search references..."

              value={search}

              onChange={event =>

                setSearch(event.target.value)

              }

            />

          </div>

        </div>


        <div className="la-table-scroll">

          <table className="la-table">

            <thead>

              <tr>

                <th>Error name / example</th>

                <th>Application</th>

                <th>Severity</th>

                <th>Status</th>

                <th>Action</th>

              </tr>

            </thead>


            <tbody>

              {groups.map(group => (

                <Fragment key={group.key}>

                  <tr className="se-service-group">
                    <td colSpan={5}>
                      <strong>{group.name}</strong>
                      <span>{group.items.length} references</span>
                    </td>
                  </tr>

                  {group.items.map(item => (

<tr key={item.id}>

                  <td>

                    <strong>

                      {item.title}

                    </strong>

                    <p>

                      {item.message}

                    </p>

                  </td>


                  <td>

                    {item.application || item.category}

                  </td>


                  <td>

                    {item.severity}

                  </td>


                  <td>

                    {item.status || "Built-in"}

                  </td>


                  <td>

                    {String(item.id)
                      .startsWith("learned-") ? (

                      <button

                        className="secondary-button"

                        style={buttonStyle}

                        disabled={!canEdit || !!busy}

                        onClick={() => remove(item)}

                      >

                        <Trash2 size={13} />

                        Remove

                      </button>

                    ) : (

                      "Protected"

                    )}

                  </td>

                </tr>

                  ))}

                </Fragment>

              ))}

              {!visible.length && (

                <tr>

                  <td colSpan={5}>

                    {loading

                      ? "Loading..."

                      : "No matching references"}

                  </td>

                </tr>

              )}

            </tbody>

          </table>

        </div>

      </section>


      <small className="se-caption">

        Activated examples support normalized message
        matching. They do not retrain the ML model.
        Batch activation can partially succeed;
        saved references remain in the library.

      </small>

    </div>

  );

}
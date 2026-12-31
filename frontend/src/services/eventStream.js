const API_URL =
  (import.meta.env.VITE_API_URL ?? "http://localhost:8000").replace(/\/+$/, "");

export function connectEventStream(
  onEvent,
  onConnectionChange
) {
  const source = new EventSource(
    `${API_URL}/api/events`,
    {
      withCredentials: true,
    }
  );

  source.onopen = () => {
    onConnectionChange("connected");
  };

  source.onmessage = (message) => {
    try {
      const event = JSON.parse(message.data);

      if (typeof event?.type === "string") {
        onEvent(event);
      }
    } catch (error) {
      console.error(
        "Invalid LogLens event:",
        error
      );
    }
  };

  source.onerror = () => {
    onConnectionChange("disconnected");
  };

  return () => {
    source.close();
  };
}
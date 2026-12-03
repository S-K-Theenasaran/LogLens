const { publishLog } = require("./publisher");
const { registerTemplate } = require("./privacyValidator");

let heartbeatTimer = null;
let sending = false;

function startHeartbeat(intervalMs = 15000) {
    if (heartbeatTimer) {
        return;
    }

    registerTemplate(
        "BACKEND_HEARTBEAT",
        "Backend heartbeat"
    );

    async function sendHeartbeat() {
        if (sending) {
            return;
        }

        sending = true;

        try {
            const success = await publishLog({
                level: "INFO",
                eventType: "BACKEND_HEARTBEAT"
            });

            if (success) {
                console.log("LogLens heartbeat sent.");
            }
        } catch {
            console.error("LogLens heartbeat failed.");
        } finally {
            sending = false;
        }
    }

    void sendHeartbeat();

    heartbeatTimer = setInterval(
        sendHeartbeat,
        intervalMs
    );

    console.log("LogLens heartbeat monitoring started.");
}

function stopHeartbeat() {
    if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
    }

    console.log("LogLens heartbeat stopped.");
}

module.exports = {
    startHeartbeat,
    stopHeartbeat
};
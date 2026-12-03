const { publishLog } = require("./publisher");

const {
    registerTemplate,
    createSafeLog
} = require("./privacyValidator");

const {
    LogLensTransport
} = require("./winstonTransport");

const {
    startHeartbeat,
    stopHeartbeat
} = require("./heartbeat");

module.exports = {
    publishLog,
    registerTemplate,
    createSafeLog,
    LogLensTransport,
    startHeartbeat,
    stopHeartbeat
};
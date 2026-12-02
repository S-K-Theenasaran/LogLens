const winston = require("winston");

const {
    LogLensTransport,
    registerTemplate
} = require("./index");

registerTemplate(
    "AUTH_FAILURE",
    "Authentication failed"
);

const logger = winston.createLogger({
    level: "info",
    transports: [
        new LogLensTransport()
    ]
});

logger.warn("User Kumar Raj failed authentication", {
    eventType: "AUTH_FAILURE",
    sourceIP: "198.51.100.25",
    statusCode: 401,
    email: "test@example.com",
    password: "Test123"
});

console.log("Test event submitted.");
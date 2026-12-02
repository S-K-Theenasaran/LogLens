const net = require("node:net");

const trustedTemplates = new Map();

function registerTemplate(eventType, template) {
    if (
        typeof eventType !== "string" ||
        !/^[A-Z][A-Z0-9_]{0,63}$/.test(eventType)
    ) {
        throw new Error("Invalid event type");
    }

    if (
        typeof template !== "string" ||
        !template.trim() ||
        template.length > 500 ||
        /[\r\n]/.test(template)
    ) {
        throw new Error("Invalid diagnostic template");
    }

    trustedTemplates.set(eventType, template);
}

function createSafeLog(event) {
    if (!event || typeof event !== "object") {
        throw new TypeError("Invalid log event");
    }

    const allowedLevels = [
        "DEBUG",
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
        "FATAL"
    ];

    const level = String(event.level).toUpperCase();

    if (!allowedLevels.includes(level)) {
        throw new Error("Invalid log level");
    }

    const sourceIP =
        typeof event.sourceIP === "string" &&
        net.isIP(event.sourceIP)
            ? event.sourceIP
            : null;

    const statusCode =
        Number.isInteger(event.statusCode) &&
        event.statusCode >= 100 &&
        event.statusCode <= 599
            ? event.statusCode
            : null;

    const message =
        trustedTemplates.get(event.eventType) ||
        "[UNTRUSTED_TEXT_REDACTED]";

    return {
        timestamp: new Date().toISOString(),
        level,
        sourceIP,
        statusCode,
        message
    };
}

module.exports = {
    createSafeLog,
    registerTemplate
};
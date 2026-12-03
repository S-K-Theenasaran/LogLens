const amqp = require("amqplib");
const { createSafeLog } = require("./privacyValidator");

const QUEUE_NAME = "loglens.raw_logs";
const MAX_BUFFER_SIZE = 1000;
const MAX_RETRIES = 3;

const pendingLogs = [];

let connection = null;
let channel = null;
let processing = false;

function delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

function getServiceName() {
    const name = process.env.LOGLENS_SERVICE_NAME || "Backend";

    return /^[A-Za-z0-9_-]{1,50}$/.test(name)
        ? name
        : "Backend";
}

function resetConnection() {
    const oldConnection = connection;

    connection = null;
    channel = null;

    if (oldConnection) {
        oldConnection.close().catch(() => {});
    }
}

async function connectRabbitMQ() {
    if (channel) {
        return channel;
    }

    const newConnection = await amqp.connect(
        process.env.RABBITMQ_URL ||
        "amqp://localhost:5672?heartbeat=10",
        { timeout: 5000 }
    );

    connection = newConnection;

    newConnection.on("error", () => {
        console.error("LogLens RabbitMQ connection error.");

        if (connection === newConnection) {
            resetConnection();
        }
    });

    newConnection.on("close", () => {
        if (connection === newConnection) {
            connection = null;
            channel = null;
        }
    });

    const newChannel =
        await newConnection.createConfirmChannel();

    newChannel.on("error", () => {
        if (connection === newConnection) {
            resetConnection();
        }
    });

    newChannel.on("close", () => {
        if (connection === newConnection) {
            resetConnection();
        }
    });

    await newChannel.assertQueue(QUEUE_NAME, {
        durable: true
    });

    if (connection !== newConnection) {
        throw new Error("Connection closed during setup");
    }

    channel = newChannel;

    return channel;
}

function createPayload(event) {
    // Apply privacy filtering before buffering.
    const safeLog = createSafeLog(event);

    const timestamp = safeLog.timestamp
        .replace("T", " ")
        .slice(0, 19);

    let rawLog =
        `${timestamp} ${safeLog.level} ` +
        `${getServiceName()} ${safeLog.message}`;

    if (safeLog.statusCode !== null) {
        rawLog += ` status=${safeLog.statusCode}`;
    }

    if (safeLog.sourceIP) {
        rawLog += ` from ${safeLog.sourceIP}`;
    }

    return Buffer.from(JSON.stringify({
        raw_log: rawLog
    }));
}

async function sendPayload(payload) {
    const rabbitChannel = await connectRabbitMQ();

    await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            reject(new Error("Confirmation timeout"));
        }, 5000);

        try {
            rabbitChannel.sendToQueue(
                QUEUE_NAME,
                payload,
                {
                    persistent: true,
                    contentType: "application/json"
                },
                error => {
                    clearTimeout(timer);

                    if (error) {
                        reject(error);
                    } else {
                        resolve();
                    }
                }
            );
        } catch (error) {
            clearTimeout(timer);
            reject(error);
        }
    });
}

async function processQueue() {
    if (processing) {
        return;
    }

    processing = true;

    try {
        while (pendingLogs.length > 0) {
            const item = pendingLogs[0];

            try {
                await sendPayload(item.payload);

                pendingLogs.shift();
                item.resolve(true);

            } catch {
                resetConnection();

                item.attempts += 1;

                if (item.attempts >= MAX_RETRIES) {
                    pendingLogs.shift();
                    item.resolve(false);

                    console.error(
                        "LogLens delivery failed after retries."
                    );
                } else {
                    console.warn(
                        "LogLens reconnecting to RabbitMQ."
                    );

                    await delay(
                        1000 * (2 ** (item.attempts - 1))
                    );
                }
            }
        }
    } finally {
        processing = false;
    }
}

async function publishLog(event) {
    try {
        if (pendingLogs.length >= MAX_BUFFER_SIZE) {
            console.warn("LogLens buffer full. Log dropped.");
            return false;
        }

        const payload = createPayload(event);

        return new Promise(resolve => {
            pendingLogs.push({
                payload,
                attempts: 0,
                resolve
            });

            void processQueue();
        });

    } catch {
        console.error("LogLens rejected invalid log.");
        return false;
    }
}

module.exports = { publishLog };
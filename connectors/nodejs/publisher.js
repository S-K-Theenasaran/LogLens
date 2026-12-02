const amqp = require("amqplib");

const { createSafeLog } = require("./privacyValidator");

const QUEUE_NAME = "loglens.raw_logs";

let connection = null;
let channel = null;

async function connectRabbitMQ() {
    if (channel) {
        return channel;
    }

    connection = await amqp.connect(
        process.env.RABBITMQ_URL ||
        "amqp://localhost:5672"
    );

    channel = await connection.createConfirmChannel();

    await channel.assertQueue(QUEUE_NAME, {
        durable: true
    });

    connection.on("close", () => {
        connection = null;
        channel = null;
    });

    connection.on("error", () => {
        console.error("RabbitMQ connection error.");
    });

    return channel;
}

async function publishLog(event) {
    try {
        // Enforce privacy before transmission.
        const safeLog = createSafeLog(event);

        // Maintain compatibility with LogLens parser.
        const timestamp = safeLog.timestamp
            .replace("T", " ")
            .slice(0, 19);

        let rawLog =
            `${timestamp} ${safeLog.level} Backend ${safeLog.message}`;

        if (safeLog.statusCode !== null) {
            rawLog += ` status=${safeLog.statusCode}`;
        }

        if (safeLog.sourceIP) {
            rawLog += ` from ${safeLog.sourceIP}`;
        }

        const rabbitChannel = await connectRabbitMQ();

        rabbitChannel.sendToQueue(
            QUEUE_NAME,
            Buffer.from(JSON.stringify({
                raw_log: rawLog
            })),
            {
                persistent: true,
                contentType: "application/json"
            }
        );

        await rabbitChannel.waitForConfirms();

        return true;

    } catch (error) {
        console.error("LogLens publishing failed.");
        return false;
    }
}

module.exports = { publishLog };
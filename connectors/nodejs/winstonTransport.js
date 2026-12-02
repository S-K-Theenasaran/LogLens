const Transport = require("winston-transport");
const { publishLog } = require("./publisher");

class LogLensTransport extends Transport {

    constructor(options = {}) {
        super(options);
    }

    log(info, callback) {

        const level = String(info.level).toUpperCase();

        const event = {
            level: level === "WARN" ? "WARNING" : level,
            eventType: info.eventType,
            sourceIP: info.sourceIP,
            statusCode: info.statusCode
        };

        // Publish independently of normal backend logging.
        setImmediate(() => {

            this.emit("logged", info);

            publishLog(event)
                .then(success => {
                    if (!success) {
                        process.stderr.write(
                            "LogLens delivery failed.\n"
                        );
                    }
                })
                .catch(() => {
                    process.stderr.write(
                        "LogLens transport failed.\n"
                    );
                });
        });

        callback();
    }
}

module.exports = { LogLensTransport };
import { Queue, Worker } from 'bullmq';
import { client } from './redis.js';
import 'dotenv/config';

import { transporter } from './transporter.js';
import { LogModel } from '../schemas/log.js';
import { io } from '../index.js';

const connectionObject = client;

const EmailQueue = new Queue('Email-Queue', { connection: connectionObject });
const LogQueue = new Queue('Log-Queue', { connection: connectionObject });

const EmailWorker = new Worker('Email-Queue', async job => {
    const { email, subject, html } = job.data;

    const message = {
        from: "'SBAS' <no-reply@sbas.com>",
        to: email,
        subject: subject,
        html
    };

    await transporter.sendMail(message);
    console.log(`Email sent to: ${email}`);
}, { connection: connectionObject });

const LogWorker = new Worker(
    "Log-Queue",
    async (job) => {
        const {
            type,
            severity = "INFO",
            user = "unknown",
            ip = "unknown",
            userAgent = "unknown",
            route = "unknown",
            method = "unknown",
            attempts = null,
            log,
            metadata = {}
        } = job.data;

        const newLog = new LogModel({
            type,
            severity,
            user,
            ip,
            userAgent,
            route,
            method,
            attempts,
            log,
            metadata,
            timestamp: new Date()
        });

        const savedLog = await newLog.save();

        io.emit("new_log", savedLog);

        console.log(`
[SECURITY LOG]
Type      : ${type}
Severity  : ${severity}
User      : ${user}
IP        : ${ip}
Route     : ${method} ${route}
UserAgent : ${userAgent}
Attempts  : ${attempts ? JSON.stringify(attempts) : "N/A"}
Time      : ${new Date().toISOString()}
Message   : ${log}
--------------------------------------------------
    `);
    },
    { connection: connectionObject }
);

export {
    EmailQueue,
    LogQueue
};
import { client } from '../middlewares/redis.js';
import { getClientIp } from '../middlewares/auth.js';
import { LogQueue } from './queue.js';

export const rateLimit = async (req, res, next) => {
    const ip = getClientIp(req);
    const email = req?.body?.email || req?.data?.email
    const userAgent = req.headers["user-agent"] || "unknown";

    const reqKey = `req:ip:${ip}`;
    const lockKey = email ? `login:lock:${email}` : null;

    try {
        const isBlacklisted = await client.exists(`blacklist:${ip}`);

        if (isBlacklisted === 1) {
            return res.status(403).json({
                success: false,
                message: "Access denied"
            });
        }

        const reqIpAttempts = await client.incr(reqKey);

        if (reqIpAttempts === 1) {
            await client.expire(reqKey, 60);
        }

        if ((parseInt(reqIpAttempts) || 0) >= 10) {
            await client.set(`blacklist:${ip}`, "1", "EX", 3600);

            await LogQueue.add("Security Event", {
                type: "BRUTE_FORCE_IP_BLACKLISTED",
                severity: "HIGH",
                user: email,
                ip,
                userAgent,

                route: req.originalUrl,
                method: req.method,

                attempts: {
                    ipAttempts: reqIpAttempts,
                    limit: 10
                },

                log: "IP exceeded allowed attempts and was blacklisted",

                metadata: {
                    blacklistDuration: 3600
                }
            });

            return res.status(429).json({ success: false, message: "Too many requests, try again later." });
        }

        if (lockKey) {
            const isLocked = await client.exists(lockKey);
            if (isLocked === 1) {
                return res.status(423).json({
                    success: false,
                    message: "Account temporarily locked",
                });
            }
        }

        next();
    } catch (error) {
        console.log(error)
        return res.status(500).json({ error: "Internal Server Error", success: false });
    }
}
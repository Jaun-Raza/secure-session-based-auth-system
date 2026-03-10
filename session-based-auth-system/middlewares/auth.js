import jwt from "jsonwebtoken"
import { User } from "../schemas/user.js";
import { Session } from "../schemas/sessions.js";
import { client } from "./redis.js";
import { EmailQueue, LogQueue } from "./queue.js";

export const getClientIp = function (req) {
    let ipAddress = req.headers['x-forwarded-for'] || req.connection.remoteAddress || req.socket.remoteAddress || req.connection.socket.remoteAddress;

    if (ipAddress && ipAddress.substr(0, 7) == "::ffff:") {
        ipAddress = ipAddress.substr(7);
    }
    return ipAddress;
};

export function verifyAccessToken(req, res, next) {
    try {
        const header = req.headers['authorization'];

        const token = header.split('Bearer ')[1]
        if (!token) return res.status(401).json({ auth: false, message: 'No Token Provided.' });

        const data = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
        if (!data) return res.status(401).json("Invalid Request");

        req.data = {
            email: data.email,
            username: data.username
        };

        next();

    } catch (error) {
        return res.status(500).json({ error: "Access Token Expired", success: false });
    }
}

export function verifyRefreshToken(req, res, next) {
    try {
        const refreshToken = req.cookies?.refreshToken;

        if (!refreshToken) return res.status(401).json({ error: false, message: 'No Refresh Token Provided.' });

        const data = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET);
        if (!data) return res.status(401).json("Invalid Request");

        req.data = {
            session_Id: data.session_Id,
            email: data.email,
            username: data.username
        };

        next();
    } catch (error) {
        return res.status(500).json({ error: "Refresh Token Expired", success: false });
    }
}

export async function refreshToken(req, res, next) {
    try {
        const { session_Id, email } = req.data;
        const accessToken = req.accessToken;
        const refreshToken = req.cookies['refreshToken'];

        const currentIp = getClientIp(req);
        const currentUA = req.headers['user-agent'] || 'Unknown';

        const user = await User.findOne({ email })

        const session = await Session.findOne({ refreshToken })

        const now = new Date(Date.now());

        if (!session) {
            await client.set(`blacklist:${currentIp}`, "1");

            await Session.updateMany(
                { session_Id },
                {
                    $set: {
                        status: 'revoked',
                        security: {
                            revoked: true,
                            warned: true
                        }
                    }
                }
            )

            await EmailQueue.add(`Suspicious Activity Alert - ${user?.email}`, {
                email: user?.email,
                subject: "Suspicious Activity Detected on Your Account",
                html: `
        <div style="font-family: Arial, sans-serif; color: #111;">
            <h2 style="color: #d9534f;">Suspicious Activity Alert</h2>
            <p>Hello ${user?.username || user?.email},</p>
            <p>We noticed a login attempt to your account from a new device or location:</p>
            <ul>
                <li><strong>IP Address:</strong> ${currentIp}</li>
                <li><strong>Device / Browser:</strong> ${currentUA}</li>
                <li><strong>Time:</strong> ${now.toLocaleString()}</li>
            </ul>
            <p>As a precaution, we have temporarily locked your sessions to protect your account.</p>
            <p>To regain access:</p>
            <ol>
                <li>Change your password immediately.</li>
                <li>Login again using your updated credentials.</li>
            </ol>
            <p>If this wasn't you, please review your account activity and contact our support team.</p>
            <p style="color: #555; font-size: 12px;">Thank you for keeping your account secure.</p>
            <p style="font-weight: bold;">- Your Security Team</p>
        </div>
    `
            });

            await LogQueue.add('Security Event', {
                type: 'REFRESH_REUSED',
                severity: 'HIGH',
                user: user?.email,
                ip: currentIp,
                userAgent: currentUA,
                route: req.originalUrl,
                method: req.method,
                log: "Someone attempted to reuse or rotate an invalid refresh token.",
                metadata: {
                    timestamp: now.toISOString(),
                    action: "All sessions revoked, IP blacklisted",
                    blacklistDurationSeconds: 3600
                }
            });
            return res.status(401).json({ message: "Session invalid" });
        }

        const timeDiff = now - session.lastUserCreds.lastRefreshAt;
        const sameIp = session.lastUserCreds.lastIp === currentIp;
        const sameUA = session.lastUserCreds.lastUserAgent === currentUA;

        if (sameIp && sameUA && timeDiff < 30_000) {
            const newAccessToken = jwt.sign({
                email: user?.email,
                username: user?.username,
            }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: process.env.ACCESS_TOKEN_EXPIRY });

            return res.status(200).json({ success: true, accessToken: newAccessToken })
        }

        const sameIpOfSession = session.userCreds.ip === currentIp;
        const sameUAOfSession = session.userCreds.userAgent === currentUA;

        if (!sameIpOfSession || !sameUAOfSession) {
            await client.set(`blacklist:${currentIp}`, "1");

            await LogQueue.add('Security Event', {
                type: 'TRYING_TO_BREAK_INTO_THE_SERVER',
                severity: 'HIGH',
                user: user?.email,
                ip: currentIp,
                userAgent: currentUA,
                route: req.originalUrl,
                method: req.method,
                log: "Detected refresh token use from unexpected IP or User-Agent.",
                metadata: {
                    expectedIp: session.userCreds.ip,
                    expectedUserAgent: session.userCreds.userAgent,
                    timestamp: now.toISOString(),
                    action: "IP blacklisted"
                }
            });

            return res.status(401).json({ message: "Session invalid" });
        }

        if (session.security.revoked) {
            if (!sameIp || !sameUA) {
                await client.set(`blacklist:${currentIp}`, "1");

                await LogQueue.add('Security Event', {
                    type: 'ACCESSING_REVOKED_ACCOUNT',
                    severity: 'HIGH',
                    user: user?.email,
                    ip: currentIp,
                    userAgent: currentUA,
                    route: req.originalUrl,
                    method: req.method,
                    log: "Attempt to use a revoked session detected.",
                    metadata: {
                        sessionId: session.session_Id,
                        timestamp: now.toISOString(),
                        action: "Revoked session access denied"
                    }
                });
            }

            return res.status(401).json({ message: "Session invalid" });
        }

        if (now > session.expiresAt) {
            return res.status(401).json({ message: "Session invalid" });
        }

        const newAccessToken = jwt.sign({
            email: user?.email,
            username: user?.username,
        }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: process.env.ACCESS_TOKEN_EXPIRY });

        const newRefreshToken = jwt.sign({
            session_Id,
            email: user?.email,
            username: user?.username
        }, process.env.REFRESH_TOKEN_SECRET, { expiresIn: process.env.REFRESH_TOKEN_EXPIRY });

        const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

        await Session.updateOne(
            { session_Id },
            {
                $set: {
                    refreshToken: newRefreshToken,
                    lastUserCreds: {
                        lastIp: currentIp,
                        lastUserAgent: currentUA,
                        lastRefreshAt: now
                    },
                    expiresAt
                }
            }
        );

        res.cookie('refreshToken', newRefreshToken, {
            httpOnly: true,
            secure: process.env.PROD ? true : false,
            sameSite: process.env.PROD ? 'None' : 'Lax',
            maxAge: 30 * 24 * 60 * 60 * 1000
        });


        return res.status(200).json({ success: true, accessToken: newAccessToken })
    } catch (error) {
        console.log(error)
        return res.status(500).json({ error: "Internal Server Error", success: false })
    }
}

export function signTokens({ email, username }) {
    try {
        const session_Id = `session_${Math.floor(Math.random() * 9999)}`;

        const accessToken = jwt.sign({
            email: email,
            username: username,
        }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: process.env.ACCESS_TOKEN_EXPIRY });

        const refreshToken = jwt.sign({
            session_Id,
            email,
            username
        }, process.env.REFRESH_TOKEN_SECRET, { expiresIn: process.env.REFRESH_TOKEN_EXPIRY });

        return { accessToken, refreshToken, session_Id };
    } catch (error) {
        return res.status(500).json({ error: "Internal Server Error", success: true })
    }
}
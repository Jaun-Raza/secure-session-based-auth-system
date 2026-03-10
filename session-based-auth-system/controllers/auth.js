import bcrypt from 'bcrypt';
import { User } from "../schemas/user.js";
import { client } from '../middlewares/redis.js';
import { getClientIp, signTokens } from '../middlewares/auth.js';
import { EmailQueue, LogQueue } from '../middlewares/queue.js';
import { Session } from '../schemas/sessions.js';

export const register = async (req, res) => {
    const { email, password } = req.body;

    try {
        const user = await User.findOne({ email });

        if (user) {
            return res.status(404).json({ success: false, error: "User already exist, try signing in." });
        }

        const userId = `user_${Math.floor(Math.random() * 9999)}`;
        const hashedPassword = await bcrypt.hash(password, 10);
        const yourKey = `key_${Math.floor(Math.random() * 9999)}`

        await User.create({
            userId,
            email,
            password: hashedPassword,
            yourKey
        });

        return res.status(200).json({ success: true, message: "Registration successfully completed!" })
    } catch (error) {
        console.log(error)
        return res.status(500).json({ success: false, error: "Internal Server Error" });
    }
}

export const login = async (req, res) => {
    const { email, password } = req.body;

    try {
        const ip = getClientIp(req);
        const userAgent = req.headers["user-agent"] || "unknown";
        const ipKey = `login:ip:${ip}`;
        // const userKey = `login:user:${email}`;
        const lockKey = `login:lock:${email}`;

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({ success: false, error: "Ivalid User!" });
        }

        const pwdCompare = await bcrypt.compare(password, user.password)

        if (!pwdCompare) {
            const ipAttempts = await client.incr(ipKey);
            if (ipAttempts === 1) {
                await client.expire(ipKey, 60);
            }

            await LogQueue.add('Security Event', {
                type: 'LOGIN_FAILED',
                severity: 'MEDIUM',
                user: email,
                ip,
                userAgent,
                route: req.originalUrl,
                method: req.method,
                attempts: {
                    ipAttempts: parseInt(ipAttempts),
                    limit: 5
                },
                log: `Invalid password attempt.`,
                metadata: {}
            });

            // const userAttempts = await client.incr(userKey);
            // if (userAttempts === 1) {
            //     await client.expire(userKey, 300);
            // }

            if ((parseInt(ipAttempts) || 0) >= 5) {
                await client.set(lockKey, "1", "EX", 600);

                await LogQueue.add('Security Event', {
                    type: 'BRUTE_FORCE_PREVENTION',
                    severity: 'HIGH',
                    user: email,
                    ip,
                    userAgent,
                    route: req.originalUrl,
                    method: req.method,
                    attempts: {
                        ipAttempts: parseInt(ipAttempts),
                        limit: 5
                    },
                    log: "Detected multiple failed login attempts. Account temporarily locked.",
                    metadata: {
                        lockDurationSeconds: 600
                    }
                });

                await EmailQueue.add(`Suspicious Activity Alert - ${email}`, {
                    email,
                    subject: "Suspicious Activity Detected on Your Account",
                    html: `
        <div style="font-family: Arial, sans-serif; color: #111;">
            <h2 style="color: #d9534f;">⚠️ Suspicious Activity Alert</h2>
            <p>Hello,</p>
            <p>We detected unusual activity on your account and temporarily locked it for a few minutes to protect you.</p>
            <p>To regain access, simply try logging in again after a few minutes. If this wasn't you, please change your password immediately.</p>
            <p style="color: #555; font-size: 12px;">Thank you for keeping your account secure.</p>
            <p style="font-weight: bold;">- Security Team</p>
        </div>
    `
                });
            }

            return res.status(400).json({ sucess: false, error: "Invalid credentials." });
        }

        await client.del(ipKey)
        // await client.del(userKey);

        const { accessToken, refreshToken, session_Id } = await signTokens({
            email: user?.email,
            username: user?.username || user?.userId
        })

        const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

        const session = new Session({
            session_Id,
            refreshToken,
            userCreds: {
                email: user?.email,
                ip,
                userAgent
            },
            expiresAt
        })

        session.save()

        res.cookie('refreshToken', refreshToken, {
            httpOnly: true,
            secure: process.env.PROD ? true : false,
            sameSite: process.env.PROD ? 'None' : 'Lax',
            maxAge: 30 * 24 * 60 * 60 * 1000
        });

        await LogQueue.add('Security Event', {
            type: 'LOGIN_SUCCESS',
            severity: 'INFO',
            user: email,
            ip,
            userAgent,
            route: req.originalUrl,
            method: req.method,
            log: `${email} successfully logged in.`,
            metadata: {
                session_Id,
                expiresAt: expiresAt.toISOString()
            }
        });

        return res.status(200).json({ success: true, message: "Successfully signed in.", accessToken })
    } catch (error) {
        console.log(error)
        return res.status(500).json({ success: false, error: "Internal Server Error" });
    }
}

export const getData = async (req, res) => {
    const ip = getClientIp(req);
    const userAgent = req.headers["user-agent"] || "unknown";
    try {
        const data = await User.findOne({ email: req.data.email });

        if (!data) {
            return res.status(404).json({ success: false, error: "No User Found!" });
        }

        await LogQueue.add('Security Event', {
            type: 'DATA_GIVEN',
            severity: 'INFO',
            user: data?.email || req.data.email,
            ip,
            userAgent,
            route: req.originalUrl,
            method: req.method,
            log: `Returned user data: ${data?.yourKey}`,
            metadata: {
                requester: req.data.email,
                timestamp: new Date().toISOString()
            }
        });

        return res.status(200).json({ success: true, data: data.yourKey });
    } catch (error) {
        console.log(error)
        return res.status(500).json({ success: false, error: "Internal Server Error" });
    }
}
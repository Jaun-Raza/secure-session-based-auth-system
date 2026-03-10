import express from 'express';
import { getData, login, register } from '../controllers/auth.js';
import { refreshToken, verifyAccessToken, verifyRefreshToken } from '../middlewares/auth.js';
import { rateLimit } from '../middlewares/bruteForcePreventation.js';
import { LogModel } from '../schemas/log.js';

const Router = express.Router();

Router.route('/').get((req, res) => {
    res.send("Hello World!");
});

Router.route("/auth/register").post(rateLimit, register);
Router.route("/auth/login").post(rateLimit, login);
Router.route("/auth/refresh").post(rateLimit, verifyRefreshToken, refreshToken);
Router.route("/getPrivData").get(rateLimit, verifyAccessToken, getData);
Router.get("/logs", async (req, res) => {
    try {
        const logs = await LogModel
            .find()
            .limit(50);

        res.json({
            success: true,
            logs
        });

    } catch (err) {
        res.status(500).json({
            success: false,
            message: "Failed to fetch logs"
        });
    }
});

export default Router;
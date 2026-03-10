import express from 'express';
import http from 'http';
import { Server } from 'socket.io';
import Router from './routes/router.js'
import serverMiddleware from './middlewares/server.js';
import 'dotenv/config';
import { connectDB } from './db/db.js'
import cookieParser from 'cookie-parser';

const app = express();
app.use(cookieParser());
const server = http.createServer(app);
const io = new Server(server, {
    cors: {
        origin: process.env.MAIN_WEB_URL,
        credentials: true
    }
});

export { io };

const PORT = process.env.PORT || 3000;

app.use((req, res, next) => {
    const allowedOrigins = [process.env.MAIN_WEB_URL];
    const origin = req.headers.origin;

    if (allowedOrigins.includes(origin)) {
        res.setHeader("Access-Control-Allow-Origin", origin);
    }

    res.header(
        "Access-Control-Allow-Headers",
        "Origin, X-Requested-With, Content-Type, Accept, Authorization"
    );

    res.header("Access-Control-Allow-Credentials", true);
    res.header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");

    next();
});

app.options('*splat', (req, res) => {
    res.header('Access-Control-Allow-Origin', req.headers.origin);
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
    res.header('Access-Control-Allow-Credentials', true);
    res.sendStatus(200);
});

app.use(serverMiddleware);
app.use(Router);

await connectDB().then(() => {
    server.listen(PORT, () => {
        console.log('Server running at port: ' + PORT);
    })
})
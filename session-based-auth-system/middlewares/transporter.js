import nodemailer from "nodemailer"

const emailConfig = {
    service: 'gmail',
    auth: {
        user: process.env.USER,
        pass: process.env.PASS
    },
    tls: {
        rejectUnauthorized: false
    }
};

export const transporter = nodemailer.createTransport(emailConfig);
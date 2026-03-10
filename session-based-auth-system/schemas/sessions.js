import mongoose from "mongoose";

const sessionSchema = mongoose.Schema({
    session_Id: {
        type: String,
        required: true,
        unique: true
    },
    refreshToken: {
        type: String,
        required: true,
        unique: true
    },
    status: {
        type: String,
        required: true,
        default: 'active'
    },
    userCreds: {
        email: {
            type: String,
            required: true
        },
        ip: {
            type: String,
            required: true
        },
        userAgent: {
            type: String,
            required: true
        }
    },
    lastUserCreds: {
        lastIp: String,
        lastUserAgent: String,
        lastRefreshAt: Date,
    },
    security: {
        revoked: {
            type: Boolean,
            default: false
        },
        warned: {
            type: Boolean,
            default: false
        }
    },
    expiresAt: {
        type: Date,
        required: true
    }
}, { timestamps: true });

export const Session = mongoose.model('sessions', sessionSchema);
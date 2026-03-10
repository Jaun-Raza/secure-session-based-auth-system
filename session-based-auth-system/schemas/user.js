import mongoose from "mongoose";

const UserSchema = new mongoose.Schema({
    userId: {
        type: String,
        required: true,
        unique: true
    },
    email: {
        type: String,
        required: true,
        unique: true
    },
    password: {
        type: String,
        required: true
    },
    passwordChangedAt: String,
    yourKey: String,
}, {timestamps: true});

export const User = mongoose.model('users', UserSchema);
import mongoose from "mongoose";

const logSchema = new mongoose.Schema({

  type: {
    type: String,
    required: true
  },

  severity: {
    type: String,
    enum: ["INFO", "MEDIUM", "HIGH"],
    default: "INFO"
  },

  user: {
    type: String,
    default: null
  },

  ip: {
    type: String,
    default: null
  },

  userAgent: {
    type: String,
    default: null
  },

  route: {
    type: String,
    default: null
  },

  method: {
    type: String,
    default: null
  },

  attempts: {
    ipAttempts: Number,
    limit: Number
  },

  log: {
    type: String,
    required: true
  },

  metadata: {
    type: mongoose.Schema.Types.Mixed,
    default: {}
  }

}, { timestamps: true });

export const LogModel = mongoose.model("Logs", logSchema);
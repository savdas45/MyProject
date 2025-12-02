// backend/models/user.js
const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, trim: true, unique: true, lowercase: true },
  password: { type: String }, // hashed
  profilePic: { type: String, default: "" } // e.g. /uploads/filename
}, { timestamps: true });

module.exports = mongoose.model('User', userSchema);

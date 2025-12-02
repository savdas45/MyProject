// server.js 
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 5000;
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/s';
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';

app.use(cors());
app.use(express.json());

// ----------------- Ensure uploads directory -----------------
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// serve uploads
app.use('/uploads', express.static(UPLOAD_DIR));

// ----------------- Connect to MongoDB -----------------
mongoose.set('strictQuery', false);
mongoose
  .connect(MONGODB_URI)
  .then(() => console.log('MongoDB connected'))
  .catch((err) => {
    console.error('MongoDB connection error:', err);
    process.exit(1);
  });

// ----------------- User model -----------------
const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, trim: true, lowercase: true, unique: true },
  password: { type: String }, // hashed password
  profilePic: { type: String, default: '' } // can be '/uploads/xxx' or filename or full URL
}, { timestamps: true });

const User = mongoose.model('User', userSchema);

// ----------------- Utility helpers -----------------
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function createHttpError(message, statusCode = 500) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

// ----------------- JWT authMiddleware -----------------
async function authMiddleware(req, res, next) {
  try {
    const authHeader = req.headers['authorization'] || req.headers['Authorization'];
    if (!authHeader) return next(createHttpError('No token provided', 401));

    const parts = authHeader.split(' ');
    if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') {
      return next(createHttpError('Invalid token format', 401));
    }

    const token = parts[1];
    let decoded;
    try {
      decoded = jwt.verify(token, JWT_SECRET);
    } catch (err) {
      return next(createHttpError('Invalid or expired token', 401));
    }

    if (!decoded || !decoded.id) return next(createHttpError('Invalid token payload', 401));

    const user = await User.findById(decoded.id).select('-password');
    if (!user) return next(createHttpError('User not found', 401));

    req.user = user;
    req.token = token;
    next();
  } catch (err) {
    next(err);
  }
}

// ----------------- Multer setup for avatar uploads -----------------
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const id = req.params.id || (req.user && req.user._id) || 'anon';
    const name = `user-${String(id)}-${Date.now()}${ext}`;
    cb(null, name);
  }
});

function fileFilter(req, file, cb) {
  const allowed = /jpeg|jpg|png|webp/;
  const ext = path.extname(file.originalname).toLowerCase().replace('.', '');
  if (allowed.test(ext)) cb(null, true);
  else cb(createHttpError('Only image files are allowed (jpg, jpeg, png, webp)', 400), false);
}

const upload = multer({ storage, fileFilter, limits: { fileSize: 5 * 1024 * 1024 } }); // 5MB

// ----------------- Routes -----------------

// Default
app.get('/', (req, res) => res.send('API is running'));

// --------- Auth: Register ---------
app.post('/auth/register', async (req, res, next) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name || !email || !password) return next(createHttpError('Name, email and password required', 400));
    if (!emailRegex.test(email)) return next(createHttpError('Invalid email', 400));

    const normalized = String(email).trim().toLowerCase();
    const exists = await User.findOne({ email: normalized });
    if (exists) return next(createHttpError('Email already exists', 400));

    const salt = await bcrypt.genSalt(10);
    const hashed = await bcrypt.hash(password, salt);

    const user = new User({ name: name.trim(), email: normalized, password: hashed });
    await user.save();

    const payload = { id: user._id, email: user.email };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });

    const userObj = user.toObject();
    delete userObj.password;

    return res.status(201).json({ success: true, message: 'Registered', user: userObj, token });
  } catch (err) {
    // duplicate key error handling
    if (err && err.code === 11000) return next(createHttpError('Email already exists', 400));
    next(err);
  }
});

// --------- Auth: Login ---------
app.post('/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return next(createHttpError('Email and password required', 400));

    const normalized = String(email).trim().toLowerCase();
    const user = await User.findOne({ email: normalized }).lean();
    if (!user || !user.password) return next(createHttpError('Invalid credentials', 400));

    const match = await bcrypt.compare(password, user.password);
    if (!match) return next(createHttpError('Invalid credentials', 400));

    const payload = { id: user._id, email: user.email };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });

    delete user.password;
    return res.json({ success: true, message: 'Logged in', user, token });
  } catch (err) {
    next(err);
  }
});

// --------- Auth: Get current user ---------
app.get('/auth/me', authMiddleware, async (req, res, next) => {
  try {
    return res.json({ success: true, user: req.user });
  } catch (err) {
    next(err);
  }
});

// --------- Create user (protected) ---------
app.post('/api/users', authMiddleware, async (req, res, next) => {
  try {
    const { name, email, password } = req.body || {};
    if (!name || !email) return next(createHttpError('Name and email required', 400));
    if (!emailRegex.test(email)) return next(createHttpError('Invalid email', 400));

    const normalized = String(email).trim().toLowerCase();

    let hashed;
    if (password) {
      const salt = await bcrypt.genSalt(10);
      hashed = await bcrypt.hash(password, salt);
    }

    const user = new User({ name: name.trim(), email: normalized, password: hashed });
    await user.save();

    const userObj = user.toObject(); delete userObj.password;
    return res.status(201).json({ success: true, message: 'User created', user: userObj });
  } catch (err) {
    if (err && err.code === 11000) return next(createHttpError('Email already exists', 400));
    next(err);
  }
});

// --------- Read (list) users (protected) ---------
// supports: page, limit, q (name search), email (email filter)
app.get('/api/users', authMiddleware, async (req, res, next) => {
  try {
    const page = Math.max(1, parseInt(req.query.page || '1', 10));
    const limit = Math.max(1, Math.min(100, parseInt(req.query.limit || '10', 10)));
    const q = (req.query.q || '').trim();
    const emailFilter = (req.query.email || '').trim();

    const filter = {};
    if (q) filter.name = { $regex: q, $options: 'i' };
    if (emailFilter) filter.email = { $regex: emailFilter, $options: 'i' };

    const count = await User.countDocuments(filter);
    const pages = Math.ceil(count / limit) || 1;
    const skip = (page - 1) * limit;

    const users = await User.find(filter)
      .select('-password')
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit);

    return res.json({ success: true, count, page, pages, limit, users });
  } catch (err) {
    next(err);
  }
});

// --------- Read one user by id (protected) ---------
app.get('/api/users/:id', authMiddleware, async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) return next(createHttpError('Invalid id', 400));

    const user = await User.findById(id).select('-password');
    if (!user) return next(createHttpError('User not found', 404));
    return res.json({ success: true, user });
  } catch (err) {
    next(err);
  }
});

// --------- Update user (protected) ---------
app.put('/api/users/:id', authMiddleware, async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) return next(createHttpError('Invalid id', 400));

    const { name, email, password } = req.body || {};
    if (!name && !email && !password) return next(createHttpError('Provide at least one field to update', 400));

    const update = {};
    if (name) update.name = name.trim();
    if (email) {
      if (!emailRegex.test(email)) return next(createHttpError('Invalid email', 400));
      update.email = email.trim().toLowerCase();
    }
    if (password) {
      const salt = await bcrypt.genSalt(10);
      update.password = await bcrypt.hash(password, salt);
    }

    const updated = await User.findByIdAndUpdate(id, update, { new: true, runValidators: true }).select('-password');
    if (!updated) return next(createHttpError('User not found', 404));
    return res.json({ success: true, message: 'User updated', user: updated });
  } catch (err) {
    if (err && err.code === 11000) return next(createHttpError('Email already exists', 400));
    next(err);
  }
});

// --------- Delete user (protected) ---------
app.delete('/api/users/:id', authMiddleware, async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) return next(createHttpError('Invalid id', 400));

    const deleted = await User.findByIdAndDelete(id).select('-password');
    if (!deleted) return next(createHttpError('User not found', 404));

    // remove avatar file if exists and looks like /uploads/filename
    if (deleted.profilePic && typeof deleted.profilePic === 'string' && deleted.profilePic.startsWith('/uploads')) {
      const fname = path.basename(deleted.profilePic);
      const filepath = path.join(UPLOAD_DIR, fname);
      try {
        if (fs.existsSync(filepath)) fs.unlinkSync(filepath);
      } catch (e) {
        console.warn('Failed to remove avatar file', e);
      }
    }

    return res.json({ success: true, message: 'User deleted', user: deleted });
  } catch (err) {
    next(err);
  }
});

// --------- Upload avatar (protected) ---------
// field name: 'avatar'
app.post('/api/users/:id/avatar', authMiddleware, upload.single('avatar'), async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) return next(createHttpError('Invalid id', 400));
    if (!req.file) return next(createHttpError('No file uploaded', 400));

    const avatarUrl = `/uploads/${req.file.filename}`;
    const updated = await User.findByIdAndUpdate(id, { profilePic: avatarUrl }, { new: true }).select('-password');
    if (!updated) return next(createHttpError('User not found', 404));

    // return full URL so frontend doesn't need to prefix
    const fullUrl = `${req.protocol}://${req.get('host')}${avatarUrl}`;
    return res.json({ success: true, message: 'Avatar uploaded', avatarUrl: fullUrl, user: updated });
  } catch (err) {
    next(err);
  }
});

// ----------------- Global error handler -----------------
function errorHandler(err, req, res, next) {
  // If headers already sent, delegate to default Express error handler
  if (res.headersSent) return next(err);

  console.error('🔥 GLOBAL ERROR:', err);

  const status = err.statusCode || 500;
  const message = err.message || 'Server Error';

  // In production you might want to hide stack traces
  return res.status(status).json({
    success: false,
    message,
    // include error stack first line for convenience in dev
    error: process.env.NODE_ENV === 'production' ? undefined : (err.stack ? err.stack.split('\n')[0] : undefined)
  });
}

app.use(errorHandler);

// ----------------- Start server -----------------
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

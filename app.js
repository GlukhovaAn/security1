require("dotenv").config();
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { v4: uuidv4 } = require("uuid");

const app = express();
app.use(express.json());

const users = [];
const activeSessions = new Map();
const loginLogs = [];

const rateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  message: { error: "Too many login attempts. Try again later." },
});

app.post("/register", async (req, res) => {
  const { username, password, role } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: "Invalid input" });
  }

  const existingUser = users.find((u) => u.username === username);
  if (existingUser) {
    return res.status(400).json({ error: "User already exists" });
  }

  const passwordHash = await bcrypt.hash(password, 12);

  const newUser = {
    id: users.length + 1,
    username,
    passwordHash,
    role: role || "user",
    lastLogin: null,
    resetToken: null,
    resetTokenExpiry: null,
  };

  users.push(newUser);

  res.json({ message: "User registered successfully" });
});

app.post("/login", rateLimiter, async (req, res) => {
  const { username, password } = req.body;

  const user = users.find((u) => u.username === username);

  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    loginLogs.push({ username, success: false, date: new Date() });
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const sessionId = uuidv4();

  activeSessions.set(user.id, sessionId);

  const token = jwt.sign(
    { userId: user.id, role: user.role, sessionId },
    process.env.JWT_SECRET,
    { expiresIn: "15m" }
  );

  user.lastLogin = new Date();

  loginLogs.push({ username, success: true, date: new Date() });

  res.json({ token });
});

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ error: "No token provided" });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const activeSession = activeSessions.get(decoded.userId);

    if (activeSession !== decoded.sessionId) {
      return res.status(401).json({ error: "Session invalidated" });
    }

    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

app.get("/admin", authenticate, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Forbidden" });
  }

  res.json({ message: "Admin panel" });
});

app.get("/profile", authenticate, (req, res) => {
  const user = users.find((u) => u.id === req.user.userId);

  res.json({
    id: user.id,
    username: user.username,
    role: user.role,
    lastLogin: user.lastLogin,
  });
});

app.post("/forgot-password", (req, res) => {
  const { username } = req.body;
  const user = users.find((u) => u.username === username);

  if (!user) {
    return res.json({ message: "If user exists, reset link sent" });
  }

  const resetToken = uuidv4();

  user.resetToken = resetToken;
  user.resetTokenExpiry = Date.now() + 10 * 60 * 1000;

  res.json({ resetToken });
});

app.post("/reset-password", async (req, res) => {
  const { token, newPassword } = req.body;

  const user = users.find(
    (u) => u.resetToken === token && u.resetTokenExpiry > Date.now()
  );

  if (!user) {
    return res.status(400).json({ error: "Invalid or expired token" });
  }

  user.passwordHash = await bcrypt.hash(newPassword, 12);
  user.resetToken = null;
  user.resetTokenExpiry = null;

  res.json({ message: "Password reset successful" });
})
// новый коментарий 

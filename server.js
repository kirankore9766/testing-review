// security-demo.js
// A demo Node.js security program

import express from "express";
import bcrypt from "bcrypt";
import rateLimit from "express-rate-limit";
import cookieParser from "cookie-parser";

const app = express();
app.use(express.json());
app.use(cookieParser());

// ---------- Rate Limiter (security) ----------
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 min
  max: 5, // block after 5 attempts
  message: "Too many login attempts. Try again later.",
});

// ---------- In-memory user DB ----------
const users = []; // demo only

// ---------- Register route with hashing ----------
app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  // basic server-side validation
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password required" });
  }

  // hash password securely
  const hashedPassword = await bcrypt.hash(password, 12);

  users.push({ username, password: hashedPassword });
  return res.json({ message: "User registered securely" });
});

// ---------- Login route with hashing + secure cookie ----------
app.post("/login", loginLimiter, async (req, res) => {
  const { username, password } = req.body;

  const user = users.find((u) => u.username === username);
  if (!user) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  // Set secure cookie
  res.cookie("session", "dummy-session-id", {
    httpOnly: true,        // prevents JS access (XSS protection)
    secure: true,          // only over HTTPS
    sameSite: "Strict",    // prevents CSRF
    maxAge: 60 * 60 * 1000 // 1 hour
  });

  return res.json({ message: "Login successful" });
});

// ---------- Protected route ----------
app.get("/dashb

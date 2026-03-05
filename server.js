const express = require("express");
const session = require("express-session");
const authRouter = require("./auth");
require("dotenv").config();
// Add this right after:
console.log("ENV CHECK:", {
  clientId: process.env.GOOGLE_CLIENT_ID,
  secret: process.env.GOOGLE_CLIENT_SECRET ? "✓ loaded" : "✗ missing",
  redirectUri: process.env.GOOGLE_REDIRECT_URI,
});

const app = express();

// Session middleware (must come before auth routes)
app.use(
  session({
    secret: process.env.SESSION_SECRET || "change-this-secret",
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: process.env.NODE_ENV === "production", // HTTPS only in prod
      httpOnly: true,
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
    },
  })
);

app.use(express.json());
app.use(express.static("public")); // serves index.html from /public folder

// Auth routes
app.use("/auth", authRouter);

// Middleware to protect routes
function requireAuth(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ error: "Not authenticated" });
  }
  next();
}

// --- Public route ---
app.get("/", (req, res) => {
  res.json({
    message: "OAuth Demo API",
    routes: {
      login: "/auth/google",
      logout: "/auth/logout",
      me: "/me (protected)",
    },
  });
});

// --- Protected route ---
app.get("/me", requireAuth, (req, res) => {
  res.json({ user: req.session.user });
});

// --- 404 fallback ---
app.use((req, res) => {
  res.status(404).json({ error: "Route not found" });
});

const PORT = process.env.PORT || 9000;
app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
  console.log(`Login via: http://localhost:${PORT}/auth/google`);
});

const express = require("express");
const router = express.Router();
const { OAuth2Client } = require("google-auth-library");
const crypto = require("crypto");
require("dotenv").config();

const client = new OAuth2Client(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

// Scopes we're requesting from Google
const SCOPES = [
  "https://www.googleapis.com/auth/userinfo.profile",
  "https://www.googleapis.com/auth/userinfo.email",
];

// ─── STEP 1: Redirect user to Google's consent screen ───────────────────────
router.get("/google", (req, res) => {
  // Generate a random state token to prevent CSRF attacks
  const state = crypto.randomBytes(16).toString("hex");
  req.session.oauthState = state;

  const authUrl = client.generateAuthUrl({
    access_type: "offline",   // Gets a refresh token
    prompt: "consent",        // Force consent screen (ensures refresh token is returned)
    scope: SCOPES,
    state,
  });

  res.redirect(authUrl);
});

// ─── STEP 2: Google redirects back here with a code ─────────────────────────
router.get("/google/callback", async (req, res) => {
  const { code, state, error } = req.query;

  // Handle user denying access
  if (error) {
    return res.redirect(`/?error=${encodeURIComponent(error)}`);
  }

  // Validate state to prevent CSRF
  if (!state || state !== req.session.oauthState) {
    return res.status(400).json({ error: "Invalid state parameter. Possible CSRF attack." });
  }
  delete req.session.oauthState; // Clean up

  try {
    // Exchange the authorization code for tokens
    const { tokens } = await client.getToken(code);
    client.setCredentials(tokens);

    // Fetch the user's profile from Google
    const userInfoResponse = await fetch(
      "https://www.googleapis.com/oauth2/v2/userinfo",
      {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      }
    );

    if (!userInfoResponse.ok) {
      throw new Error("Failed to fetch user info from Google");
    }

    const googleUser = await userInfoResponse.json();

    // Store user info in the session
    req.session.user = {
      id: googleUser.id,
      name: googleUser.name,
      email: googleUser.email,
      picture: googleUser.picture,
      // Store tokens if you need to make API calls on behalf of the user
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token ?? null,
    };

    // Redirect to your app's home/dashboard
    res.redirect(process.env.AFTER_LOGIN_REDIRECT || "/me");
  } catch (err) {
    console.error("OAuth callback error:", err.message);
    res.status(500).json({ error: "Authentication failed", details: err.message });
  }
});

// ─── STEP 3: Logout ──────────────────────────────────────────────────────────
router.get("/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ error: "Logout failed" });
    }
    res.redirect("/");
  });
});

module.exports = router;

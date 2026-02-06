import express from "express";
import axios from "axios";
import rateLimit from "express-rate-limit";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(express.json());
app.set("trust proxy", 1);


const {
  PORT,
  TWILIO_ACCOUNT_SID,
  TWILIO_AUTH_TOKEN,
  TWILIO_VERIFY_SERVICE_SID
} = process.env;

const AUTH = {
  username: TWILIO_ACCOUNT_SID,
  password: TWILIO_AUTH_TOKEN
};

const BASE_URL = `https://verify.twilio.com/v2/Services/${TWILIO_VERIFY_SERVICE_SID}`;

/* -------------------- CONCURRENCY LIMITER -------------------- */
function concurrencyLimiter(max) {
  let active = 0;

  return (req, res, next) => {
    if (active >= max) {
      return res.status(429).json({ error: "Too many concurrent requests" });
    }

    active++;
    const done = () => active--;

    res.on("finish", done);
    res.on("close", done);

    next();
  };
}

/* -------------------- RATE LIMITERS -------------------- */
const sendOtpLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 3,
  keyGenerator: (req) => `${req.ip}-${req.body.phone}`,
  standardHeaders: true,
  legacyHeaders: false
});

const verifyOtpLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  keyGenerator: (req) => `${req.ip}-${req.body.phone}`,
  standardHeaders: true,
  legacyHeaders: false
});

/* -------------------- SEND OTP -------------------- */
app.post(
  "/send-otp",
  concurrencyLimiter(20),
  sendOtpLimiter,
  async (req, res) => {
    const { phone } = req.body;
    console.log(`OTP reuest for ${phone}`)
    if (!phone) return res.status(400).json({ error: "Phone required" });

    try {
      const response = await axios.post(
        `${BASE_URL}/Verifications`,
        new URLSearchParams({ To: phone, Channel: "sms" }),
        { auth: AUTH }
      );

      res.json({
        success: true,
        status: response.data.status
      });
    } catch (err) {
      res.status(500).json({
        success: false,
        error: err.response?.data || "Twilio error"
      });
    }
  }
);

/* -------------------- VERIFY OTP -------------------- */
app.post(
  "/verify-otp",
  concurrencyLimiter(20),
  verifyOtpLimiter,
  async (req, res) => {
    const { phone, code } = req.body;
    if (!phone || !code) {
      return res.status(400).json({ error: "Phone and code required" });
    }

    try {
      const response = await axios.post(
        `${BASE_URL}/VerificationCheck`,
        new URLSearchParams({ To: phone, Code: code }),
        { auth: AUTH }
      );

      res.json({
        success: response.data.valid,
        status: response.data.status
      });
    } catch {
      res.status(400).json({
        success: false,
        error: "Invalid or expired code"
      });
    }
  }
);

app.get("/health", (req, res) => res.send("OK"));


app.listen(PORT, '0.0.0.0', () =>
  console.log(`OTP server running on port ${PORT}`)
);

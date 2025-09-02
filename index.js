import express from 'express';
import cors from 'cors';
import sqlite3 from 'sqlite3';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { v2 as cloudinary } from 'cloudinary';
import multer from 'multer';
import dotenv from 'dotenv';

dotenv.config();

const app = express();

const PORT = process.env.PORT || 5000;

// Check environment variables
if (!process.env.JWT_SECRET) {
  console.error("❌ Missing JWT_SECRET in environment variables");
  process.exit(1);
}
if (
  !process.env.CLOUDINARY_CLOUD_NAME ||
  !process.env.CLOUDINARY_API_KEY ||
  !process.env.CLOUDINARY_API_SECRET
) {
  console.error("❌ Missing Cloudinary credentials in environment variables");
  process.exit(1);
}

// CORS configuration allowing your frontend URL(s)
// ✅ Updated CORS configuration in backend/index.js
// ✅ Updated CORS configuration
app.use(
  cors({
    origin: [
      "http://localhost:5173", // ✅ Add for Vite dev server 
      "https://oralvis-frontend-pi.vercel.app", // Your production frontend
      /\.vercel\.app$/ // Allow all Vercel preview deployments
    ],
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    credentials: true,
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);



app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const sqlite = sqlite3.verbose();
const db = new sqlite.Database("database.sqlite");

// Create tables if not exist
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('Technician', 'Dentist'))
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patientName TEXT NOT NULL,
    patientId TEXT NOT NULL,
    scanType TEXT NOT NULL,
    region TEXT NOT NULL,
    imageUrl TEXT NOT NULL,
    uploadDate DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  const hashedPassword = bcrypt.hashSync("password123", 10);
  db.run(
    "INSERT OR IGNORE INTO users (email, password, role) VALUES (?, ?, ?)",
    ["technician@oralvis.com", hashedPassword, "Technician"]
  );
  db.run(
    "INSERT OR IGNORE INTO users (email, password, role) VALUES (?, ?, ?)",
    ["dentist@oralvis.com", hashedPassword, "Dentist"]
  );
});

// Configure Cloudinary
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

// JWT middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Access token required" });
  }
  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: "Invalid token" });
    req.user = user;
    next();
  });
};

// Role-based middleware
const requireRole = (role) => {
  return (req, res, next) => {
    if (req.user.role !== role) {
      return res.status(403).json({ error: "Insufficient permissions" });
    }
    next();
  };
};

// Login endpoint
app.post("/api/login", (req, res) => {
  const { email, password } = req.body;
  db.get("SELECT * FROM users WHERE email = ?", [email], async (err, user) => {
    if (err) {
      return res.status(500).json({ error: "Database error" });
    }
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "24h" }
    );
    res.json({ token, role: user.role, id: user.id });
  });
});

// Signup endpoint
app.post("/api/signup", (req, res) => {
  const { email, password, role } = req.body;
  if (!email || !password || !role) {
    return res.status(400).json({ error: "Email, password, and role are required" });
  }
  if (!["Technician", "Dentist"].includes(role)) {
    return res.status(400).json({ error: "Invalid role" });
  }
  const hashedPassword = bcrypt.hashSync(password, 10);
  db.run(
    "INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
    [email, hashedPassword, role],
    function (err) {
      if (err) {
        if (err.message.includes("UNIQUE constraint failed")) {
          return res.status(400).json({ error: "Email already exists" });
        }
        return res.status(500).json({ error: "Database error" });
      }
      res.json({ message: "User created", id: this.lastID });
    }
  );
});

// Configure multer
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 }, // 10MB
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith("image/")) {
      cb(null, true);
    } else {
      cb(new Error("Only image files are allowed"));
    }
  },
});

// Upload endpoint - Technicians only
app.post(
  "/api/upload",
  authenticateToken,
  requireRole("Technician"),
  upload.single("image"),
  async (req, res) => {
    try {
      const { patientName, patientId, scanType, region } = req.body;
      if (!req.file) {
        return res.status(400).json({ error: "Image file is required" });
      }
      const result = await new Promise((resolve, reject) => {
        cloudinary.uploader
          .upload_stream({ folder: "dental-scans" }, (error, result) => {
            if (error) reject(error);
            else resolve(result);
          })
          .end(req.file.buffer);
      });

      db.run(
        "INSERT INTO scans (patientName, patientId, scanType, region, imageUrl) VALUES (?, ?, ?, ?, ?)",
        [patientName, patientId, scanType, region, result.secure_url],
        function (err) {
          if (err) {
            return res.status(500).json({ error: "Database error" });
          }
          res.json({ message: "Scan uploaded successfully", id: this.lastID });
        }
      );
    } catch (error) {
      res.status(500).json({ error: "Upload failed" });
    }
  }
);

// Get scans endpoint - Dentists only
app.get("/api/scans", authenticateToken, requireRole("Dentist"), (req, res) => {
  db.all("SELECT * FROM scans ORDER BY uploadDate DESC", (err, scans) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json(scans);
  });
});

// Delete scans endpoint - Technicians and Dentists
app.delete("/api/scans/:id", authenticateToken, (req, res) => {
  const userRole = req.user.role;
  if (!["Technician", "Dentist"].includes(userRole)) {
    return res.status(403).json({ error: "Insufficient permissions" });
  }
  const scanId = req.params.id;
  db.get("SELECT * FROM scans WHERE id = ?", [scanId], (err, scan) => {
    if (err) return res.status(500).json({ error: "Database error" });
    if (!scan) return res.status(404).json({ error: "Scan not found" });
    db.run("DELETE FROM scans WHERE id = ?", [scanId], (err) => {
      if (err) return res.status(500).json({ error: "Database error" });
      res.json({ message: "Scan deleted successfully" });
    });
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`✅ Server running on port ${PORT}`);
});

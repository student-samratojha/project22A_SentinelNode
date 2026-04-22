const userModel = require("../db/models/user.model");
const auditModel = require("../db/models/audit.model");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

// ================= AUDIT LOG =================
async function auditLog(req, action, user) {
  try {
    await auditModel.create({
      user: user?._id || null,
      action,
      route: req.originalUrl,
      method: req.method,
      ip: req.ip,
      userAgent: req.get("user-agent"),
    });
  } catch (err) {
    console.error("Audit error:", err);
  }
}

// ================= TOKEN HELPERS =================
const generateAccessToken = (user) => {
  return jwt.sign(
    { userId: user._id, role: user.role, name: user.name, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: "15m" },
  );
};

const generateRefreshToken = (user) => {
  return jwt.sign({ userId: user._id }, process.env.JWT_REFRESH_SECRET, {
    expiresIn: "7d",
  });
};

// ================= REGISTER =================
async function getRegister(req, res) {
  res.render("register");
}

async function postRegister(req, res) {
  try {
    const { name, email, password } = req.body;

    const existingUser = await userModel.findOne({ email });
    if (existingUser) {
      await auditLog(req, "Register Failed - User exists", existingUser);
      return res.status(400).send("User already exists");
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await userModel.create({
      name,
      email,
      password: hashedPassword,
    });

    await auditLog(req, "Register Success", user);

    res.redirect("/auth/login");
  } catch (err) {
    console.error(err);
    res.status(500).send("Register error");
  }
}

// ================= LOGIN =================
async function getLogin(req, res) {
  res.render("login");
}

async function postLogin(req, res) {
  try {
    const { email, password } = req.body;

    const user = await userModel.findOne({ email });
    if (!user) {
      await auditLog(req, "Login Failed - No user", user);
      return res.redirect("/auth/login?User_Not_Found");
    }

    if (user.isDeleted) {
      await auditLog(req, "Login Failed - Deleted user", user);
      return res.redirect("/auth/login?Deleted_User");
    }

    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      await auditLog(req, "Login Failed - Wrong password", user);
      return res.redirect("/auth/login?Invalid_Credentials");
    }

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    // cookie me refresh token
    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: false, // production me true karna
      sameSite: "strict",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    res.cookie("accessToken", accessToken, {
      httpOnly: true,
      secure: false, // production me true karna
      sameSite: "strict",
      maxage: 15 * 60 * 1000,
    });

    await auditLog(req, "Login Success", user);
    if (user.role === "admin") return res.redirect("/admin");
    else return res.redirect("/?Welcome_User");
  } catch (err) {
    console.error(err);
    res.redirect("/auth/login?Login_Failed");
  }
}

// ================= REFRESH TOKEN =================
async function getRefreshToken(req, res) {
  try {
    const token = req.cookies.refreshToken;
    if (!token) return res.status(401).send("No refresh token");

    const decoded = jwt.verify(token, process.env.JWT_REFRESH_SECRET);

    const user = await userModel.findById(decoded.userId);
    if (!user) return res.status(401).send("Invalid user");

    const newAccessToken = generateAccessToken(user);

    res.json({ accessToken: newAccessToken });
  } catch (err) {
    console.error(err);
    res.status(403).send("Invalid refresh token");
  }
}

// ================= LOGOUT =================
async function getLogout(req, res) {
  try {
    res.clearCookie("refreshToken");
    res.redirect("/auth/login");
  } catch (err) {
    console.error("Logout error", err);
  }
}

// ================= EXPORT =================
module.exports = {
  getRegister,
  postRegister,
  getLogin,
  postLogin,
  getRefreshToken,
  getLogout,
  generateAccessToken, // Export generateAccessToken for use in middleware
};

const jwt = require("jsonwebtoken");
const userModel = require("../db/models/user.model"); // userModel को इम्पोर्ट करें
const { generateAccessToken } = require("../controllers/auth.controller"); // generateAccessToken को इम्पोर्ट करें

// ================= AUTHENTICATE USER =================
const isAuthenticate = async (req, res, next) => {
  try {
    let accessToken = req.cookies.accessToken;
    const refreshToken = req.cookies.refreshToken;

    // पहले एक्सेस टोकन को वेरिफाई करने का प्रयास करें
    if (accessToken) {
      try {
        const decodedAccess = jwt.verify(accessToken, process.env.JWT_SECRET);
        req.user = decodedAccess;
        return next();
      } catch (accessError) {
        // एक्सेस टोकन अमान्य या एक्सपायर हो गया है
        if (accessError.name === "TokenExpiredError" || accessError.name === "JsonWebTokenError") {
          console.log("Access token expired or invalid. Attempting to refresh...");
          // रिफ्रेश टोकन लॉजिक पर आगे बढ़ें
        } else {
          console.error("Auth Error (Access Token):", accessError.message);
          res.clearCookie("accessToken");
          res.clearCookie("refreshToken");
          return res.redirect("/auth/login?Invalid_Access_Token");
        }
      }
    }

    // यदि एक्सेस टोकन अनुपस्थित था या अमान्य/एक्सपायर हो गया था, तो रिफ्रेश टोकन का प्रयास करें
    if (refreshToken) {
      try {
        const decodedRefresh = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);
        const user = await userModel.findById(decodedRefresh.userId);

        if (!user) {
          res.clearCookie("refreshToken");
          return res.redirect("/auth/login?Invalid_Refresh_Token");
        }

        // नया एक्सेस टोकन जनरेट करें
        const newAccessToken = generateAccessToken(user);
        res.cookie("accessToken", newAccessToken, {
          httpOnly: true,
          secure: false, // production me true karna
          sameSite: "strict",
          maxAge: 15 * 60 * 1000, // 15 minutes
        });

        req.user = jwt.decode(newAccessToken); // नए एक्सेस टोकन के पेलोड से यूजर जानकारी सेट करें
        return next();
      } catch (refreshError) {
        console.error("Auth Error (Refresh Token):", refreshError.message);
        res.clearCookie("refreshToken");
        res.clearCookie("accessToken"); // किसी भी अमान्य एक्सेस टोकन को भी साफ़ करें
        return res.redirect("/auth/login?Refresh_Failed");
      }
    }

    // यदि न तो एक्सेस टोकन और न ही रिफ्रेश टोकन वैध/उपस्थित है
    return res.redirect("/auth/login?Please_Login");
  } catch (error) {
    console.error("Auth Error (General):", error.message);
    res.clearCookie("accessToken");
    res.clearCookie("refreshToken");
    return res.redirect("/auth/login?Something_Went_Wrong");
  }
};

// ================= ADMIN CHECK =================
const isAdmin = (req, res, next) => {
  // ... (यह फ़ंक्शन अपरिवर्तित रहता है)
  // आपका मौजूदा isAdmin फ़ंक्शन यहाँ रहेगा
  try {
    if (!req.user) {
      return res.status(401).send("Unauthorized");
    }
    if (req.user.role !== "admin") {
      return res.status(403).send("Access denied - Admin only");
    }
    next();
  } catch (error) {
    console.error("Admin Error:", error.message);
    return res.redirect("/auth/login?Something_Went_Wrong");
  }
};

module.exports = {
  isAuthenticate,
  isAdmin,
};

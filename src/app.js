const express = require("express");
const app = express();
require("dotenv").config();
const path = require("path");
const cookieParser = require("cookie-parser");
const authRoutes = require("./routes/auth.routes");
const { isAuthenticate } = require("./middleware/auth.middleware");
const connect = require("./db/db");
connect();
app.use(express.static(path.join(__dirname, "public")));
app.use(express.json());
app.use(cookieParser());
app.use(express.urlencoded({ extended: true }));
app.set("view engine", "ejs");
app.use("/auth", authRoutes);
app.get("/", async (req, res) => {
  try {
    res.redirect("/auth/dashboard?Welcome_User");
  } catch (err) {
    console.log(err);
  }
});
module.exports = app;

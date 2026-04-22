const router = require("express").Router();
const authController = require("../controllers/auth.controller");
const secureController = require("../controllers/secure.controller");
const authMiddleware = require("../middleware/auth.middleware");

router.get("/register", authController.getRegister);
router.post("/register", authController.postRegister);
router.get("/login", authController.getLogin);
router.post("/login", authController.postLogin);
router.get("/refresh", authController.getRefreshToken);
router.get("/logout", authMiddleware.isAuthenticate, authController.getLogout);
router.get(
  "/admin",
  authMiddleware.isAuthenticate,
  authMiddleware.isAdmin,
  secureController.getAdmin,
);
router.get(
  "/delete/:id",
  authMiddleware.isAuthenticate,
  authMiddleware.isAdmin,
  secureController.deleteUser,
);

router.get(
  "/editor",
  authMiddleware.isAuthenticate,
  secureController.getEditor,
);
router.get(
  "/dashboard",
  authMiddleware.isAuthenticate,
  secureController.getUserDashboard,
);

module.exports = router;

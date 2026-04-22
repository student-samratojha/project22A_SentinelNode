const userModel = require("../db/models/user.model");
const auditModel = require("../db/models/audit.model");

async function getAdmin(req, res) {
  try {
    const users = await userModel.find();
    const audits = await auditModel
      .find()
      .sort({ createdAt: -1 })
      .limit(10)
      .populate("user");
    res.render("admin", { users, admin: req.user, audits });
  } catch (err) {
    console.error(err);
    res.status(500).send("Admin error");
  }
}

async function deleteUser(req, res) {
  try {
    const userId = req.params.id;
    await userModel.findByIdAndUpdate(userId, { isDeleted: true });
    res.redirect("/admin");
  } catch (err) {
    console.error(err);
    res.status(500).send("Delete user");
  }
}

async function getEditor(req, res) {
try{
    res.render("codeEditor",{user:req.user});
}catch(err){
    console.error(err);
    res.status(500).send("Editor error");
}
}
async function getUserDashboard(req, res) {
try{
    res.render("index",{user:req.user});
}catch(err){
    console.error(err);
    res.status(500).send("Editor error");
}
}
module.exports = {
  getAdmin,
  getEditor,
  getUserDashboard,
  deleteUser,
};

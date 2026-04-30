import express from "express";
import mongoose from "mongoose";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import multer from "multer";

const app = express();
app.use(express.json());

await mongoose.connect("mongodb://127.0.0.1:27017/taskdb");

const SECRET = "secretkey";

const upload = multer({ dest: "uploads/" });

const Admin = mongoose.model("Admin", {
  username: String,
  password: String
});

const User = mongoose.model("User", {
  name: String,
  email: String,
  username: String,
  photo: String
});

function verifyToken(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.json({ message: "No token" });

  jwt.verify(token, SECRET, (err, data) => {
    if (err) return res.json({ message: "Invalid token" });
    next();
  });
}

app.post("/register", async (req, res) => {
  const { username, password } = req.body;
  const hash = await bcrypt.hash(password, 10);

  const admin = await Admin.create({ username, password: hash });
  res.json(admin);
});

app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const admin = await Admin.findOne({ username });
  if (!admin) return res.json({ message: "Admin not found" });

  const match = await bcrypt.compare(password, admin.password);
  if (!match) return res.json({ message: "Wrong password" });

  const token = jwt.sign({ id: admin._id }, SECRET);
  res.json({ token });
});

app.post("/users", verifyToken, upload.single("photo"), async (req, res) => {
  const user = await User.create({
    name: req.body.name,
    email: req.body.email,
    username: req.body.username,
    photo: req.file?.path
  });
  res.json(user);
});

app.get("/users", verifyToken, async (req, res) => {
  const users = await User.find();
  res.json(users);
});

app.get("/users/:id", verifyToken, async (req, res) => {
  const user = await User.findById(req.params.id);
  res.json(user);
});

app.put("/users/:id", verifyToken, async (req, res) => {
  const user = await User.findByIdAndUpdate(req.params.id, req.body, {
    new: true
  });
  res.json(user);
});

app.delete("/users/:id", verifyToken, async (req, res) => {
  await User.findByIdAndDelete(req.params.id);
  res.json({ message: "Deleted" });
});

app.listen(3000, () => console.log("Server running"));
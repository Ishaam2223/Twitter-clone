import { generateTokenAndSetCookie } from "../lib/utils/generateToken.js";
import User from "../models/user.model.js";
import bcrypt from "bcryptjs";

// 🔹 Signup Controller
export const signup = async (req, res) => {
	try {
		const { fullName, username, email, password } = req.body;

		// ✅ Trim inputs to remove unwanted spaces
		const trimmedUsername = username.trim();
		const trimmedEmail = email.trim();

		console.log("🔹 Signup request received:", { fullName, username: trimmedUsername, email: trimmedEmail });

		// ✅ Validate Email Format
		const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
		if (!emailRegex.test(trimmedEmail)) {
			console.log("🔴 Invalid email format:", trimmedEmail);
			return res.status(400).json({ error: "Invalid email format" });
		}

		// ✅ Check if Username Already Exists
		const existingUser = await User.findOne({ username: trimmedUsername });
		if (existingUser) {
			console.log("🔴 Username already taken:", trimmedUsername);
			return res.status(400).json({ error: "Username is already taken" });
		}

		// ✅ Check if Email Already Exists
		const existingEmail = await User.findOne({ email: trimmedEmail });
		if (existingEmail) {
			console.log("🔴 Email already taken:", trimmedEmail);
			return res.status(400).json({ error: "Email is already taken" });
		}

		// ✅ Ensure Password is Strong
		if (password.length < 6) {
			console.log("🔴 Weak password (less than 6 characters)");
			return res.status(400).json({ error: "Password must be at least 6 characters long" });
		}

		// ✅ Hash the Password
		const salt = await bcrypt.genSalt(10);
		const hashedPassword = await bcrypt.hash(password, salt);

		// ✅ Create and Save New User
		const newUser = new User({
			fullName,
			username: trimmedUsername,
			email: trimmedEmail,
			password: hashedPassword,
		});

		await newUser.save();
		console.log("✅ User created successfully:", newUser.username);

		// ✅ Generate Token and Set Cookie
		generateTokenAndSetCookie(newUser._id, res);

		// ✅ Send Response
		res.status(201).json({
			_id: newUser._id,
			fullName: newUser.fullName,
			username: newUser.username,
			email: newUser.email,
			followers: newUser.followers,
			following: newUser.following,
			profileImg: newUser.profileImg,
			coverImg: newUser.coverImg,
		});
	} catch (error) {
		console.error("🚨 Error in signup controller:", error.message);
		res.status(500).json({ error: "Internal Server Error" });
	}
};

// 🔹 Login Controller
export const login = async (req, res) => {
	try {
		const { username, password } = req.body;

		// ✅ Trim username to avoid space issues
		const trimmedUsername = username.trim();
		console.log("🔹 Login request received for:", trimmedUsername);

		// ✅ Check if User Exists
		const user = await User.findOne({ username: trimmedUsername });
		if (!user) {
			console.log("🔴 User not found:", trimmedUsername);
			return res.status(400).json({ error: "Invalid username or password" });
		}

		// ✅ Compare Passwords
		const isPasswordCorrect = await bcrypt.compare(password, user.password);
		console.log("🔹 Password match result:", isPasswordCorrect);

		if (!isPasswordCorrect) {
			console.log("🔴 Incorrect password for user:", trimmedUsername);
			return res.status(400).json({ error: "Invalid username or password" });
		}

		// ✅ Generate Token and Set Cookie
		generateTokenAndSetCookie(user._id, res);
		console.log("✅ Login successful:", trimmedUsername);

		// ✅ Send Response
		res.status(200).json({
			_id: user._id,
			fullName: user.fullName,
			username: user.username,
			email: user.email,
			followers: user.followers,
			following: user.following,
			profileImg: user.profileImg,
			coverImg: user.coverImg,
		});
	} catch (error) {
		console.error("🚨 Error in login controller:", error.message);
		res.status(500).json({ error: "Internal Server Error" });
	}
};

// 🔹 Logout Controller
export const logout = async (req, res) => {
	try {
		res.cookie("jwt", "", { maxAge: 0 });
		console.log("✅ User logged out");
		res.status(200).json({ message: "Logged out successfully" });
	} catch (error) {
		console.error("🚨 Error in logout controller:", error.message);
		res.status(500).json({ error: "Internal Server Error" });
	}
};

// 🔹 Get User Data Controller
export const getMe = async (req, res) => {
	try {
		const user = await User.findById(req.user._id).select("-password");
		if (!user) {
			console.log("🔴 User not found in getMe:", req.user._id);
			return res.status(404).json({ error: "User not found" });
		}
		console.log("✅ User data retrieved:", user.username);
		res.status(200).json(user);
	} catch (error) {
		console.error("🚨 Error in getMe controller:", error.message);
		res.status(500).json({ error: "Internal Server Error" });
	}
};

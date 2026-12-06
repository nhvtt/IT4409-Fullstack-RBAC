const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const User = require("../models/User");
const { authenticate } = require("../middleware/auth");
const { fail, detail, userView } = require("../utils/http");

const router = express.Router();

const ACCESS_TTL = Number(
    process.env.ACCESS_TOKEN_TTL || 3600
);

// 1. API dang nhap
router.post("/auth/tokens", async (req, res) => {

    const { grantType, email, password } = req.body || {};

    const details = [];

    // Kiem tra du lieu dau vao
    if (grantType !== "password") {
        details.push(
            detail(
                "grantType",
                "UNSUPPORTED",
                "grantType phải là 'password'."
            )
        );
    }

    if (typeof email !== "string" || !email.trim()) {
        details.push(
            detail("email", "REQUIRED", "Thiếu email hợp lệ.")
        );
    }

    if (typeof password !== "string" || !password) {
        details.push(
            detail("password", "REQUIRED", "Thiếu mật khẩu hợp lệ.")
        );
    }

    if (details.length) {
        return fail(
            res,
            400,
            "VALIDATION_ERROR",
            "Dữ liệu đầu vào không hợp lệ.",
            details
        );
    }

    // Tim tai khoan chua bi xoa
    const user = await User.findOne({
        email: email.trim().toLowerCase(),
        status: { $ne: "deleted" }
    }).select("+passwordHash");

    // Kiem tra mat khau
    const ok = user && (
        await bcrypt.compare(password, user.passwordHash)
    );

    if (!ok) {
        return fail(
            res,
            401,
            "INVALID_CREDENTIALS",
            "Email hoặc mật khẩu không đúng."
        );
    }

    // Kiem tra tai khoan bi khoa
    if (user.status === "locked") {
        return fail(
            res,
            403,
            "ACCOUNT_LOCKED",
            "Tài khoản đã bị khóa."
        );
    }

    // Cap nhat thoi gian dang nhap
    user.lastLoginAt = new Date();

    await user.save();

    // Tao JWT
    const accessToken = jwt.sign(
        {
            sub: String(user._id)
        },
        process.env.JWT_SECRET,
        {
            expiresIn: ACCESS_TTL
        }
    );

    res.set("Cache-Control", "no-store");

    return res.status(200).json({
        tokenType: "Bearer",
        accessToken,
        expiresIn: ACCESS_TTL
    });
});

// 2. API lay thong tin nguoi dang nhap
router.get("/me", authenticate, (req, res) => {

    return res.status(200).json({
        ...userView(req.user),
        permissions: [...req.permissions].sort()
    });
});

module.exports = router;
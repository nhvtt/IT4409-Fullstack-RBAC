const jwt = require("jsonwebtoken");
const User = require("../models/User");
require("../models/Role");
const { fail } = require("../utils/http");

// 1. Xac thuc nguoi dung
async function authenticate(req, res, next) {

    // Lay Bearer token tu header Authorization
    const match = (req.get("Authorization") || "")
        .match(/^Bearer\s+(.+)$/i);

    // Kiem tra token co ton tai khong
    if (!match) {
        return fail(
            res,
            401,
            "UNAUTHENTICATED",
            "Thiếu access token. Gửi header Authorization: Bearer <token>."
        );
    }

    // Xac minh token
    let payload;

    try {
        payload = jwt.verify(
            match[1],
            process.env.JWT_SECRET
        );

    } catch (err) {

        if (err.name === "TokenExpiredError") {
            return fail(
                res,
                401,
                "TOKEN_EXPIRED",
                "Access token đã hết hạn. Vui lòng đăng nhập lại."
            );
        }

        return fail(
            res,
            401,
            "INVALID_TOKEN",
            "Access token không hợp lệ."
        );
    }

    // Tim nguoi dung va lay thong tin vai tro
    const user = await User.findById(payload.sub)
        .populate("roles");

    // Kiem tra trang thai tai khoan
    if (!user || user.status !== "active") {
        return fail(
            res,
            401,
            "INVALID_TOKEN",
            "Phiên đăng nhập không còn hiệu lực."
        );
    }

    // Luu thong tin nguoi dung vao request
    req.user = user;

    // Tinh tap hop quyen hieu luc
    req.permissions = new Set(
        user.roles.flatMap((r) => r.permissions)
    );

    // Chuyen sang middleware tiep theo
    next();
}

// 2. Kiem tra quyen
function requirePermission(...codes) {

    return (req, res, next) => {

        // Tim cac quyen con thieu
        const missing = codes.filter(
            (c) => !req.permissions.has(c)
        );

        // Tu choi neu khong du quyen
        if (missing.length) {
            return fail(
                res,
                403,
                "FORBIDDEN",
                `Bạn không có quyền thực hiện thao tác này (cần: ${missing.join(", ")}).`
            );
        }

        next();
    };
}

module.exports = {
    authenticate,
    requirePermission
};
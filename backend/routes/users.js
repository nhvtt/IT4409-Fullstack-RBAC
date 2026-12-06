const express = require("express");
const bcrypt = require("bcryptjs");

const User = require("../models/User");
const Role = require("../models/Role");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const {
    missingPermissions,
    isLastSuperAdmin
} = require("../utils/rbac");

const {
    fail,
    detail,
    notAllowedFields,
    isObjectId,
    parsePaging,
    parseSort,
    escapeRegex,
    pageMeta,
    userView,
    roleSummary
} = require("../utils/http");

const router = express.Router();

// Moi endpoint deu can xac thuc
router.use(authenticate);

// Tim nguoi dung theo ID
async function loadUser(req, res, next) {
    const { userId } = req.params;

    const user = isObjectId(userId)
        ? await User.findOne({
            _id: userId,
            status: { $ne: "deleted" }
        }).populate("roles")
        : null;

    if (!user) {
        return fail(
            res,
            404,
            "USER_NOT_FOUND",
            "Không tìm thấy người dùng."
        );
    }

    req.target = user;

    next();
}
// GET /users
router.get("/", requirePermission("users:read"), async (req, res) => {

    const q = req.query;
    const details = [];

    // Kiem tra phan trang
    const { page, limit } = parsePaging(q, details);

    // Kiem tra sap xep
    const sort = parseSort(
        q.sort || "-createdAt",
        ["fullName", "email", "createdAt", "lastLoginAt"],
        details
    );

    // Kiem tra trang thai
    if (q.status && !["active", "locked"].includes(q.status)) {
        details.push(
            detail(
                "status",
                "INVALID_VALUE",
                "status phải là active hoặc locked."
            )
        );
    }

    // TODO: Kiem tra roleId la ObjectId hop le
    // TODO: Kiem tra tu khoa q co it nhat 2 ky tu

    if (details.length) {
        return fail(
            res,
            400,
            "INVALID_QUERY_PARAMETER",
            "Tham số truy vấn không hợp lệ.",
            details
        );
    }

    // Loc nguoi dung chua bi xoa
    const filter = {
        status: q.status || { $ne: "deleted" }
    };

    // Loc theo vai tro
    if (q.roleId) {
        filter.roles = q.roleId;
    }

    // Tim kiem theo ho ten hoac email
    if (q.q) {
        const re = {
            $regex: escapeRegex(String(q.q).trim()),
            $options: "i"
        };

        filter.$or = [
            { fullName: re },
            { email: re }
        ];
    }

    // Truy van danh sach va dem so ban ghi
    const [items, totalItems] = await Promise.all([
        User.find(filter)
            .sort({ ...sort, _id: 1 })
            .skip((page - 1) * limit)
            .limit(limit)
            .populate("roles"),

        User.countDocuments(filter)
    ]);

    return res.json({
        data: items.map(userView),
        meta: pageMeta(page, limit, totalItems)
    });
});

// GET /users/:userId
router.get(
    "/:userId",
    requirePermission("users:read"),
    loadUser,
    (req, res) => res.json(userView(req.target))
);

module.exports = router;
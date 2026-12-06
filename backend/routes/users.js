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
    // Kiem tra roleId
    if (q.roleId !== undefined &&
        (typeof q.roleId !== "string" || !isObjectId(q.roleId))) {
        details.push(
            detail(
                "roleId",
                "INVALID_VALUE",
                "roleId phải là ObjectId hợp lệ."
            )
        );
    }
    // TODO: Kiem tra tu khoa q co it nhat 2 ky tu
    // Kiem tra tu khoa tim kiem
    if (q.q !== undefined &&
        (typeof q.q !== "string" || q.q.trim().length < 2)) {
        details.push(
            detail(
                "q",
                "INVALID_VALUE",
                "Từ khóa tìm kiếm phải có ít nhất 2 ký tự."
            )
        );
    }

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
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// POST /users
router.post("/", requirePermission("users:create"), async (req, res) => {

    const body = req.body || {};

    // 1. Kiem tra du lieu dau vao
    const details = notAllowedFields(body, [
        "email",
        "fullName",
        "phone",
        "password",
        "roleIds"
    ]);

    if (!body.password) {
        details.push(
            detail("password", "REQUIRED",
                "Mật khẩu không được để trống.")
        );
    } else if (
        typeof body.password !== "string" ||
        !PASSWORD_RE.test(body.password)
    ) {
        details.push(
            detail("password", "WEAK_PASSWORD",
                "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt.")
        );
    }

    // TODO 1: Kiem tra roleIds
    // Kiem tra roleIds
    if (body.roleIds !== undefined) {
        if (
            !Array.isArray(body.roleIds) ||
            !body.roleIds.every(
                id => typeof id === "string" && isObjectId(id)
            )
        ) {
            details.push(
                detail(
                    "roleIds",
                    "INVALID_VALUE",
                    "roleIds phải là mảng ObjectId hợp lệ."
                )
            );
        }
    }

    if (details.length) {
        return fail(
            res, 400, "VALIDATION_ERROR",
            "Dữ liệu đầu vào không hợp lệ.",
            details
        );
    }

    // 2. Kiem tra vai tro
    let roles = [];
    const roleIds = [...new Set(body.roleIds || [])];

    if (roleIds.length) {

        if (!req.permissions.has("roles:assign")) {
            return fail(
                res, 403, "FORBIDDEN",
                "Gán role khi tạo người dùng cần quyền roles:assign."
            );
        }

        roles = await Role.find({
            _id: { $in: roleIds }
        });

        if (roles.length !== roleIds.length) {
            return fail(
                res, 400, "ROLE_NOT_FOUND",
                "Có role không tồn tại trong roleIds."
            );
        }

        // TODO 2: Chong leo thang dac quyen
        // Chong leo thang dac quyen
        const codes = roles.flatMap(r => r.permissions);

        const missing = missingPermissions(
            codes,
            req.permissions
        );

        if (missing.length > 0) {
            return fail(
                res,
                403,
                "PRIVILEGE_ESCALATION",
                `Không thể gán vai trò vì bạn không có quyền: ${missing.join(", ")}.`
            );
        }

    } else {
        roles = await Role.find({ code: "member" });
    }

    // 3. Kiem tra email trung
    if (body.email && await User.exists({
        email: String(body.email).trim().toLowerCase()
    })) {
        return fail(
            res, 409, "EMAIL_ALREADY_EXISTS",
            "Email đã được sử dụng."
        );
    }

    // 4. Tao nguoi dung
    const user = await User.create({
        email: body.email,
        fullName: body.fullName,
        phone: body.phone ?? null,
        passwordHash: await bcrypt.hash(body.password, 10),
        roles: roles.map((r) => r._id)
    });

    await user.populate("roles");

    return res.status(201)
        .location(`${req.baseUrl}/${user._id}`)
        .json(userView(user));
});


// PATCH /users/:userId
router.patch(
    "/:userId",
    requirePermission("users:update"),
    loadUser,
    async (req, res) => {

        const user = req.target;
        const body = req.body || {};

        const allowedFields = [
            "fullName",
            "phone",
            "email",
            "status"
        ];

        const details = notAllowedFields(body, allowedFields);

        if (
            body.status !== undefined &&
            !["active", "locked"].includes(body.status)
        ) {
            details.push(
                detail("status", "INVALID_VALUE",
                    "status phải là active hoặc locked.")
            );
        }

        if (details.length) {
            return fail(
                res, 400, "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        if (body.status === "locked") {
            if (String(req.user._id) === String(user._id)) {
                return fail(
                    res, 403, "SELF_ACTION_FORBIDDEN",
                    "Không thể tự khóa tài khoản của mình."
                );
            }

            if (
                user.status === "active" &&
                await isLastSuperAdmin(user)
            ) {
                return fail(
                    res, 409, "LAST_SUPER_ADMIN",
                    "Không thể khóa super-admin cuối cùng."
                );
            }
        }

        if (typeof body.email === "string") {
            const existingUser = await User.exists({
                _id: { $ne: user._id },
                email: body.email.trim().toLowerCase()
            });

            if (existingUser) {
                return fail(
                    res, 409, "EMAIL_ALREADY_EXISTS",
                    "Email đã được sử dụng."
                );
            }
        }

        for (const k of allowedFields) {
            if (k in body) {
                user[k] = body[k];
            }
        }

        await user.save();

        return res.json(userView(user));
    }
);

// DELETE /users/:userId
router.delete(
    "/:userId",
    requirePermission("users:delete"),
    loadUser,
    async (req, res) => {

        const user = req.target;

        // TODO 1: Chan tu xoa tai khoan
        String(req.user._id) === String(user._id)
        // TODO 2: Bao ve super-admin cuoi cung
        user.status === "active" &&
            await isLastSuperAdmin(user)
        // Xoa mem nguoi dung
        user.status = "deleted";

        await user.save();

        return res.status(204).end();
    }
);
module.exports = router;
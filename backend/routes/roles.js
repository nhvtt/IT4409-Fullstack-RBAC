const express = require("express");

const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");

const {
    authenticate,
    requirePermission
} = require("../middleware/auth");

const { missingPermissions } = require("../utils/rbac");

const {
    fail,
    detail,
    notAllowedFields,
    isObjectId,
    parsePaging,
    parseSort,
    escapeRegex,
    pageMeta,
    roleView
} = require("../utils/http");

const router = express.Router();

router.use(authenticate);

// Dem so nguoi dung dang mang vai tro
const countUsers = (roleId) =>
    User.countDocuments({
        roles: roleId,
        status: { $ne: "deleted" }
    });

// Tim vai tro theo ID
async function loadRole(req, res, next) {
    const role = isObjectId(req.params.roleId)
        ? await Role.findById(req.params.roleId)
        : null;

    if (!role) {
        return fail(
            res, 404, "ROLE_NOT_FOUND",
            "Không tìm thấy vai trò."
        );
    }

    req.role = role;
    next();
}
// GET /roles
router.get("/", requirePermission("roles:read"), async (req, res) => {

    const q = req.query;
    const details = [];

    const { page, limit } = parsePaging(q, details);

    const sort = parseSort(
        q.sort || "name",
        ["name", "code", "createdAt"],
        details
    );

    if (q.q !== undefined &&
        (typeof q.q !== "string" || q.q.trim().length < 2)) {
        details.push(
            detail("q", "INVALID_VALUE",
                "Từ khóa phải có ít nhất 2 ký tự.")
        );
    }

    if (details.length) {
        return fail(
            res, 400, "INVALID_QUERY_PARAMETER",
            "Tham số truy vấn không hợp lệ.",
            details
        );
    }

    const filter = {};

    if (q.q) {
        const re = {
            $regex: escapeRegex(q.q.trim()),
            $options: "i"
        };

        filter.$or = [
            { name: re },
            { code: re }
        ];
    }

    const [roles, totalItems] = await Promise.all([
        Role.find(filter)
            .sort({ ...sort, _id: 1 })
            .skip((page - 1) * limit)
            .limit(limit),

        Role.countDocuments(filter)
    ]);

    const counts = await Promise.all(
        roles.map(r => countUsers(r._id))
    );

    return res.json({
        data: roles.map((r, i) => roleView(r, counts[i])),
        meta: pageMeta(page, limit, totalItems)
    });
});

// GET /roles/:roleId
router.get(
    "/:roleId",
    requirePermission("roles:read"),
    loadRole,
    async (req, res) => {

        const userCount = await countUsers(req.role._id);

        return res.json(roleView(req.role, userCount));
    }
);
async function checkPermissionList(perms) {
    if (
        !Array.isArray(perms) ||
        !perms.every(p => typeof p === "string")
    ) {
        return {
            status: 400,
            code: "VALIDATION_ERROR",
            details: [
                detail(
                    "permissions",
                    "INVALID_TYPE",
                    "permissions phải là mảng mã quyền."
                )
            ]
        };
    }

    const known = new Set(
        (await Permission.find({
            code: { $in: perms }
        })).map(p => p.code)
    );

    const unknown = perms.filter(p => !known.has(p));

    if (unknown.length) {
        return {
            status: 400,
            code: "PERMISSION_NOT_FOUND",
            details: unknown.map(p =>
                detail(
                    "permissions",
                    "NOT_FOUND",
                    `Quyền '${p}' không tồn tại.`
                )
            )
        };
    }

    return null;
}

// POST /roles
router.post(
    "/",
    requirePermission("roles:create"),
    async (req, res) => {

        const body = req.body || {};

        const details = notAllowedFields(body, [
            "code",
            "name",
            "description",
            "permissions"
        ]);

        if (details.length) {
            return fail(
                res, 400, "VALIDATION_ERROR",
                "Dữ liệu đầu vào không hợp lệ.",
                details
            );
        }

        const invalid = await checkPermissionList(
            body.permissions
        );

        if (invalid) {
            return fail(
                res,
                invalid.status,
                invalid.code,
                "Danh sách quyền không hợp lệ.",
                invalid.details
            );
        }

        // TODO 1: Chong leo thang dac quyen

        // TODO 2: Kiem tra trung code

        // TODO 3: Tao role va tra ve 201
    }
);

// DELETE /roles/:roleId
router.delete(
    "/:roleId",
    requirePermission("roles:delete"),
    loadRole,
    async (req, res) => {

        const role = req.role;

        // Kiem tra vai tro he thong
        if (role.isSystem) {
            return fail(
                res, 409, "SYSTEM_ROLE_PROTECTED",
                "Không thể xóa vai trò hệ thống."
            );
        }

        // TODO: Kiem tra vai tro dang duoc su dung

        await role.deleteOne();

        return res.status(204).end();
    }
);
module.exports = router;
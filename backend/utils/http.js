const mongoose = require("mongoose");

// 1. Tra ve loi theo dinh dang thong nhat
function fail(res, status, code, message, details) {
    const error = { code, message };

    if (details && details.length) {
        error.details = details;
    }

    return res.status(status).json({ error });
}

// 2. Tao thong tin chi tiet cua loi
const detail = (field, issue, message) => ({
    field,
    issue,
    message
});

// 3. Kiem tra cac truong khong duoc phep
function notAllowedFields(body, allowed) {
    return Object.keys(body || {})
        .filter((k) => !allowed.includes(k))
        .map((k) =>
            detail(
                k,
                "FIELD_NOT_ALLOWED",
                `Trường '${k}' không được phép gửi lên endpoint này.`
            )
        );
}

// 4. Kiem tra ObjectId cua MongoDB
const isObjectId = (id) =>
    mongoose.isValidObjectId(id) &&
    String(new mongoose.Types.ObjectId(id)) === String(id);

// 5. Kiem tra tham so phan trang
function parsePaging(query, details) {
    const page =
        query.page === undefined ? 1 : Number(query.page);

    const limit =
        query.limit === undefined ? 10 : Number(query.limit);

    if (!Number.isInteger(page) || page < 1) {
        details.push(
            detail(
                "page",
                "INVALID_VALUE",
                "page phải là số nguyên ≥ 1."
            )
        );
    }

    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
        details.push(
            detail(
                "limit",
                "OUT_OF_RANGE",
                "limit phải trong khoảng 1–100."
            )
        );
    }

    return { page, limit };
}

// 6. Kiem tra tham so sap xep
function parseSort(raw, allowed, details) {
    const sort = {};

    for (const part of String(raw)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)) {

        const field = part.replace(/^-/, "");

        if (!allowed.includes(field)) {
            details.push(
                detail(
                    "sort",
                    "FIELD_NOT_SORTABLE",
                    `Không sắp xếp được theo '${field}'.`
                )
            );

            continue;
        }

        sort[field] = part.startsWith("-") ? -1 : 1;
    }

    return sort;
}

// 7. Thoat ky tu dac biet trong regex
const escapeRegex = (s) =>
    String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// 8. Tao metadata phan trang
const pageMeta = (page, limit, totalItems) => ({
    page,
    limit,
    totalItems,
    totalPages: Math.max(1, Math.ceil(totalItems / limit))
});

// 9. Rut gon thong tin vai tro
const roleSummary = (r) => ({
    id: String(r._id),
    code: r.code,
    name: r.name
});

// 10. Chuan hoa du lieu nguoi dung
function userView(u) {
    return {
        id: String(u._id),
        email: u.email,
        fullName: u.fullName,
        phone: u.phone,
        status: u.status,
        roles: (u.roles || [])
            .filter((r) => r && r.code)
            .map(roleSummary),
        lastLoginAt: u.lastLoginAt,
        createdAt: u.createdAt,
        updatedAt: u.updatedAt
    };
}

// 11. Chuan hoa du lieu vai tro
function roleView(r, userCount) {
    return {
        id: String(r._id),
        code: r.code,
        name: r.name,
        description: r.description,
        isSystem: r.isSystem,
        permissions: [...r.permissions],
        userCount,
        createdAt: r.createdAt,
        updatedAt: r.updatedAt
    };
}

// Xuat cac ham de su dung trong Backend
module.exports = {
    fail,
    detail,
    notAllowedFields,
    isObjectId,
    parsePaging,
    parseSort,
    escapeRegex,
    pageMeta,
    userView,
    roleView,
    roleSummary
};
require("dotenv").config();

const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");

const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

// 1. Danh sach 10 quyen
const PERMISSIONS = [
    ["users:read", "Xem danh sách và chi tiết người dùng"],
    ["users:create", "Tạo người dùng"],
    ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
    ["users:delete", "Xóa người dùng"],
    ["roles:read", "Xem vai trò và quyền của vai trò"],
    ["roles:create", "Tạo vai trò"],
    ["roles:update", "Sửa vai trò, thay bộ quyền"],
    ["roles:delete", "Xóa vai trò"],
    ["roles:assign", "Gán hoặc gỡ vai trò"],
    ["permissions:read", "Xem danh mục quyền"]
].map(([code, description]) => ({
    code,
    resource: code.split(":")[0],
    action: code.split(":")[1],
    description
}));

// 2. Danh sach vai tro
const ROLES = [
    {
        code: "super-admin",
        name: "Quản trị viên tối cao",
        isSystem: true,
        permissions: PERMISSIONS.map((p) => p.code)
    },
    {
        code: "user-manager",
        name: "Quản lý người dùng",
        isSystem: true,
        permissions: [
            "users:read",
            "users:create",
            "users:update",
            "roles:read",
            "roles:assign",
            "permissions:read"
        ]
    },
    {
        code: "auditor",
        name: "Kiểm toán viên",
        isSystem: true,
        permissions: [
            "users:read",
            "roles:read",
            "permissions:read"
        ]
    },
    {
        code: "member",
        name: "Thành viên",
        isSystem: true,
        permissions: []
    },
    {
        code: "tro-giang",
        name: "Trợ giảng",
        description: "Hỗ trợ xem danh sách người dùng",
        isSystem: false,
        permissions: [
            "users:read",
            "roles:read"
        ]
    }
];

// 3. Danh sach nguoi dung ban dau
// Thay email va ho ten bang thong tin thuc te

const USERS = [
    {
        email: "20235458@sis.hust.edu.vn",
        fullName: "Nguyen Huu Vinh",
        phone: null,
        password: process.env.SEED_ADMIN_PASSWORD,
        roles: ["super-admin"]
    },
    {
        email: "20235457@example.com",
        fullName: "Pham Van Viet",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["user-manager"]
    },
    {
        email: "auditor@example.com",
        fullName: "Thanh vien nhom 2",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["auditor"]
    },
    {
        email: "member1@example.com",
        fullName: "Sinh vien 1",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["member"]
    },
    {
        email: "member2@example.com",
        fullName: "Sinh vien 2",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["member"]
    },
    {
        email: "member3@example.com",
        fullName: "Sinh vien 3",
        phone: null,
        password: process.env.SEED_USER_PASSWORD,
        roles: ["member", "tro-giang"]
    }
];

// 4. Ham khoi tao du lieu
async function seed() {
    try {
        // Kiem tra bien moi truong
        if (
            !process.env.MONGODB_URI ||
            !process.env.SEED_ADMIN_PASSWORD ||
            !process.env.SEED_USER_PASSWORD
        ) {
            throw new Error("Thieu bien moi truong trong file .env");
        }

        // Ket noi MongoDB
        await mongoose.connect(process.env.MONGODB_URI);

        console.log("Connected to MongoDB");

        // Kiem tra database
        if (mongoose.connection.name !== "it4409_rbac") {
            throw new Error("Database khong dung: it4409_rbac");
        }

        // Kiem tra du lieu cu
        const counts = await Promise.all([
            Permission.countDocuments(),
            Role.countDocuments(),
            User.countDocuments()
        ]);

        if (counts.some((count) => count > 0)) {
            throw new Error(
                "Database da co du lieu. Dung seed de tranh mat du lieu."
            );
        }

        // Khoi tao unique index
        await Promise.all([
            Permission.init(),
            Role.init(),
            User.init()
        ]);

        // Tao danh sach quyen
        await Permission.insertMany(PERMISSIONS);

        console.log("Created permissions");

        // Tao danh sach vai tro
        const roles = await Role.insertMany(ROLES);

        console.log("Created roles");

        // Anh xa ma vai tro sang ObjectId
        const roleId = Object.fromEntries(
            roles.map((r) => [r.code, r._id])
        );

        // Tao nguoi dung
        for (const u of USERS) {
            await User.create({
                email: u.email,
                fullName: u.fullName,
                phone: u.phone ?? null,
                passwordHash: await bcrypt.hash(u.password, 10),
                roles: u.roles.map((code) => roleId[code]),
                status: "active"
            });

            console.log(`Created user: ${u.email}`);
        }

        // Thong bao ket qua
        console.log("==============================");
        console.log("Seed completed successfully");
        console.log(`Permissions: ${PERMISSIONS.length}`);
        console.log(`Roles: ${roles.length}`);
        console.log(`Users: ${USERS.length}`);
        console.log("==============================");

    } catch (err) {
        console.error("Seed error:", err.message);
        process.exitCode = 1;

    } finally {
        await mongoose.disconnect();
        console.log("Disconnected from MongoDB");
    }
}

seed();
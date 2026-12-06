require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const { fail, detail } = require("./utils/http");

const app = express();

// Cau hinh CORS
const allowed = (process.env.CORS_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

app.use(cors({
    origin: (origin, cb) =>
        cb(null, !origin || allowed.includes(origin)),

    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],

    allowedHeaders: ["Authorization", "Content-Type"],

    exposedHeaders: ["Location"]
}));

// Doc du lieu JSON
app.use(express.json({ limit: "100kb" }));

// API kiem tra hoat dong cua server
app.get("/api/v1/health", (req, res) => {
    res.status(200).json({
        status: "ok",
        database: mongoose.connection.readyState === 1
            ? "connected"
            : "disconnected"
    });
});

// Routes - se kich hoat sau khi tao cac file
// app.use("/api/v1", require("./routes/auth"));
// app.use("/api/v1/users", require("./routes/users"));
// app.use("/api/v1/roles", require("./routes/roles"));
// app.use("/api/v1/permissions", require("./routes/permissions"));

// Xu ly endpoint khong ton tai
app.use((req, res) => {
    return fail(
        res,
        404,
        "ENDPOINT_NOT_FOUND",
        `Không có endpoint ${req.method} ${req.path}.`
    );
});

// Xu ly loi tap trung
app.use((err, req, res, next) => {

    if (err.type === "entity.parse.failed") {
        return fail(
            res,
            400,
            "MALFORMED_JSON",
            "Body không phải JSON hợp lệ."
        );
    }

    if (err.name === "ValidationError") {
        const details = Object.values(err.errors).map((e) =>
            detail(
                e.path,
                e.kind === "required" ? "REQUIRED" : "INVALID_VALUE",
                e.message
            )
        );

        return fail(
            res,
            400,
            "VALIDATION_ERROR",
            "Dữ liệu đầu vào không hợp lệ.",
            details
        );
    }

    if (err.code === 11000) {
        // TODO: Phan biet email trung va ma vai tro trung
        return fail(
            res,
            409,
            "CONFLICT",
            "Dữ liệu bị trùng."
        );
    }

    console.error(err);

    return fail(
        res,
        500,
        "INTERNAL_ERROR",
        "Đã có lỗi phía server. Vui lòng thử lại sau."
    );
});

// Cong hoat dong
const PORT = Number(process.env.PORT || 3001);

// Ket noi MongoDB va khoi dong server
async function startServer() {
    try {
        await mongoose.connect(process.env.MONGODB_URI);

        console.log("Connected to MongoDB");

        app.listen(PORT, () => {
            console.log(
                `Server running on http://localhost:${PORT}`
            );
        });

    } catch (err) {
        console.error("MongoDB Error:", err.message);
        process.exit(1);
    }
}

startServer();
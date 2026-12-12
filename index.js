import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";

const app = express();
const port = process.env.PORT || 8000;
const jwtSecret = process.env.JWT_SECRET || "dev-secret-change-in-production";

const allowedOrigins = [
  "http://localhost:3000",
  ...(process.env.CLIENT_URL
    ? process.env.CLIENT_URL.split(",").map((url) => url.trim()).filter(Boolean)
    : []),
];

app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      const isAllowed =
        allowedOrigins.includes(origin) || origin.endsWith(".vercel.app");
      if (isAllowed) {
        return callback(null, true);
      }
      return callback(new Error("Not allowed by CORS"));
    },
    credentials: true,
  })
);
app.use(express.json());

const uri = process.env.MONGODB_URI;
const client = uri ? new MongoClient(uri, { maxPoolSize: 10 }) : null;

let isConnected = false;
let usersCollection;
let menuItemsCollection;
let ordersCollection;
let transactionsCollection;

async function connectToMongoDB() {
  if (
    isConnected &&
    usersCollection &&
    menuItemsCollection &&
    ordersCollection &&
    transactionsCollection
  ) {
    return;
  }
  if (!client) {
    throw new Error("MONGODB_URI is not defined in environment variables.");
  }

  await client.connect();
  isConnected = true;

  const db = client.db(process.env.DB_NAME || "pizzahubDB");
  usersCollection = db.collection("users");
  menuItemsCollection = db.collection("menuItems");
  ordersCollection = db.collection("orders");
  transactionsCollection = db.collection("transactions");
}

function normalizeMenuItem(doc) {
  if (!doc) return null;
  const images =
    Array.isArray(doc.images) && doc.images.length > 0
      ? doc.images
      : doc.image
        ? [doc.image]
        : [];
  const itemName = doc.itemName || doc.title || "Untitled Pizza";
  return {
    ...doc,
    itemName,
    title: itemName,
    images,
    image: images[0] || "",
  };
}

app.use(async (req, res, next) => {
  try {
    await connectToMongoDB();
    next();
  } catch (err) {
    console.error("MongoDB connection error:", err);
    res.status(500).json({ message: "Database connection failed." });
  }
});

function verifyToken(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res
      .status(401)
      .json({ message: "Unauthorized access. Token missing." });
  }

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, jwtSecret);
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token." });
  }
}

async function attachDbUser(req, res, next) {
  try {
    const email = String(req.user?.email || "").toLowerCase();
    const dbUser = await usersCollection.findOne({ email });
    if (!dbUser) {
      return res.status(404).json({ message: "User not found." });
    }
    if (dbUser.isBlocked) {
      return res.status(403).json({ message: "Account is blocked." });
    }
    req.dbUser = dbUser;
    next();
  } catch {
    res.status(500).json({ message: "Failed to verify user." });
  }
}

function verifyRole(...roles) {
  return (req, res, next) => {
    if (!req.dbUser || !roles.includes(req.dbUser.role)) {
      return res.status(403).json({ message: "Forbidden access." });
    }
    next();
  };
}

app.get("/", (req, res) => {
  res.send("PizzaHub Server is running.");
});

// Public aggregated summary across the 4 collections (no sensitive user/order/payment records)
app.get("/api/home-summary", async (req, res) => {
  try {
    const [
      approvedMenuCount,
      completedOrdersCount,
      partnerKitchensCount,
      activeSubscriptionsCount,
    ] = await Promise.all([
      menuItemsCollection.countDocuments({ status: "approved" }),
      ordersCollection.countDocuments({ status: { $ne: "cancelled" } }),
      usersCollection.countDocuments({ isBlocked: { $ne: true } }),
      transactionsCollection.countDocuments({
        status: { $in: ["paid", "active", "completed"] },
      }),
    ]);

    res.json({
      approvedMenuCount,
      completedOrdersCount,
      partnerKitchensCount,
      activeSubscriptionsCount,
    });
  } catch {
    res.status(500).json({ message: "Failed to load home summary." });
  }
});

// Issue JWT and upsert user profile (never allow public admin registration)
app.post("/api/auth/token", async (req, res) => {
  try {
    const {
      email,
      name,
      image = "",
      photoURL = "",
      businessName = "",
      requestedRole = "customer",
    } = req.body;

    if (!email) {
      return res
        .status(400)
        .json({ message: "Email is required to issue token." });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const displayName =
      (name && String(name).trim()) || normalizedEmail.split("@")[0];
    const profileImage = String(image || photoURL || "").trim();
    const existingUser = await usersCollection.findOne({
      email: normalizedEmail,
    });

    if (existingUser?.isBlocked) {
      return res.status(403).json({ message: "Your account is blocked." });
    }

    const assignedRole = existingUser?.role
      ? existingUser.role
      : requestedRole === "vendor"
        ? "vendor"
        : "customer";

    const updateDoc = {
      email: normalizedEmail,
      name: displayName,
      image: profileImage,
      role: assignedRole,
      lastLoginAt: new Date(),
    };

    if (assignedRole === "vendor" && businessName.trim()) {
      updateDoc.businessName = businessName.trim();
    }

    await usersCollection.updateOne(
      { email: normalizedEmail },
      {
        $set: updateDoc,
        $setOnInsert: {
          isBlocked: false,
          subscriptionPlan: "free",
          subscriptionExpiresAt: null,
          createdAt: new Date(),
        },
      },
      { upsert: true }
    );

    const token = jwt.sign(
      { email: normalizedEmail, name: displayName, role: assignedRole },
      jwtSecret,
      { expiresIn: "7d" }
    );

    res.json({
      token,
      role: assignedRole,
      name: displayName,
      image: profileImage,
    });
  } catch (err) {
    console.error("Auth token error:", err);
    res.status(500).json({ message: "Failed to save user and issue token." });
  }
});

app.get("/api/menu/featured", async (req, res) => {
  try {
    const items = await menuItemsCollection
      .find({ status: "approved" })
      .sort({ createdAt: -1 })
      .limit(6)
      .toArray();
    res.json(items.map(normalizeMenuItem));
  } catch {
    res.status(500).json({ message: "Failed to fetch featured pizzas." });
  }
});

app.get("/api/menu", async (req, res) => {
  try {
    const { category, search, location, sort } = req.query;
    const query = { status: "approved" };

    if (category && category !== "All") {
      query.category = category;
    }
    if (search && String(search).trim()) {
      const regex = { $regex: String(search).trim(), $options: "i" };
      query.$or = [{ itemName: regex }, { title: regex }];
    }
    if (location && String(location).trim() && location !== "All") {
      query.location = { $regex: String(location).trim(), $options: "i" };
    }

    let sortStage = { createdAt: -1 };
    if (sort === "price-asc") sortStage = { price: 1 };
    if (sort === "price-desc") sortStage = { price: -1 };

    const items = await menuItemsCollection
      .find(query)
      .sort(sortStage)
      .toArray();
    res.json(items.map(normalizeMenuItem));
  } catch {
    res.status(500).json({ message: "Failed to fetch menu items." });
  }
});

app.get("/api/menu/:id", verifyToken, attachDbUser, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ message: "Invalid menu item ID." });
    }

    const item = await menuItemsCollection.findOne({ _id: new ObjectId(id) });
    if (!item) {
      return res.status(404).json({ message: "Menu item not found." });
    }

    res.json(normalizeMenuItem(item));
  } catch {
    res.status(500).json({ message: "Failed to fetch menu item details." });
  }
});

app.post(
  "/api/menu",
  verifyToken,
  attachDbUser,
  verifyRole("vendor", "admin"),
  async (req, res) => {
    try {
      const {
        itemName,
        title,
        description,
        category,
        image,
        images,
        location,
        price,
      } = req.body;

      const resolvedName = String(itemName || title || "").trim();
      const resolvedImages =
        Array.isArray(images) && images.length > 0
          ? images.map((img) => String(img).trim()).filter(Boolean)
          : image
            ? [String(image).trim()]
            : [];
      const numericPrice = Number(price);

      if (
        !resolvedName ||
        !description ||
        !category ||
        resolvedImages.length === 0 ||
        !location ||
        Number.isNaN(numericPrice) ||
        numericPrice <= 0
      ) {
        return res
          .status(400)
          .json({ message: "Valid item details, image, and price are required." });
      }

      if (
        req.dbUser.role === "vendor" &&
        req.dbUser.subscriptionPlan !== "premium"
      ) {
        const activeCount = await menuItemsCollection.countDocuments({
          vendorId: req.dbUser._id.toString(),
          status: { $in: ["pending", "approved"] },
        });
        if (activeCount >= 3) {
          return res.status(403).json({
            message:
              "Free plan allows up to 3 active/pending items. Upgrade to Premium for unlimited items.",
          });
        }
      }

      const newItem = {
        vendorId: req.dbUser._id.toString(),
        vendorEmail: req.dbUser.email,
        itemName: resolvedName,
        category: String(category).trim(),
        description: String(description).trim(),
        price: numericPrice,
        location: String(location).trim(),
        images: resolvedImages,
        status: req.dbUser.role === "admin" ? "approved" : "pending",
        createdAt: new Date(),
      };

      const result = await menuItemsCollection.insertOne(newItem);
      res.status(201).json({
        message: "Menu item submitted.",
        insertedId: result.insertedId,
        item: normalizeMenuItem({ _id: result.insertedId, ...newItem }),
      });
    } catch {
      res.status(500).json({ message: "Failed to create menu item." });
    }
  }
);

app.post(
  "/api/orders",
  verifyToken,
  attachDbUser,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const {
        itemId,
        menuItemId,
        quantity = 1,
        deliveryDate = "",
        deliveryAddress = "",
        message = "",
      } = req.body;

      const targetId = itemId || menuItemId;
      const qty = Number(quantity);
      const trimmedAddress = String(deliveryAddress).trim();
      const trimmedDate = String(deliveryDate).trim();

      if (
        !ObjectId.isValid(targetId) ||
        !Number.isInteger(qty) ||
        qty < 1 ||
        !trimmedAddress
      ) {
        return res.status(400).json({
          message:
            "Valid itemId, quantity, and deliveryAddress are required.",
        });
      }

      const pizza = await menuItemsCollection.findOne({
        _id: new ObjectId(targetId),
      });
      if (!pizza) {
        return res.status(404).json({ message: "Pizza item not found." });
      }
      if (pizza.status !== "approved") {
        return res.status(400).json({
          message: "Only approved and active menu items can be ordered.",
        });
      }

      const customerId = req.dbUser._id.toString();
      if (
        pizza.vendorId === customerId ||
        pizza.vendorEmail === req.dbUser.email
      ) {
        return res
          .status(403)
          .json({ message: "You cannot order your own menu item." });
      }

      const duplicateQuery = {
        customerId,
        itemId: pizza._id.toString(),
        status: { $in: ["pending", "accepted"] },
        ...(trimmedDate ? { deliveryDate: trimmedDate } : {}),
      };

      const existingActiveOrder = await ordersCollection.findOne(duplicateQuery);
      if (existingActiveOrder) {
        return res.status(409).json({
          message:
            "You already have an active order for this item on the selected date.",
        });
      }

      const normalizedItem = normalizeMenuItem(pizza);
      const totalAmount = Number((pizza.price * qty).toFixed(2));

      const orderDoc = {
        itemId: pizza._id.toString(),
        vendorId: pizza.vendorId || "",
        customerId,
        pizzaTitle: normalizedItem.itemName,
        image: normalizedItem.image,
        vendorEmail: pizza.vendorEmail || "",
        customerEmail: req.dbUser.email,
        customerName: req.dbUser.name,
        quantity: qty,
        unitPrice: pizza.price,
        totalAmount,
        deliveryDate: trimmedDate,
        deliveryAddress: trimmedAddress,
        message: String(message || "").trim(),
        status: "pending",
        createdAt: new Date(),
      };

      const result = await ordersCollection.insertOne(orderDoc);
      res.status(201).json({
        message: "Order placed.",
        insertedId: result.insertedId,
        order: { _id: result.insertedId, ...orderDoc },
      });
    } catch {
      res.status(500).json({ message: "Failed to place order." });
    }
  }
);

app.get("/api/my-orders", verifyToken, attachDbUser, async (req, res) => {
  try {
    const customerId = req.dbUser._id.toString();
    const orders = await ordersCollection
      .find({
        $or: [{ customerId }, { customerEmail: req.dbUser.email }],
      })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(orders);
  } catch {
    res.status(500).json({ message: "Failed to fetch orders." });
  }
});

// ==================== PROFILE ROUTES ====================
app.get("/api/profile", verifyToken, attachDbUser, async (req, res) => {
  const {
    _id,
    email,
    name,
    image,
    role,
    businessName,
    subscriptionPlan,
    isBlocked,
    createdAt,
  } = req.dbUser;
  res.json({
    _id,
    email,
    name,
    image: image || "",
    role,
    businessName: businessName || "",
    subscriptionPlan: subscriptionPlan || "free",
    isBlocked: Boolean(isBlocked),
    createdAt,
  });
});

app.patch("/api/profile", verifyToken, attachDbUser, async (req, res) => {
  try {
    const { name, image, businessName } = req.body;
    const updates = {};

    if (typeof name === "string" && name.trim()) {
      updates.name = name.trim();
    }
    if (typeof image === "string") {
      updates.image = image.trim();
    }
    if (req.dbUser.role === "vendor" && typeof businessName === "string") {
      updates.businessName = businessName.trim();
    }

    await usersCollection.updateOne(
      { _id: req.dbUser._id },
      { $set: updates }
    );

    const updatedUser = await usersCollection.findOne({ _id: req.dbUser._id });
    res.json({
      message: "Profile updated successfully.",
      user: {
        _id: updatedUser._id,
        email: updatedUser.email,
        name: updatedUser.name,
        image: updatedUser.image || "",
        role: updatedUser.role,
        businessName: updatedUser.businessName || "",
        subscriptionPlan: updatedUser.subscriptionPlan || "free",
      },
    });
  } catch {
    res.status(500).json({ message: "Failed to update profile." });
  }
});

// ==================== CUSTOMER ORDER CANCEL ====================
app.patch(
  "/api/orders/:id/cancel",
  verifyToken,
  attachDbUser,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).json({ message: "Invalid order ID." });
      }

      const order = await ordersCollection.findOne({ _id: new ObjectId(id) });
      if (!order) {
        return res.status(404).json({ message: "Order not found." });
      }
      if (
        order.customerId !== req.dbUser._id.toString() &&
        order.customerEmail !== req.dbUser.email
      ) {
        return res.status(403).json({ message: "Forbidden access." });
      }
      if (order.status !== "pending") {
        return res
          .status(400)
          .json({ message: "Only pending orders can be cancelled." });
      }

      await ordersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status: "cancelled", updatedAt: new Date() } }
      );

      res.json({ message: "Order cancelled." });
    } catch {
      res.status(500).json({ message: "Failed to cancel order." });
    }
  }
);

// ==================== VENDOR ROUTES ====================
app.get(
  "/api/vendor/menu",
  verifyToken,
  attachDbUser,
  verifyRole("vendor", "admin"),
  async (req, res) => {
    try {
      const vendorId = req.dbUser._id.toString();
      const items = await menuItemsCollection
        .find({
          $or: [{ vendorId }, { vendorEmail: req.dbUser.email }],
        })
        .sort({ createdAt: -1 })
        .toArray();
      res.json(items.map(normalizeMenuItem));
    } catch {
      res.status(500).json({ message: "Failed to fetch vendor menu items." });
    }
  }
);

app.patch(
  "/api/menu/:id",
  verifyToken,
  attachDbUser,
  verifyRole("vendor", "admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).json({ message: "Invalid menu item ID." });
      }

      const existing = await menuItemsCollection.findOne({
        _id: new ObjectId(id),
      });
      if (!existing) {
        return res.status(404).json({ message: "Menu item not found." });
      }

      const isOwner =
        existing.vendorId === req.dbUser._id.toString() ||
        existing.vendorEmail === req.dbUser.email;
      if (req.dbUser.role !== "admin" && !isOwner) {
        return res.status(403).json({ message: "Forbidden access." });
      }

      const { itemName, description, category, location, price, image } =
        req.body;
      const updates = { updatedAt: new Date() };

      if (itemName && String(itemName).trim())
        updates.itemName = String(itemName).trim();
      if (description && String(description).trim())
        updates.description = String(description).trim();
      if (category && String(category).trim())
        updates.category = String(category).trim();
      if (location && String(location).trim())
        updates.location = String(location).trim();
      if (
        price !== undefined &&
        !Number.isNaN(Number(price)) &&
        Number(price) > 0
      ) {
        updates.price = Number(price);
      }
      if (image && String(image).trim()) {
        updates.images = [String(image).trim()];
      }
      if (req.dbUser.role === "vendor") {
        updates.status = "pending";
      }

      await menuItemsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: updates }
      );
      res.json({ message: "Menu item updated." });
    } catch {
      res.status(500).json({ message: "Failed to update menu item." });
    }
  }
);

app.delete(
  "/api/menu/:id",
  verifyToken,
  attachDbUser,
  verifyRole("vendor", "admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).json({ message: "Invalid menu item ID." });
      }

      const existing = await menuItemsCollection.findOne({
        _id: new ObjectId(id),
      });
      if (!existing) {
        return res.status(404).json({ message: "Menu item not found." });
      }

      const isOwner =
        existing.vendorId === req.dbUser._id.toString() ||
        existing.vendorEmail === req.dbUser.email;
      if (req.dbUser.role !== "admin" && !isOwner) {
        return res.status(403).json({ message: "Forbidden access." });
      }

      await menuItemsCollection.deleteOne({ _id: new ObjectId(id) });
      res.json({ message: "Menu item deleted." });
    } catch {
      res.status(500).json({ message: "Failed to delete menu item." });
    }
  }
);

app.get(
  "/api/vendor/orders",
  verifyToken,
  attachDbUser,
  verifyRole("vendor", "admin"),
  async (req, res) => {
    try {
      const vendorId = req.dbUser._id.toString();
      const orders = await ordersCollection
        .find({
          $or: [{ vendorId }, { vendorEmail: req.dbUser.email }],
        })
        .sort({ createdAt: -1 })
        .toArray();
      res.json(orders);
    } catch {
      res.status(500).json({ message: "Failed to fetch vendor orders." });
    }
  }
);

app.patch(
  "/api/vendor/orders/:id/status",
  verifyToken,
  attachDbUser,
  verifyRole("vendor", "admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;
      if (
        !ObjectId.isValid(id) ||
        !["accepted", "rejected", "delivered"].includes(status)
      ) {
        return res.status(400).json({ message: "Invalid order ID or status." });
      }

      const order = await ordersCollection.findOne({ _id: new ObjectId(id) });
      if (!order) {
        return res.status(404).json({ message: "Order not found." });
      }

      const isOwner =
        order.vendorId === req.dbUser._id.toString() ||
        order.vendorEmail === req.dbUser.email;
      if (req.dbUser.role !== "admin" && !isOwner) {
        return res.status(403).json({ message: "Forbidden access." });
      }

      await ordersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status, updatedAt: new Date() } }
      );
      res.json({ message: `Order marked as ${status}.` });
    } catch {
      res.status(500).json({ message: "Failed to update order status." });
    }
  }
);

// ==================== ADMIN ROUTES ====================
app.get(
  "/api/admin/users",
  verifyToken,
  attachDbUser,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const users = await usersCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();
      res.json(users);
    } catch {
      res.status(500).json({ message: "Failed to fetch users." });
    }
  }
);

app.patch(
  "/api/admin/users/:id",
  verifyToken,
  attachDbUser,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      if (!ObjectId.isValid(id)) {
        return res.status(400).json({ message: "Invalid user ID." });
      }

      const { role, isBlocked } = req.body;
      const updates = {};
      if (["customer", "vendor", "admin"].includes(role)) {
        updates.role = role;
      }
      if (typeof isBlocked === "boolean") {
        updates.isBlocked = isBlocked;
      }

      await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: updates }
      );
      res.json({ message: "User updated successfully." });
    } catch {
      res.status(500).json({ message: "Failed to update user." });
    }
  }
);

app.get(
  "/api/admin/menu",
  verifyToken,
  attachDbUser,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const items = await menuItemsCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();
      res.json(items.map(normalizeMenuItem));
    } catch {
      res.status(500).json({ message: "Failed to fetch all menu items." });
    }
  }
);

app.patch(
  "/api/admin/menu/:id/status",
  verifyToken,
  attachDbUser,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;
      if (
        !ObjectId.isValid(id) ||
        !["approved", "rejected", "pending"].includes(status)
      ) {
        return res.status(400).json({ message: "Invalid item ID or status." });
      }

      await menuItemsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status, updatedAt: new Date() } }
      );
      res.json({ message: `Menu item marked as ${status}.` });
    } catch {
      res.status(500).json({ message: "Failed to update menu status." });
    }
  }
);

if (!process.env.VERCEL) {
  connectToMongoDB()
    .then(() => {
      app.listen(port, () => {
        console.log(`Server listening on port ${port}`);
      });
    })
    .catch((err) => {
      console.error("Failed to start server:", err);
      process.exit(1);
    });
}

export default app;
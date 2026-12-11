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
    const email = req.user.email.toLowerCase();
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

// Issue JWT and upsert user profile (default role is customer)
app.post("/api/auth/token", async (req, res) => {
  try {
    const { email, name, photoURL = "", requestedRole = "customer" } = req.body;
    if (!email) {
      return res
        .status(400)
        .json({ message: "Email is required to issue token." });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const displayName = (name && name.trim()) || normalizedEmail.split("@")[0];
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

    await usersCollection.updateOne(
      { email: normalizedEmail },
      {
        $set: {
          email: normalizedEmail,
          name: displayName,
          photoURL: photoURL.trim(),
          role: assignedRole,
          lastLoginAt: new Date(),
        },
        $setOnInsert: {
          isBlocked: false,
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

    res.json({ token, role: assignedRole });
  } catch (err) {
    console.error("Auth token error:", err);
    res
      .status(500)
      .json({ message: "Failed to save user and issue token." });
  }
});

app.get("/api/menu/featured", async (req, res) => {
  try {
    const items = await menuItemsCollection
      .find({ status: "approved" })
      .sort({ createdAt: -1 })
      .limit(6)
      .toArray();
    res.json(items);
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
    if (search && search.trim()) {
      query.title = { $regex: search.trim(), $options: "i" };
    }
    if (location && location.trim()) {
      query.location = { $regex: location.trim(), $options: "i" };
    }

    let sortStage = { createdAt: -1 };
    if (sort === "price-asc") sortStage = { price: 1 };
    if (sort === "price-desc") sortStage = { price: -1 };

    const items = await menuItemsCollection
      .find(query)
      .sort(sortStage)
      .toArray();
    res.json(items);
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

    res.json(item);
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
      const { title, description, category, image, location, price } = req.body;
      const numericPrice = Number(price);

      if (
        !title ||
        !description ||
        !category ||
        !image ||
        !location ||
        Number.isNaN(numericPrice) ||
        numericPrice <= 0
      ) {
        return res
          .status(400)
          .json({ message: "Valid pizza details and price are required." });
      }

      const newItem = {
        title: title.trim(),
        description: description.trim(),
        category: category.trim(),
        image: image.trim(),
        location: location.trim(),
        price: numericPrice,
        vendorEmail: req.dbUser.email,
        status: req.dbUser.role === "admin" ? "approved" : "pending",
        createdAt: new Date(),
      };

      const result = await menuItemsCollection.insertOne(newItem);
      res.status(201).json({
        message: "Menu item submitted.",
        insertedId: result.insertedId,
        item: { _id: result.insertedId, ...newItem },
      });
    } catch {
      res.status(500).json({ message: "Failed to create menu item." });
    }
  }
);

app.post("/api/orders", verifyToken, attachDbUser, async (req, res) => {
  try {
    const { menuItemId, quantity = 1, deliveryAddress = "" } = req.body;
    const qty = Number(quantity);

    if (!ObjectId.isValid(menuItemId) || !Number.isInteger(qty) || qty < 1) {
      return res
        .status(400)
        .json({ message: "Valid menuItemId and positive quantity are required." });
    }

    const pizza = await menuItemsCollection.findOne({
      _id: new ObjectId(menuItemId),
    });
    if (!pizza) {
      return res.status(404).json({ message: "Pizza item not found." });
    }

    const totalAmount = Number((pizza.price * qty).toFixed(2));
    const orderDoc = {
      menuItemId: pizza._id.toString(),
      pizzaTitle: pizza.title,
      image: pizza.image,
      vendorEmail: pizza.vendorEmail,
      customerEmail: req.dbUser.email,
      customerName: req.dbUser.name,
      quantity: qty,
      unitPrice: pizza.price,
      totalAmount,
      deliveryAddress: deliveryAddress.trim(),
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
});

app.get("/api/my-orders", verifyToken, attachDbUser, async (req, res) => {
  try {
    const orders = await ordersCollection
      .find({ customerEmail: req.dbUser.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(orders);
  } catch {
    res.status(500).json({ message: "Failed to fetch orders." });
  }
});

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

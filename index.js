import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import multer from "multer";
import { createRemoteJWKSet, jwtVerify } from "jose";
import Stripe from "stripe";

const app = express();
const PORT = process.env.PORT || 5000;
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

// Image Upload Configuration
const storage = multer.memoryStorage();

const upload = multer({
  storage,
  limits: {
    fileSize: 5 * 1024 * 1024, // 5 MB
  },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith("image/")) {
      cb(null, true);
    } else {
      cb(new Error("Only image files are allowed."));
    }
  },
});

//MiddleWare
app.use(cors());

// stripe webhook
app.post(
  "/api/stripe/webhook",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    const signature = req.headers["stripe-signature"];

    let event;

    // 1. Verify Stripe's webhook signature
    try {
      event = stripe.webhooks.constructEvent(
        req.body,
        signature,
        process.env.STRIPE_WEBHOOK_SECRET,
      );
    } catch (error) {
      console.error("Stripe webhook signature error:", error.message);

      return res.status(400).send({
        success: false,
        message: "Invalid Stripe webhook signature.",
      });
    }

    try {
      // Handle only successful Checkout payments
      if (
        event.type !== "checkout.session.completed" &&
        event.type !== "checkout.session.async_payment_succeeded"
      ) {
        return res.send({ received: true });
      }

      const session = event.data.object;

      // 2. Verify Checkout Session information
      if (
        session.mode !== "payment" ||
        session.status !== "complete" ||
        session.amount_total !== 1000 ||
        session.currency !== "usd" ||
        session.metadata?.plan !== "premium"
      ) {
        console.error("Invalid Premium Checkout Session:", session.id);

        return res.status(400).send({
          success: false,
          message: "Invalid Premium payment information.",
        });
      }

      // Wait for confirmed payment
      if (session.payment_status !== "paid") {
        return res.send({ received: true });
      }

      const vendorId = session.metadata?.vendorId;

      if (!vendorId || !ObjectId.isValid(vendorId)) {
        return res.status(400).send({
          success: false,
          message: "Invalid vendor information.",
        });
      }

      // 3. Verify the actual Stripe Price ID
      const lineItems = await stripe.checkout.sessions.listLineItems(
        session.id,
        { limit: 10 },
      );

      if (
        lineItems.data.length !== 1 ||
        lineItems.data[0].quantity !== 1 ||
        lineItems.data[0].price?.id !== process.env.STRIPE_PRICE_ID
      ) {
        console.error("Invalid Premium Price ID:", session.id);

        return res.status(400).send({
          success: false,
          message: "Incorrect Premium product or price.",
        });
      }

      // 4. Update vendor and transaction atomically
      const mongoSession = client.startSession();

      let alreadyProcessed = false;

      try {
        await mongoSession.withTransaction(async () => {
          alreadyProcessed = false;

          const transaction = await transactionsCollection.findOne(
            {
              stripeSessionId: session.id,
              vendorId,
            },
            { session: mongoSession },
          );

          if (!transaction) {
            throw new Error("Matching transaction not found.");
          }

          // Prevent duplicate processing
          if (transaction.status === "paid") {
            alreadyProcessed = true;
            return;
          }

          if (
            transaction.status !== "pending" ||
            transaction.plan !== "premium" ||
            transaction.amount !== 10 ||
            transaction.currency !== "usd"
          ) {
            throw new Error("Transaction information does not match.");
          }

          // Activate Premium
          const vendorResult = await usersCollection.updateOne(
            {
              _id: new ObjectId(vendorId),
              role: "vendor",
            },
            {
              $set: {
                subscriptionPlan: "premium",
                premiumPurchasedAt: new Date(),
              },
            },
            { session: mongoSession },
          );

          if (vendorResult.matchedCount !== 1) {
            throw new Error("Vendor account not found.");
          }

          // Mark transaction as paid
          const transactionResult = await transactionsCollection.updateOne(
            {
              _id: transaction._id,
              status: "pending",
            },
            {
              $set: {
                status: "paid",
                stripePaymentIntentId:
                  typeof session.payment_intent === "string"
                    ? session.payment_intent
                    : session.payment_intent?.id || null,
                stripeEventId: event.id,
                paidAt: new Date(),
              },
            },
            { session: mongoSession },
          );

          if (transactionResult.modifiedCount !== 1) {
            throw new Error("Could not update transaction.");
          }
        });

        if (alreadyProcessed) {
          console.log("Stripe payment already processed:", session.id);
        } else {
          console.log("Premium payment successfully processed:", session.id);
        }
      } finally {
        await mongoSession.endSession();
      }

      return res.send({ received: true });
    } catch (error) {
      console.error("Stripe webhook processing error:", error);

      return res.status(500).send({
        success: false,
        message: "Webhook processing failed.",
      });
    }
  },
);

// Middleware for other
app.use(express.json());

// Better Auth JWT Configuration
const BETTER_AUTH_URL = process.env.BETTER_AUTH_URL;
const JWKS = createRemoteJWKSet(new URL(`${BETTER_AUTH_URL}/api/auth/jwks`));

// Authentication Middleware
const verifyToken = async (req, res, next) => {
  const authorization = req.headers.authorization;

  if (!authorization || !authorization.startsWith("Bearer ")) {
    return res.status(401).send({
      success: false,
      message: "Authentication required. Please sign in.",
    });
  }

  const token = authorization.slice(7);

  let payload;

  // Step 1: Verify JWT
  try {
    const result = await jwtVerify(token, JWKS, {
      issuer: BETTER_AUTH_URL,
      audience: BETTER_AUTH_URL,
    });

    payload = result.payload;
  } catch (error) {
    console.error("JWT verification error:", error);

    return res.status(401).send({
      success: false,
      message: "Invalid or expired authentication token.",
    });
  }

  const userId = payload.id || payload.sub;

  if (!userId || !ObjectId.isValid(userId)) {
    return res.status(401).send({
      success: false,
      message: "Invalid user authentication.",
    });
  }

  // Step 2: Find user in MongoDB
  try {
    const user = await usersCollection.findOne({
      _id: new ObjectId(userId),
    });

    if (!user) {
      return res.status(401).send({
        success: false,
        message: "User account not found.",
      });
    }

    if (user.isBlocked === true) {
      return res.status(403).send({
        success: false,
        message: "Your account has been blocked.",
      });
    }

    req.user = {
      id: userId,
      email: user.email,
      role: user.role,
    };

    return next();
  } catch (error) {
    console.error("User authentication lookup error:", error);

    return res.status(500).send({
      success: false,
      message: "Unable to verify your account right now. Please try again.",
    });
  }
};

// Role Authorization Middleware
const verifyRole = (role) => {
  return (req, res, next) => {
    if (req.user.role !== role) {
      return res.status(403).send({
        success: false,
        message: "Access denied. You don't have permission.",
      });
    }

    next();
  };
};

//MongoDB Connection
const client = new MongoClient(
  `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASSWORD}@cluster0.nucyva7.mongodb.net/`,
);
export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}
const connectedClient = await connectToMongoDB();
const database = connectedClient.db("pizzahub");
const menuItemsCollection = database.collection("menuItems");
const ordersCollection = database.collection("orders");
const usersCollection = database.collection("user");
const transactionsCollection = database.collection("transactions");

app.get("/", (req, res) => {
  res.send("welcome to pizzahub server");
});

// Admin Dashboard Statistics API
app.get(
  "/api/admin/dashboard-stats",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const [
        totalUsers,
        totalVendors,
        totalCustomers,
        totalMenuItems,
        pendingMenuItems,
        totalTransactions,
      ] = await Promise.all([
        usersCollection.countDocuments(),

        usersCollection.countDocuments({
          role: "vendor",
        }),

        usersCollection.countDocuments({
          role: "customer",
        }),

        menuItemsCollection.countDocuments(),

        menuItemsCollection.countDocuments({
          status: "Pending",
        }),

        transactionsCollection.countDocuments(),
      ]);

      res.status(200).send({
        success: true,
        message: "Admin dashboard statistics retrieved successfully.",
        statistics: {
          totalUsers,
          totalVendors,
          totalCustomers,
          totalMenuItems,
          pendingMenuItems,
          totalTransactions,
        },
      });
    } catch (error) {
      console.error("Get admin dashboard statistics error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while retrieving dashboard statistics.",
      });
    }
  },
);

// Get all Users for admin
app.get(
  "/api/admin/users",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { search, role } = req.query;

      const filter = {
        role: { $in: ["customer", "vendor"] },
      };

      // Search by name or email
      if (typeof search === "string" && search.trim()) {
        const escapedSearch = search
          .trim()
          .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

        filter.$or = [
          { name: { $regex: escapedSearch, $options: "i" } },
          { email: { $regex: escapedSearch, $options: "i" } },
        ];
      }

      // Filter by role
      if (["customer", "vendor"].includes(role)) {
        filter.role = role;
      }

      const users = await usersCollection
        .find(filter)
        .project({
          name: 1,
          email: 1,
          image: 1,
          role: 1,
          isBlocked: 1,
          createdAt: 1,
        })
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).send({
        success: true,
        message: "Users retrieved successfully.",
        totalUsers: users.length,
        users: users.map((user) => ({
          ...user,
          _id: user._id.toString(),
          isBlocked: user.isBlocked === true,
        })),
      });
    } catch (error) {
      console.error("Get admin users error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while retrieving users.",
      });
    }
  },
);

// Admin manage menu
app.get(
  "/api/admin/menu-items",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      // Retrieve every menu item, newest first
      const menuItems = await menuItemsCollection
        .find({})
        .sort({ createdAt: -1 })
        .toArray();

      // Collect vendor emails
      const vendorEmails = [
        ...new Set(menuItems.map((item) => item.vendorEmail).filter(Boolean)),
      ];

      // Retrieve vendor information
      const vendors = await usersCollection
        .find({ email: { $in: vendorEmails } })
        .toArray();

      // Match each menu item with its vendor
      const vendorMap = new Map(
        vendors.map((vendor) => [vendor.email, vendor]),
      );

      const formattedItems = menuItems.map((item) => {
        const vendor = vendorMap.get(item.vendorEmail);

        return {
          ...item,
          _id: item._id.toString(),
          vendorName:
            vendor?.businessName ||
            vendor?.name ||
            item.vendorEmail ||
            "Unknown Vendor",
          isAvailable: item.isAvailable ?? true,
        };
      });

      res.status(200).send({
        success: true,
        totalItems: formattedItems.length,
        menuItems: formattedItems,
      });
    } catch (error) {
      console.error("Admin get menu items error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while retrieving menu items.",
      });
    }
  },
);

// admin manage menu active
app.patch(
  "/api/admin/menu-items/:id/status",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status, isAvailable } = req.body;

      // Validate MongoDB ID
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      // Validate approval status
      if (status !== undefined) {
        if (!["Approved", "Rejected"].includes(status)) {
          return res.status(400).send({
            success: false,
            message: "Invalid menu item status.",
          });
        }
      }

      // Validate availability
      if (isAvailable !== undefined && typeof isAvailable !== "boolean") {
        return res.status(400).send({
          success: false,
          message: "Availability must be a boolean value.",
        });
      }

      // Require exactly one update field
      const hasStatus = status !== undefined;
      const hasAvailability = isAvailable !== undefined;

      if (hasStatus === hasAvailability) {
        return res.status(400).send({
          success: false,
          message: "Please provide either status or isAvailable.",
        });
      }

      const itemId = new ObjectId(id);

      const existingItem = await menuItemsCollection.findOne({
        _id: itemId,
      });

      if (!existingItem) {
        return res.status(404).send({
          success: false,
          message: "Menu item not found.",
        });
      }

      // Only pending items can be approved or rejected
      if (hasStatus && existingItem.status !== "Pending") {
        return res.status(400).send({
          success: false,
          message: "Only pending menu items can be reviewed.",
        });
      }

      // Only approved items can be activated or deactivated
      if (hasAvailability && existingItem.status !== "Approved") {
        return res.status(400).send({
          success: false,
          message: "Only approved menu items can change availability.",
        });
      }

      const updateData = {
        updatedAt: new Date(),
      };

      if (hasStatus) {
        updateData.status = status;
      }

      if (hasAvailability) {
        updateData.isAvailable = isAvailable;
      }

      await menuItemsCollection.updateOne(
        { _id: itemId },
        { $set: updateData },
      );

      const updatedItem = await menuItemsCollection.findOne({
        _id: itemId,
      });

      res.status(200).send({
        success: true,
        message: "Menu item updated successfully.",
        menuItem: updatedItem,
      });
    } catch (error) {
      console.error("Admin update menu item error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while updating the menu item.",
      });
    }
  },
);

// Admin trasaction
app.get(
  "/api/admin/transactions",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const transactions = await transactionsCollection
        .find(
          {},
          {
            projection: {
              vendorId: 1,
              vendorName: 1,
              vendorEmail: 1,
              plan: 1,
              amount: 1,
              currency: 1,
              status: 1,
              createdAt: 1,
              paidAt: 1,
            },
          },
        )
        .sort({ createdAt: -1 })
        .toArray();

      return res.send({
        success: true,
        totalTransactions: transactions.length,
        transactions,
      });
    } catch (error) {
      console.error("Admin transactions error:", error);

      return res.status(500).send({
        success: false,
        message: "Failed to retrieve transactions.",
      });
    }
  },
);

// Get Admin Profile
app.get(
  "/api/admin/profile",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const admin = await usersCollection.findOne(
        {
          _id: new ObjectId(req.user.id),
          role: "admin",
        },
        {
          projection: {
            name: 1,
            email: 1,
            image: 1,
            role: 1,
            createdAt: 1,
          },
        },
      );

      if (!admin) {
        return res.status(404).send({
          success: false,
          message: "Admin profile not found.",
        });
      }

      res.status(200).send({
        success: true,
        profile: {
          ...admin,
          _id: admin._id.toString(),
        },
      });
    } catch (error) {
      console.error("Get Admin Profile Error:", error);

      res.status(500).send({
        success: false,
        message: "Failed to retrieve admin profile.",
      });
    }
  },
);

// Delete menu by admin
app.delete(
  "/api/admin/menu-items/:id",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { id } = req.params;

      // Validate MongoDB ID
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const result = await menuItemsCollection.deleteOne({
        _id: new ObjectId(id),
      });

      if (result.deletedCount === 0) {
        return res.status(404).send({
          success: false,
          message: "Menu item not found.",
        });
      }

      res.status(200).send({
        success: true,
        message: "Menu item deleted successfully.",
      });
    } catch (error) {
      console.error("Admin delete menu item error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while deleting the menu item.",
      });
    }
  },
);

// Block or Unblock user
app.patch(
  "/api/admin/users/:id/status",
  verifyToken,
  verifyRole("admin"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { isBlocked } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid user ID.",
        });
      }

      if (typeof isBlocked !== "boolean") {
        return res.status(400).send({
          success: false,
          message: "Please provide a valid blocking status.",
        });
      }

      const filter = {
        _id: new ObjectId(id),
        role: { $in: ["customer", "vendor"] },
      };

      const user = await usersCollection.findOne(filter);

      if (!user) {
        return res.status(404).send({
          success: false,
          message: "User not found.",
        });
      }

      await usersCollection.updateOne(filter, {
        $set: {
          isBlocked,
          updatedAt: new Date(),
        },
      });

      res.status(200).send({
        success: true,
        message: isBlocked
          ? "User blocked successfully."
          : "User unblocked successfully.",
        isBlocked,
      });
    } catch (error) {
      console.error("Update user blocking status error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while updating user status.",
      });
    }
  },
);

// ImgBB Image Upload API
app.post(
  "/api/upload-image",
  verifyToken,
  verifyRole("vendor"),
  upload.single("image"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).send({
          success: false,
          message: "Please select an image.",
        });
      }

      if (!process.env.IMGBB_API_KEY) {
        return res.status(500).send({
          success: false,
          message: "Image upload configuration is missing.",
        });
      }

      const imageBase64 = req.file.buffer.toString("base64");

      const formData = new URLSearchParams();
      formData.append("image", imageBase64);

      const response = await fetch(
        `https://api.imgbb.com/1/upload?key=${process.env.IMGBB_API_KEY}`,
        {
          method: "POST",
          body: formData,
        },
      );

      const result = await response.json();

      if (!response.ok || !result.success) {
        return res.status(400).send({
          success: false,
          message: "Image upload failed.",
        });
      }

      res.send({
        success: true,
        message: "Image uploaded successfully.",
        imageUrl: result.data.url,
      });
    } catch (error) {
      console.error("Image upload error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while uploading the image.",
      });
    }
  },
);

// Create Menu Item API
app.post(
  "/api/menu-items",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { name, category, description, price, location, imageUrl } =
        req.body;

      // Validate required fields
      if (
        !name?.trim() ||
        !category?.trim() ||
        !description?.trim() ||
        !location?.trim() ||
        !imageUrl?.trim() ||
        price === undefined ||
        price === null ||
        price === ""
      ) {
        return res.status(400).send({
          success: false,
          message: "Please provide all required fields.",
        });
      }

      const itemPrice = Number(price);

      if (!Number.isFinite(itemPrice) || itemPrice <= 0) {
        return res.status(400).send({
          success: false,
          message: "Please provide a valid price.",
        });
      }

      // Get the vendor's current plan
      const vendor = await usersCollection.findOne({
        _id: new ObjectId(req.user.id),
        role: "vendor",
      });

      if (!vendor) {
        return res.status(404).send({
          success: false,
          message: "Vendor not found.",
        });
      }

      // Enforce the Free plan's 3-item limit
      if (vendor.subscriptionPlan !== "premium") {
        const activeMenuCount = await menuItemsCollection.countDocuments({
          vendorId: req.user.id,
          status: { $in: ["Pending", "Approved"] },
        });

        if (activeMenuCount >= 3) {
          return res.status(403).send({
            success: false,
            message:
              "Free plan allows a maximum of 3 menu items. Upgrade to Premium to add unlimited menu items.",
          });
        }
      }

      const newMenuItem = {
        name: name.trim(),
        category: category.trim(),
        description: description.trim(),
        price: itemPrice,
        location: location.trim(),
        imageUrl: imageUrl.trim(),

        // Vendor identity comes from the verified JWT
        vendorId: req.user.id,
        vendorEmail: req.user.email,

        status: "Pending",
        isAvailable: true,
        createdAt: new Date(),
      };

      const result = await menuItemsCollection.insertOne(newMenuItem);

      res.status(201).send({
        success: true,
        message: "Menu item submitted successfully for approval.",
        insertedId: result.insertedId,
      });
    } catch (error) {
      console.error("Menu item creation error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while creating the menu item.",
      });
    }
  },
);

// Get Vendor's Menu Items API
app.get(
  "/api/vendor/menu-items",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const menuItems = await menuItemsCollection
        .find({ vendorId: req.user.id })
        .sort({ createdAt: -1 })
        .toArray();

      res.send({
        success: true,
        message: "Menu items retrieved successfully.",
        menuItems,
      });
    } catch (error) {
      console.error("Get vendor menu items error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while retrieving menu items.",
      });
    }
  },
);

//? stripe api
app.post(
  "/api/vendor/create-checkout-session",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      // Get the authenticated vendor
      const vendor = await usersCollection.findOne({
        _id: new ObjectId(req.user.id),
      });

      if (!vendor) {
        return res.status(404).send({
          success: false,
          message: "Vendor not found.",
        });
      }

      // Prevent purchasing Premium twice
      if (vendor.subscriptionPlan === "premium") {
        return res.status(400).send({
          success: false,
          message: "You already have Premium access.",
        });
      }

      // Retrieve the price from Stripe
      const price = await stripe.prices.retrieve(process.env.STRIPE_PRICE_ID);

      if (
        !price.active ||
        price.currency !== "usd" ||
        price.unit_amount !== 1000
      ) {
        return res.status(400).send({
          success: false,
          message: "Premium pricing is not configured correctly.",
        });
      }

      // Create Stripe Checkout Session
      const session = await stripe.checkout.sessions.create({
        mode: "payment",

        line_items: [
          {
            price: process.env.STRIPE_PRICE_ID,
            quantity: 1,
          },
        ],

        customer_email: vendor.email,

        metadata: {
          vendorId: req.user.id,
          plan: "premium",
        },

        payment_intent_data: {
          metadata: {
            vendorId: req.user.id,
            plan: "premium",
          },
        },

        success_url: `${process.env.BETTER_AUTH_URL}/dashboard/vendor/payment-success?session_id={CHECKOUT_SESSION_ID}`,

        cancel_url: `${process.env.BETTER_AUTH_URL}/dashboard/vendor/payment-cancelled`,
      });

      // Save pending transaction
      await transactionsCollection.insertOne({
        vendorId: req.user.id,
        vendorEmail: vendor.email,
        vendorName: vendor.name,
        plan: "premium",
        amount: price.unit_amount / 100,
        currency: price.currency,
        stripeSessionId: session.id,
        stripeSubscriptionId: null,
        status: "pending",
        createdAt: new Date(),
      });

      return res.send({
        success: true,
        message: "Checkout session created successfully.",
        checkoutUrl: session.url,
      });
    } catch (error) {
      console.error("Create checkout session error:", error);

      return res.status(500).send({
        success: false,
        message: "Failed to create checkout session.",
      });
    }
  },
);

// premium plan api
app.get(
  "/api/vendor/subscription",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const vendor = await usersCollection.findOne(
        { _id: new ObjectId(req.user.id) },
        { projection: { subscriptionPlan: 1 } },
      );

      if (!vendor) {
        return res.status(404).send({
          success: false,
          message: "Vendor not found.",
        });
      }

      return res.send({
        success: true,
        subscriptionPlan: vendor.subscriptionPlan || "free",
      });
    } catch (error) {
      console.error("Get vendor subscription error:", error);

      return res.status(500).send({
        success: false,
        message: "Failed to retrieve subscription information.",
      });
    }
  },
);

// Get All Approved and Available Menu Items (Public API)
app.get("/api/menu-items", async (req, res) => {
  try {
    const { search, category, location, sort } = req.query;

    // Build the database filter
    const filter = {
      status: "Approved",
      isAvailable: true,
    };

    // Search by item name
    if (typeof search === "string" && search.trim()) {
      const escapedSearch = search
        .trim()
        .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

      filter.name = {
        $regex: escapedSearch,
        $options: "i",
      };
    }

    // Filter by category
    if (typeof category === "string" && category.trim()) {
      filter.category = category.trim();
    }

    // Filter by location
    if (typeof location === "string" && location.trim()) {
      const escapedLocation = location
        .trim()
        .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

      filter.location = {
        $regex: escapedLocation,
        $options: "i",
      };
    }

    // Price sorting
    let sortOption = { createdAt: -1 };

    if (sort === "asc") {
      sortOption = { price: 1 };
    } else if (sort === "desc") {
      sortOption = { price: -1 };
    }

    const menuItems = await menuItemsCollection
      .find(filter)
      .sort(sortOption)
      .toArray();

    res.status(200).send({
      success: true,
      message: "Menu items retrieved successfully.",
      totalItems: menuItems.length,
      menuItems,
    });
  } catch (error) {
    console.error("Get public menu items error:", error);

    res.status(500).send({
      success: false,
      message: "Something went wrong while retrieving menu items.",
    });
  }
});

// Get Featured Menu Items API
app.get("/api/featured-menu-items", async (req, res) => {
  try {
    // Get all vendors with their names and subscription plans
    const vendors = await usersCollection
      .find({ role: "vendor" })
      .project({
        name: 1,
        businessName: 1,
        subscriptionPlan: 1,
      })
      .toArray();

    // Create a map for quick vendor lookup
    const vendorMap = new Map(
      vendors.map((vendor) => [
        vendor._id.toString(),
        {
          vendorName:
            vendor.businessName?.trim() || vendor.name || "PizzaHub Restaurant",
          isPremium: vendor.subscriptionPlan === "premium",
        },
      ]),
    );

    // Retrieve approved and available menu items
    const menuItems = await menuItemsCollection
      .find({
        status: "Approved",
        isAvailable: true,
      })
      .toArray();

    // Add vendor information to each menu item
    const featuredItems = menuItems
      .map((item) => {
        const vendor = vendorMap.get(item.vendorId);

        return {
          ...item,
          vendorName: vendor?.vendorName || "PizzaHub Restaurant",
          isPremium: vendor?.isPremium || false,
        };
      })
      // Put Premium vendors' items first, then newest items
      .sort((a, b) => {
        if (a.isPremium !== b.isPremium) {
          return Number(b.isPremium) - Number(a.isPremium);
        }

        return new Date(b.createdAt) - new Date(a.createdAt);
      })
      // Return up to 6 items
      .slice(0, 6);

    res.status(200).send({
      success: true,
      message: "Featured menu items retrieved successfully.",
      totalItems: featuredItems.length,
      menuItems: featuredItems,
    });
  } catch (error) {
    console.error("Get featured menu items error:", error);

    res.status(500).send({
      success: false,
      message: "Something went wrong while retrieving featured menu items.",
    });
  }
});

// Get Single Menu Item (Authenticated)
app.get("/api/menu-items/:id", verifyToken, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({
        success: false,
        message: "Invalid menu item ID.",
      });
    }

    const menuItem = await menuItemsCollection.findOne({
      _id: new ObjectId(id),
      status: "Approved",
      isAvailable: true,
    });

    if (!menuItem) {
      return res.status(404).send({
        success: false,
        message: "Menu item not found or unavailable.",
      });
    }

    res.status(200).send({
      success: true,
      message: "Menu item retrieved successfully.",
      menuItem,
    });
  } catch (error) {
    console.error("Get single menu item error:", error);

    res.status(500).send({
      success: false,
      message: "Something went wrong while retrieving the menu item.",
    });
  }
});

// Create Customer Order
app.post(
  "/api/orders",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const { menuItemId, deliveryDate, deliveryAddress, message } = req.body;

      const customerId = req.user.id;
      const customerEmail = req.user.email;

      // Validate required fields and their types
      if (
        typeof menuItemId !== "string" ||
        !menuItemId.trim() ||
        typeof deliveryDate !== "string" ||
        typeof deliveryAddress !== "string" ||
        !deliveryAddress.trim()
      ) {
        return res.status(400).send({
          success: false,
          message: "Menu item, delivery date, and address are required.",
        });
      }

      // Validate optional message
      if (message !== undefined && typeof message !== "string") {
        return res.status(400).send({
          success: false,
          message: "Invalid order message.",
        });
      }

      // Validate menu item ID
      if (!ObjectId.isValid(menuItemId)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      // Validate delivery date format
      const datePattern = /^\d{4}-\d{2}-\d{2}$/;

      if (!datePattern.test(deliveryDate)) {
        return res.status(400).send({
          success: false,
          message: "Please provide a valid delivery date.",
        });
      }

      // Validate actual calendar date
      const [year, month, day] = deliveryDate.split("-").map(Number);

      const selectedDate = new Date(year, month - 1, day);

      if (
        selectedDate.getFullYear() !== year ||
        selectedDate.getMonth() !== month - 1 ||
        selectedDate.getDate() !== day
      ) {
        return res.status(400).send({
          success: false,
          message: "Please provide a valid delivery date.",
        });
      }

      // Compare calendar dates using Bangladesh time
      const today = new Date(
        new Date().toLocaleDateString("en-CA", {
          timeZone: "Asia/Dhaka",
        }),
      );

      if (deliveryDate < today.toLocaleDateString("en-CA")) {
        return res.status(400).send({
          success: false,
          message: "Delivery date cannot be in the past.",
        });
      }

      // Find approved and available menu item
      const menuItem = await menuItemsCollection.findOne({
        _id: new ObjectId(menuItemId),
        status: "Approved",
        isAvailable: true,
      });

      if (!menuItem) {
        return res.status(404).send({
          success: false,
          message: "Menu item not found or unavailable.",
        });
      }

      // Prevent ordering own menu item
      if (String(menuItem.vendorId) === String(customerId)) {
        return res.status(403).send({
          success: false,
          message: "You cannot order your own menu item.",
        });
      }

      // Prevent duplicate active orders
      const existingOrder = await ordersCollection.findOne({
        customerId,
        menuItemId,
        deliveryDate,
        status: { $in: ["Pending", "Accepted"] },
      });

      if (existingOrder) {
        return res.status(409).send({
          success: false,
          message:
            "You already have an active order for this item on this date.",
        });
      }

      // Create order document
      const newOrder = {
        customerId,
        customerEmail,

        vendorId: menuItem.vendorId,
        vendorEmail: menuItem.vendorEmail,

        menuItemId,
        menuItem: {
          name: menuItem.name,
          category: menuItem.category,
          price: menuItem.price,
          imageUrl: menuItem.imageUrl,
        },

        deliveryDate,
        deliveryAddress: deliveryAddress.trim(),
        message: message?.trim() || "",

        status: "Pending",
        createdAt: new Date(),
      };

      const result = await ordersCollection.insertOne(newOrder);

      res.status(201).send({
        success: true,
        message: "Your order has been placed successfully.",
        orderId: result.insertedId,
      });
    } catch (error) {
      console.error("Create order error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while placing your order.",
      });
    }
  },
);

// Get Customer Orders
app.get(
  "/api/customer/orders",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const customerId = req.user.id;

      const orders = await ordersCollection
        .find({ customerId })
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).send({
        success: true,
        message: "Customer orders retrieved successfully.",
        totalOrders: orders.length,
        orders,
      });
    } catch (error) {
      console.error("Get customer orders error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while retrieving your orders.",
      });
    }
  },
);

// Cancel Customer Order
app.patch(
  "/api/customer/orders/:id/cancel",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const customerId = req.user.id;

      // Validate order ID
      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid order ID.",
        });
      }

      // Cancel only the customer's own Pending order
      const result = await ordersCollection.updateOne(
        {
          _id: new ObjectId(id),
          customerId,
          status: "Pending",
        },
        {
          $set: {
            status: "Cancelled",
            cancelledAt: new Date(),
          },
        },
      );

      // Check whether an order was updated
      if (result.matchedCount === 0) {
        const order = await ordersCollection.findOne({
          _id: new ObjectId(id),
          customerId,
        });

        // Order doesn't exist or doesn't belong to this customer
        if (!order) {
          return res.status(404).send({
            success: false,
            message: "Order not found.",
          });
        }

        // Order exists but is no longer Pending
        return res.status(400).send({
          success: false,
          message: "Only pending orders can be cancelled.",
        });
      }

      res.status(200).send({
        success: true,
        message: "Your order has been cancelled successfully.",
      });
    } catch (error) {
      console.error("Cancel customer order error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while cancelling your order.",
      });
    }
  },
);

// Customer Dashboard
app.get(
  "/api/customer/dashboard",
  verifyToken,
  verifyRole("customer"),
  async (req, res) => {
    try {
      const customerId = req.user.id;

      const [totalOrders, pendingOrders, acceptedOrders, rejectedOrders] =
        await Promise.all([
          ordersCollection.countDocuments({ customerId }),
          ordersCollection.countDocuments({
            customerId,
            status: "Pending",
          }),
          ordersCollection.countDocuments({
            customerId,
            status: "Accepted",
          }),
          ordersCollection.countDocuments({
            customerId,
            status: "Rejected",
          }),
        ]);

      res.status(200).send({
        success: true,
        message: "Customer dashboard data retrieved successfully.",
        statistics: {
          totalOrders,
          pendingOrders,
          acceptedOrders,
          rejectedOrders,
        },
      });
    } catch (error) {
      console.error("Get customer dashboard error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while retrieving dashboard data.",
      });
    }
  },
);

// Update Menu Item Availability API
app.patch(
  "/api/vendor/menu-items/:id/availability",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const filter = {
        _id: new ObjectId(id),
        vendorId: req.user.id,
        status: "Approved",
      };

      const menuItem = await menuItemsCollection.findOne(filter);

      if (!menuItem) {
        return res.status(404).send({
          success: false,
          message: "Approved menu item not found.",
        });
      }

      const updatedAvailability = !menuItem.isAvailable;

      await menuItemsCollection.updateOne(filter, {
        $set: {
          isAvailable: updatedAvailability,
          updatedAt: new Date(),
        },
      });

      res.send({
        success: true,
        message: "Menu item availability updated successfully.",
        isAvailable: updatedAvailability,
      });
    } catch (error) {
      console.error("Update availability error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while updating availability.",
      });
    }
  },
);

// Update Menu Item
app.patch(
  "/api/vendor/menu-items/:id",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { name, category, description, price, location } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      if (
        !name?.trim() ||
        !category?.trim() ||
        !description?.trim() ||
        !location?.trim() ||
        price === undefined ||
        price === null ||
        price === "" ||
        !Number.isFinite(Number(price)) ||
        Number(price) <= 0
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide valid menu item details.",
        });
      }

      const result = await menuItemsCollection.updateOne(
        {
          _id: new ObjectId(id),
          vendorId: req.user.id,
        },
        {
          $set: {
            name: name.trim(),
            category: category.trim(),
            description: description.trim(),
            price: Number(price),
            location: location.trim(),
            updatedAt: new Date(),
          },
        },
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          success: false,
          message: "Menu item not found or you are not authorized to edit it.",
        });
      }

      res.status(200).json({
        success: true,
        message: "Menu item updated successfully.",
      });
    } catch (error) {
      res.status(500).json({
        success: false,
        message: "Failed to update menu item.",
      });
    }
  },
);

//Get all customer orders for the logged-in vendor
app.get(
  "/api/vendor/orders",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const vendorId = req.user.id;

      const orders = await ordersCollection
        .find({ vendorId })
        .sort({ createdAt: -1 })
        .toArray();

      res.status(200).send({
        success: true,
        message: "Vendor orders retrieved successfully.",
        totalOrders: orders.length,
        orders,
      });
    } catch (error) {
      console.error("Get vendor orders error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while retrieving vendor orders.",
      });
    }
  },
);

//change status (pending to accept or reject)
app.patch(
  "/api/vendor/orders/:id/status",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid order ID.",
        });
      }

      if (!["Accepted", "Rejected"].includes(status)) {
        return res.status(400).send({
          success: false,
          message: "Invalid order status.",
        });
      }

      const result = await ordersCollection.updateOne(
        {
          _id: new ObjectId(id),
          vendorId: req.user.id,
          status: "Pending",
        },
        {
          $set: {
            status,
            updatedAt: new Date(),
          },
        },
      );

      if (result.matchedCount === 0) {
        const existingOrder = await ordersCollection.findOne({
          _id: new ObjectId(id),
          vendorId: req.user.id,
        });

        if (!existingOrder) {
          return res.status(404).send({
            success: false,
            message: "Order not found.",
          });
        }

        return res.status(400).send({
          success: false,
          message: "This order has already been processed.",
        });
      }

      res.status(200).send({
        success: true,
        message: `Order ${status.toLowerCase()} successfully.`,
      });
    } catch (error) {
      console.error("Update vendor order status error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while updating the order.",
      });
    }
  },
);

// Delete Menu Item API
app.delete(
  "/api/vendor/menu-items/:id",
  verifyToken,
  verifyRole("vendor"),
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      const filter = {
        _id: new ObjectId(id),
        vendorId: req.user.id,
      };

      const result = await menuItemsCollection.deleteOne(filter);

      if (result.deletedCount === 0) {
        return res.status(404).send({
          success: false,
          message: "Menu item not found or access denied.",
        });
      }

      res.send({
        success: true,
        message: "Menu item deleted successfully.",
      });
    } catch (error) {
      console.error("Delete menu item error:", error);

      res.status(500).send({
        success: false,
        message: "Something went wrong while deleting the menu item.",
      });
    }
  },
);

// Handle unknown API routes
app.use("/api", (req, res) => {
  res.status(404).send({
    success: false,
    message: "API endpoint not found.",
  });
});

// Global Error Handling Middleware
app.use((error, req, res, next) => {
  console.error("Global server error:", error);

  if (res.headersSent) {
    return next(error);
  }

  // Multer file upload errors
  if (error instanceof multer.MulterError) {
    if (error.code === "LIMIT_FILE_SIZE") {
      return res.status(400).send({
        success: false,
        message: "Image size must be less than 5 MB.",
      });
    }

    return res.status(400).send({
      success: false,
      message: "Image upload failed. Please try again.",
    });
  }

  // Invalid image format
  if (error.message === "Only image files are allowed.") {
    return res.status(400).send({
      success: false,
      message: error.message,
    });
  }

  // Invalid JSON request body
  if (error.type === "entity.parse.failed") {
    return res.status(400).send({
      success: false,
      message: "Invalid JSON request body.",
    });
  }

  // Other errors
  const statusCode = error.statusCode || error.status || 500;

  return res
    .status(statusCode >= 400 && statusCode < 600 ? statusCode : 500)
    .send({
      success: false,
      message:
        statusCode >= 500
          ? "Something went wrong on the server."
          : error.message || "Request failed.",
    });
});

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});

export default app;

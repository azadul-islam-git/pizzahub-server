import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import multer from "multer";
import { createRemoteJWKSet, jwtVerify } from "jose";

const app = express();
const PORT = process.env.PORT || 5000;

// Image Upload Configuration
const storage = multer.memoryStorage();

const upload = multer({
  storage,
  limits: {
    fileSize: 10 * 1024 * 1024, // 10 MB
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
app.use(express.json());
app.use(cors());

// Better Auth JWT Configuration
const BETTER_AUTH_URL = process.env.BETTER_AUTH_URL;
const JWKS = createRemoteJWKSet(new URL(`${BETTER_AUTH_URL}/api/auth/jwks`));

// Authentication Middleware
const verifyToken = async (req, res, next) => {
  try {
    const authorization = req.headers.authorization;

    if (!authorization || !authorization.startsWith("Bearer ")) {
      return res.status(401).send({
        success: false,
        message: "Unauthorized. Please sign in.",
      });
    }

    const token = authorization.split(" ")[1];

    const { payload } = await jwtVerify(token, JWKS, {
      issuer: BETTER_AUTH_URL,
      audience: BETTER_AUTH_URL,
    });

    const userId = payload.id || payload.sub;

    if (!userId || !ObjectId.isValid(userId)) {
      return res.status(401).send({
        success: false,
        message: "Invalid user authentication.",
      });
    }

    // Check the latest user information from MongoDB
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
        message:
          "Your account has been blocked. Please contact the administrator.",
      });
    }

    req.user = {
      id: userId,
      email: user.email,
      role: user.role,
    };

    next();
  } catch (error) {
    console.error("Authentication error:", error);

    return res.status(401).send({
      success: false,
      message: "Invalid or expired authentication token.",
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
          totalTransactions: 0,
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
app.post("/api/upload-image", upload.single("image"), async (req, res) => {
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
});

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

      // Validate required fields
      if (!menuItemId || !deliveryDate || !deliveryAddress?.trim()) {
        return res.status(400).send({
          success: false,
          message: "Menu item, delivery date, and address are required.",
        });
      }

      // Validate menu item ID
      if (!ObjectId.isValid(menuItemId)) {
        return res.status(400).send({
          success: false,
          message: "Invalid menu item ID.",
        });
      }

      // Validate delivery date
      const datePattern = /^\d{4}-\d{2}-\d{2}$/;

      if (!datePattern.test(deliveryDate)) {
        return res.status(400).send({
          success: false,
          message: "Please provide a valid delivery date.",
        });
      }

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
      if (menuItem.vendorId === customerId) {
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

      if (result.matchedCount === 0) {
        const order = await ordersCollection.findOne({
          _id: new ObjectId(id),
          customerId,
        });

        if (!order) {
          return res.status(404).send({
            success: false,
            message: "Order not found.",
          });
        }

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

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});

export default app;

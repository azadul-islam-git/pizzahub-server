import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient } from "mongodb";
import multer from "multer";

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

app.get("/", (req, res) => {
  res.send("welcome to pizzahub server");
});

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

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});

export default app;

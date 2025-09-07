// A complete single-file backend for an e-commerce SPA using Node.js and Express.
// This server includes JWT authentication, item CRUD with filtering, and cart APIs.

// --- 1. DEPENDENCIES ---
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');

// --- 2. INITIALIZATION ---
const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = 'your_super_secret_key_change_this'; // Use a strong, environment-specific secret in production

// --- 3. MIDDLEWARE ---
app.use(cors()); // Enable Cross-Origin Resource Sharing
app.use(express.json()); // Enable parsing of JSON request bodies

// --- 4. MOCK DATABASE ---
// In a real application, this data would be stored in a database like MongoDB or PostgreSQL.
let users = [];
let items = [
    { id: 1, name: 'Laptop Pro', category: 'Electronics', price: 1200, stock: 15 },
    { id: 2, name: 'Classic T-Shirt', category: 'Apparel', price: 25, stock: 100 },
    { id: 3, name: 'The Art of Code', category: 'Books', price: 40, stock: 50 },
    { id: 4, name: 'Wireless Mouse', category: 'Electronics', price: 50, stock: 200 },
    { id: 5, name: 'Denim Jeans', category: 'Apparel', price: 75, stock: 80 },
    { id: 6, name: 'Sci-Fi Novel', category: 'Books', price: 20, stock: 120 },
];
let carts = {}; // Key will be userId, value will be an array of cart items
let nextItemId = 7;
let nextUserId = 1;


// --- 5. AUTHENTICATION MIDDLEWARE ---
// This middleware function verifies the JWT token from the Authorization header.
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Format: "Bearer TOKEN"

    if (token == null) {
        return res.status(401).json({ message: 'Authentication token required.' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ message: 'Token is invalid or has expired.' });
        }
        req.user = user; // Add the user payload to the request object
        next();
    });
};

// --- 6. API ROUTES ---

// --- AUTHENTICATION APIS ---

// POST /api/auth/register - Register a new user
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;
        if (!username || !email || !password) {
            return res.status(400).json({ message: 'Username, email, and password are required.' });
        }
        if (users.find(u => u.email === email)) {
            return res.status(409).json({ message: 'User with this email already exists.' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        const newUser = { id: nextUserId++, username, email, password: hashedPassword };
        users.push(newUser);

        res.status(201).json({ message: 'User registered successfully.', userId: newUser.id });
    } catch (error) {
        res.status(500).json({ message: 'Server error during registration.', error: error.message });
    }
});

// POST /api/auth/login - Login a user and return a JWT
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = users.find(u => u.email === email);
        if (!user) {
            return res.status(400).json({ message: 'Invalid credentials.' });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid credentials.' });
        }

        // Create JWT payload
        const payload = { userId: user.id, email: user.email };
        const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' });

        res.json({ message: 'Logged in successfully.', token });
    } catch (error) {
        res.status(500).json({ message: 'Server error during login.', error: error.message });
    }
});


// --- ITEM CRUD APIS ---

// GET /api/items - Get all items with filtering
app.get('/api/items', (req, res) => {
    let filteredItems = [...items];
    const { category, minPrice, maxPrice, name } = req.query;

    if (category) {
        filteredItems = filteredItems.filter(item => item.category.toLowerCase() === category.toLowerCase());
    }
    if (minPrice) {
        filteredItems = filteredItems.filter(item => item.price >= parseFloat(minPrice));
    }
    if (maxPrice) {
        filteredItems = filteredItems.filter(item => item.price <= parseFloat(maxPrice));
    }
    if (name) {
        filteredItems = filteredItems.filter(item => item.name.toLowerCase().includes(name.toLowerCase()));
    }

    res.json(filteredItems);
});

// GET /api/items/:id - Get a single item by ID
app.get('/api/items/:id', (req, res) => {
    const item = items.find(i => i.id === parseInt(req.params.id));
    if (!item) {
        return res.status(404).json({ message: 'Item not found.' });
    }
    res.json(item);
});

// POST /api/items - Create a new item (protected)
app.post('/api/items', (req, res) => {
    // In a real app, you would add admin role verification here
    const { name, category, price, stock } = req.body;
    if (!name || !category || price == null || stock == null) {
        return res.status(400).json({ message: 'Missing required fields: name, category, price, stock.' });
    }
    const newItem = { id: nextItemId++, name, category, price, stock };
    items.push(newItem);
    res.status(201).json(newItem);
});

// PUT /api/items/:id - Update an item (protected)
app.put('/api/items/:id', (req, res) => {
    // In a real app, you would add admin role verification here
    const itemIndex = items.findIndex(i => i.id === parseInt(req.params.id));
    if (itemIndex === -1) {
        return res.status(404).json({ message: 'Item not found.' });
    }
    const updatedItem = { ...items[itemIndex], ...req.body };
    items[itemIndex] = updatedItem;
    res.json(updatedItem);
});

// DELETE /api/items/:id - Delete an item (protected)
app.delete('/api/items/:id', (req, res) => {
    // In a real app, you would add admin role verification here
    const itemIndex = items.findIndex(i => i.id === parseInt(req.params.id));
    if (itemIndex === -1) {
        return res.status(404).json({ message: 'Item not found.' });
    }
    items.splice(itemIndex, 1);
    res.status(204).send(); // No content
});


// --- ADD TO CART APIS ---

// GET /api/cart - Get user's cart (protected)
app.get('/api/cart', authenticateToken, (req, res) => {
    const userId = req.user.userId;
    const userCart = carts[userId] || [];
    res.json(userCart);
});

// POST /api/cart - Add item to cart (protected)
app.post('/api/cart', authenticateToken, (req, res) => {
    const { itemId, quantity = 1 } = req.body;
    const userId = req.user.userId;

    const itemToAdd = items.find(i => i.id === itemId);
    if (!itemToAdd) {
        return res.status(404).json({ message: 'Item not found.' });
    }
    
    // Initialize cart if it doesn't exist
    if (!carts[userId]) {
        carts[userId] = [];
    }

    const userCart = carts[userId];
    const existingCartItemIndex = userCart.findIndex(ci => ci.itemId === itemId);

    if (existingCartItemIndex > -1) {
        // Item already in cart, update quantity
        userCart[existingCartItemIndex].quantity += quantity;
    } else {
        // Add new item to cart
        userCart.push({ itemId, quantity, name: itemToAdd.name, price: itemToAdd.price });
    }

    res.status(200).json(userCart);
});

// DELETE /api/cart/:itemId - Remove an item from the cart (protected)
app.delete('/api/cart/:itemId', authenticateToken, (req, res) => {
    const userId = req.user.userId;
    const itemIdToRemove = parseInt(req.params.itemId);

    if (!carts[userId]) {
        return res.status(404).json({ message: "Cart not found for user." });
    }

    const itemIndex = carts[userId].findIndex(item => item.itemId === itemIdToRemove);

    if (itemIndex === -1) {
        return res.status(404).json({ message: "Item not found in cart." });
    }

    // Remove the item from the cart array
    carts[userId].splice(itemIndex, 1);

    res.status(200).json(carts[userId]);
});


// --- 7. START SERVER ---
app.listen(PORT, () => {
    console.log(`E-commerce API server running on http://localhost:${PORT}`);
});

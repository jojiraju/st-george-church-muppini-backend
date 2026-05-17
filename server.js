const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'st-george-edakkara-cms-secret-2024';

app.use(cors());
app.use(express.json());

// ==========================================
// DATA FILE SETUP
// ==========================================
const isVercel = process.env.VERCEL || process.env.NODE_ENV === 'production';
const DATA_DIR = isVercel ? path.join('/tmp', 'data') : path.join(__dirname, 'data');
const REGISTRATIONS_FILE = path.join(DATA_DIR, 'registrations.json');
const CONTACT_FILE = path.join(DATA_DIR, 'contact.json');
const OFFERINGS_FILE = path.join(DATA_DIR, 'offerings.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const ensureFileExists = (filePath, defaultData = []) => {
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, JSON.stringify(defaultData, null, 2), 'utf8');
  }
};

// Permissions definition
// Each permission maps to a specific section/action in the CMS
const ALL_PERMISSIONS = [
  'view_dashboard',
  'view_families',
  'manage_families',
  'view_offerings',
  'manage_offerings',
  'view_contacts',
  'manage_contacts',
  'manage_users',
];

// Default Super Admin user (created if no users exist)
const DEFAULT_SUPER_ADMIN = {
  id: 'USR_SUPERADMIN',
  username: 'admin',
  passwordHash: bcrypt.hashSync('admin@1976', 10),
  displayName: 'Super Administrator',
  role: 'super_admin',
  committee: 'Parish Administration',
  permissions: ALL_PERMISSIONS,
  isActive: true,
  createdAt: new Date().toISOString(),
};

// Initialize users file with super admin if empty
const initUsersFile = () => {
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([DEFAULT_SUPER_ADMIN], null, 2), 'utf8');
    console.log('✅ Created default super admin: username=admin, password=admin@1976');
  } else {
    const users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    if (users.length === 0) {
      fs.writeFileSync(USERS_FILE, JSON.stringify([DEFAULT_SUPER_ADMIN], null, 2), 'utf8');
      console.log('✅ Re-seeded default super admin: username=admin, password=admin@1976');
    }
  }
};

ensureFileExists(REGISTRATIONS_FILE);
ensureFileExists(CONTACT_FILE);
ensureFileExists(OFFERINGS_FILE);
initUsersFile();

// Root endpoint to verify API health
app.get('/', (req, res) => {
  res.json({
    success: true,
    message: "⛪ St. George Malankara Catholic Church CMS Backend API is Online!",
    timestamp: new Date().toISOString(),
    environment: isVercel ? 'Vercel Serverless' : 'Local Development',
    status: "Healthy"
  });
});

// ==========================================
// HELPER FUNCTIONS
// ==========================================
const readJSON = (filePath) => {
  try {
    const rawData = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(rawData);
  } catch (err) {
    console.error(`Error reading ${filePath}:`, err);
    return [];
  }
};

const writeJSON = (filePath, data) => {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
    return true;
  } catch (err) {
    console.error(`Error writing ${filePath}:`, err);
    return false;
  }
};

// ==========================================
// AUTH MIDDLEWARE
// ==========================================
const authenticate = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Bearer <token>

  if (!token) {
    return res.status(401).json({ success: false, error: 'Access denied. No token provided.' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const users = readJSON(USERS_FILE);
    const user = users.find(u => u.id === decoded.id);

    if (!user || !user.isActive) {
      return res.status(401).json({ success: false, error: 'Account is inactive or not found.' });
    }

    // Attach user to request (exclude password hash)
    const { passwordHash, ...safeUser } = user;
    req.user = safeUser;
    next();
  } catch (err) {
    return res.status(403).json({ success: false, error: 'Invalid or expired token.' });
  }
};

// Permission check middleware factory
const requirePermission = (permission) => (req, res, next) => {
  if (!req.user) {
    return res.status(401).json({ success: false, error: 'Unauthenticated.' });
  }
  if (req.user.role === 'super_admin' || req.user.permissions.includes(permission)) {
    return next();
  }
  return res.status(403).json({
    success: false,
    error: `Permission denied. Required: "${permission}".`
  });
};

// ==========================================
// 0. AUTH ENDPOINTS
// ==========================================

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ success: false, error: 'Username and password are required.' });
  }

  const users = readJSON(USERS_FILE);
  const user = users.find(u => u.username.toLowerCase() === username.toLowerCase());

  if (!user) {
    return res.status(401).json({ success: false, error: 'Invalid username or password.' });
  }

  if (!user.isActive) {
    return res.status(403).json({ success: false, error: 'Your account has been deactivated. Contact the administrator.' });
  }

  const isPasswordValid = await bcrypt.compare(password, user.passwordHash);
  if (!isPasswordValid) {
    return res.status(401).json({ success: false, error: 'Invalid username or password.' });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '8h' }
  );

  const { passwordHash, ...safeUser } = user;

  res.json({
    success: true,
    message: `Welcome back, ${user.displayName}!`,
    token,
    user: safeUser
  });
});

// GET /api/auth/me — validate token and get current user
app.get('/api/auth/me', authenticate, (req, res) => {
  res.json({ success: true, user: req.user });
});

// POST /api/auth/change-password
app.post('/api/auth/change-password', authenticate, async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  if (!currentPassword || !newPassword) {
    return res.status(400).json({ success: false, error: 'Current and new password are required.' });
  }

  if (newPassword.length < 6) {
    return res.status(400).json({ success: false, error: 'New password must be at least 6 characters.' });
  }

  const users = readJSON(USERS_FILE);
  const userIndex = users.findIndex(u => u.id === req.user.id);

  if (userIndex === -1) {
    return res.status(404).json({ success: false, error: 'User not found.' });
  }

  const isValid = await bcrypt.compare(currentPassword, users[userIndex].passwordHash);
  if (!isValid) {
    return res.status(400).json({ success: false, error: 'Current password is incorrect.' });
  }

  users[userIndex].passwordHash = await bcrypt.hash(newPassword, 10);
  users[userIndex].updatedAt = new Date().toISOString();

  writeJSON(USERS_FILE, users);
  res.json({ success: true, message: 'Password changed successfully.' });
});

// ==========================================
// 1. USER MANAGEMENT ENDPOINTS (Super Admin)
// ==========================================

// GET /api/users — list all users (super_admin or manage_users perm)
app.get('/api/users', authenticate, requirePermission('manage_users'), (req, res) => {
  const users = readJSON(USERS_FILE);
  const safeUsers = users.map(({ passwordHash, ...u }) => u);
  res.json({ success: true, count: safeUsers.length, data: safeUsers });
});

// POST /api/users — create a new committee user
app.post('/api/users', authenticate, requirePermission('manage_users'), async (req, res) => {
  const { username, password, displayName, role, committee, permissions } = req.body;

  if (!username || !password || !displayName) {
    return res.status(400).json({ success: false, error: 'Username, password, and displayName are required.' });
  }

  if (password.length < 6) {
    return res.status(400).json({ success: false, error: 'Password must be at least 6 characters.' });
  }

  const users = readJSON(USERS_FILE);
  const exists = users.find(u => u.username.toLowerCase() === username.toLowerCase());

  if (exists) {
    return res.status(409).json({ success: false, error: 'A user with this username already exists.' });
  }

  // Validate permissions — only super_admin can grant permissions
  const grantedPermissions = (permissions || []).filter(p => ALL_PERMISSIONS.includes(p));

  const newUser = {
    id: `USR_${Date.now()}`,
    username: username.trim().toLowerCase(),
    passwordHash: await bcrypt.hash(password, 10),
    displayName: displayName.trim(),
    role: role || 'committee_member',
    committee: committee || 'General',
    permissions: grantedPermissions,
    isActive: true,
    createdAt: new Date().toISOString(),
    createdBy: req.user.id,
  };

  users.push(newUser);

  if (writeJSON(USERS_FILE, users)) {
    const { passwordHash, ...safeUser } = newUser;
    res.status(201).json({ success: true, message: `Account created for ${displayName}.`, data: safeUser });
  } else {
    res.status(500).json({ success: false, error: 'Failed to create user.' });
  }
});

// PUT /api/users/:id — update user details / permissions
app.put('/api/users/:id', authenticate, requirePermission('manage_users'), async (req, res) => {
  const { id } = req.params;
  const { displayName, role, committee, permissions, isActive, password } = req.body;

  const users = readJSON(USERS_FILE);
  const index = users.findIndex(u => u.id === id);

  if (index === -1) {
    return res.status(404).json({ success: false, error: 'User not found.' });
  }

  // Prevent editing the primary super admin account (unless you ARE super admin editing someone else)
  if (users[index].id === 'USR_SUPERADMIN' && req.user.id !== 'USR_SUPERADMIN') {
    return res.status(403).json({ success: false, error: 'Cannot modify the primary super admin account.' });
  }

  if (displayName) users[index].displayName = displayName.trim();
  if (role) users[index].role = role;
  if (committee) users[index].committee = committee;
  if (permissions !== undefined) {
    users[index].permissions = permissions.filter(p => ALL_PERMISSIONS.includes(p));
  }
  if (isActive !== undefined) users[index].isActive = isActive;
  if (password && password.length >= 6) {
    users[index].passwordHash = await bcrypt.hash(password, 10);
  }
  users[index].updatedAt = new Date().toISOString();

  if (writeJSON(USERS_FILE, users)) {
    const { passwordHash, ...safeUser } = users[index];
    res.json({ success: true, message: 'User updated successfully.', data: safeUser });
  } else {
    res.status(500).json({ success: false, error: 'Failed to update user.' });
  }
});

// DELETE /api/users/:id — delete a user permanently
app.delete('/api/users/:id', authenticate, requirePermission('manage_users'), (req, res) => {
  const { id } = req.params;

  if (id === 'USR_SUPERADMIN') {
    return res.status(403).json({ success: false, error: 'Cannot delete the primary super admin account.' });
  }

  const users = readJSON(USERS_FILE);
  const index = users.findIndex(u => u.id === id);

  if (index === -1) {
    return res.status(404).json({ success: false, error: 'User not found.' });
  }

  const deletedUser = users.splice(index, 1)[0];

  if (writeJSON(USERS_FILE, users)) {
    res.json({ success: true, message: `User "${deletedUser.displayName}" deleted permanently.` });
  } else {
    res.status(500).json({ success: false, error: 'Failed to delete user.' });
  }
});

// GET /api/permissions — list all available permissions
app.get('/api/permissions', authenticate, (req, res) => {
  res.json({ success: true, data: ALL_PERMISSIONS });
});

// ==========================================
// 2. FAMILY REGISTRATION ENDPOINTS
// ==========================================

app.get('/api/register-family', authenticate, requirePermission('view_families'), (req, res) => {
  try {
    const registrations = readJSON(REGISTRATIONS_FILE);

    // Sort by submittedAt / registeredAt (newest first)
    registrations.sort((a, b) => new Date(b.submittedAt || b.registeredAt || b.createdAt) - new Date(a.submittedAt || a.registeredAt || a.createdAt));

    // Transform database structures to support both legacy and new schemas
    const formattedData = registrations.map(record => {
      // 1. Extract Head of Family and Spouse
      const headFromMembers = record.members ? record.members.find(m => m.relation === 'Head of Family') : null;
      const spouseFromMembers = record.members ? record.members.find(m => m.relation === 'Spouse') : null;

      const familyHead = record.familyHead || record.headName || (headFromMembers ? headFromMembers.name : "");
      const spouseName = record.spouseName || (spouseFromMembers ? spouseFromMembers.name : "");

      // 2. Extract other family members (membersDetails) excluding Head & Spouse
      let membersDetails = [];
      if (record.membersDetails && record.membersDetails.length > 0) {
        membersDetails = record.membersDetails;
      } else if (record.members) {
        membersDetails = record.members
          .filter(m => m.relation !== 'Head of Family' && m.relation !== 'Spouse')
          .map(m => ({
            name: m.name,
            relation: m.relation,
            age: parseInt(m.age) || 0
          }));
      }

      // 3. Reconstruct members list (including Head & Spouse) for legacy CMS UI
      let members = [];
      if (record.members && record.members.length > 0) {
        members = record.members;
      } else {
        if (familyHead) {
          members.push({ name: familyHead, relation: 'Head of Family', age: 40 });
        }
        if (spouseName) {
          members.push({ name: spouseName, relation: 'Spouse', age: 35 });
        }
        membersDetails.forEach(m => {
          members.push({
            name: m.name,
            relation: m.relation,
            age: parseInt(m.age) || 0
          });
        });
      }

      // 4. Normalize other attributes
      const headName = familyHead;
      const contactPhone = record.contactPhone || record.phone || "";
      const phone = contactPhone;
      const emailAddress = record.emailAddress || record.email || "";
      const email = emailAddress;
      const houseName = record.houseName || (record.familyName ? record.familyName.replace(" Family", "") : "");
      const familyName = record.familyName || (houseName ? `${houseName} Family` : `${familyHead} Family`);
      const wardName = record.wardName || record.familyWard || "";
      const familyWard = wardName;
      const previousParish = record.previousParish || "";
      const remarks = record.remarks || record.notes || "";
      const notes = remarks;
      const registeredAt = record.submittedAt || record.createdAt || record.registeredAt || new Date().toISOString();
      const submittedAt = registeredAt;

      return {
        // Legacy UI Schema keys
        id: record.id || record._id,
        familyName,
        headName,
        familyWard,
        phone,
        email,
        address: record.address || (houseName ? `${houseName} House, ${wardName}` : ""),
        members,
        status: record.status || 'Pending Approval',
        submittedAt,
        notes,

        // New UI Schema keys
        familyHead,
        spouseName,
        contactPhone,
        emailAddress,
        houseName,
        wardName,
        previousParish,
        membersCount: (membersDetails.length + (spouseName ? 2 : 1)),
        membersDetails,
        remarks,
        registeredAt
      };
    });

    return res.status(200).json({
      success: true,
      count: formattedData.length,
      data: formattedData
    });
  } catch (error) {
    console.error("Failed to fetch family directory:", error);
    return res.status(500).json({
      success: false,
      message: "Failed to fetch registrations",
      error: error.message
    });
  }
});

app.post('/api/register-family', (req, res) => {
  // Public endpoint — no auth needed (submitted from public church website)
  const data = req.body;

  // Extract keys from either legacy or new schema
  const familyHead = data.familyHead || data.headName || '';
  const spouseName = data.spouseName || '';
  const houseName = data.houseName || '';
  const familyName = data.familyName || (houseName ? `${houseName} Family` : `${familyHead} Family`);
  const headName = familyHead;
  const wardName = data.wardName || data.familyWard || '';
  const familyWard = wardName;
  const contactPhone = data.contactPhone || data.phone || '';
  const phone = contactPhone;
  const emailAddress = data.emailAddress || data.email || '';
  const email = emailAddress;
  const remarks = data.remarks || data.notes || '';
  const notes = remarks;
  const previousParish = data.previousParish || '';

  if (!familyName || !headName) {
    return res.status(400).json({ success: false, error: 'Family Head and Family Name (or House Name) are required.' });
  }

  const registrations = readJSON(REGISTRATIONS_FILE);

  // Normalize structure for storage so it has all fields for both schemas
  const record = {
    id: `REG_${Date.now()}`,
    familyName,
    headName,
    familyWard,
    phone,
    email,
    address: data.address || (houseName ? `${houseName} House, ${wardName}` : ''),
    notes,
    status: 'Pending Approval',
    submittedAt: new Date().toISOString(),
    
    // New schema fields explicitly stored
    familyHead,
    spouseName,
    contactPhone,
    emailAddress,
    houseName,
    wardName,
    previousParish,
    remarks,
    registeredAt: new Date().toISOString(),
    membersDetails: data.membersDetails || [],
    members: data.members || []
  };

  // Reconstruct legacy members list if empty, for old CMS compatibility
  if ((!record.members || record.members.length === 0) && (familyHead || data.membersDetails)) {
    record.members = [];
    if (familyHead) {
      record.members.push({ name: familyHead, relation: 'Head of Family', age: 40 });
    }
    if (spouseName) {
      record.members.push({ name: spouseName, relation: 'Spouse', age: 35 });
    }
    if (data.membersDetails) {
      data.membersDetails.forEach(m => {
        record.members.push({
          name: m.name,
          relation: m.relation,
          age: parseInt(m.age) || 0
        });
      });
    }
  }

  // If old schema fields were sent but new schema details were empty, populate new fields
  if (record.members && record.members.length > 0) {
    const headFromMembers = record.members.find(m => m.relation === 'Head of Family');
    const spouseFromMembers = record.members.find(m => m.relation === 'Spouse');
    if (!record.familyHead) record.familyHead = record.headName || (headFromMembers ? headFromMembers.name : '');
    if (!record.spouseName) record.spouseName = spouseFromMembers ? spouseFromMembers.name : '';
    if (!record.membersDetails || record.membersDetails.length === 0) {
      record.membersDetails = record.members
        .filter(m => m.relation !== 'Head of Family' && m.relation !== 'Spouse')
        .map(m => ({
          name: m.name,
          relation: m.relation,
          age: parseInt(m.age) || 0
        }));
    }
  }

  registrations.push(record);
  if (writeJSON(REGISTRATIONS_FILE, registrations)) {
    res.status(201).json({ success: true, message: 'Family registration recorded successfully!', data: record });
  } else {
    res.status(500).json({ success: false, error: 'Failed to write registration to database.' });
  }
});

app.post('/api/join-us', (req, res) => {
  // Public endpoint
  const data = req.body;
  
  const familyHead = data.familyHead || data.headName || '';
  const spouseName = data.spouseName || '';
  const houseName = data.houseName || '';
  const familyName = data.familyName || (houseName ? `${houseName} Family` : `${familyHead} Family`);
  const headName = familyHead;
  const wardName = data.wardName || data.familyWard || '';
  const familyWard = wardName;
  const contactPhone = data.contactPhone || data.phone || '';
  const phone = contactPhone;
  const emailAddress = data.emailAddress || data.email || '';
  const email = emailAddress;
  const remarks = data.remarks || data.notes || '';
  const notes = remarks;
  const previousParish = data.previousParish || '';

  if (!familyHead || !houseName || !wardName || !contactPhone) {
    return res.status(400).json({ success: false, error: 'Missing required fields.' });
  }

  const registrations = readJSON(REGISTRATIONS_FILE);

  // Normalize structure for storage so it has all fields for both schemas
  const record = {
    id: `REG_${Date.now()}`,
    familyName,
    headName,
    familyWard,
    phone,
    email,
    address: data.address || (houseName ? `${houseName} House, ${wardName}` : ''),
    notes,
    status: 'Pending Approval',
    submittedAt: new Date().toISOString(),
    
    // New schema fields
    familyHead,
    spouseName,
    contactPhone,
    emailAddress,
    houseName,
    wardName,
    previousParish,
    remarks,
    registeredAt: new Date().toISOString(),
    membersDetails: data.membersDetails || [],
    members: data.members || []
  };

  // Reconstruct legacy members list if empty, for old CMS compatibility
  if ((!record.members || record.members.length === 0) && (familyHead || data.membersDetails)) {
    record.members = [];
    if (familyHead) {
      record.members.push({ name: familyHead, relation: 'Head of Family', age: 40 });
    }
    if (spouseName) {
      record.members.push({ name: spouseName, relation: 'Spouse', age: 35 });
    }
    if (data.membersDetails) {
      data.membersDetails.forEach(m => {
        record.members.push({
          name: m.name,
          relation: m.relation,
          age: parseInt(m.age) || 0
        });
      });
    }
  }

  registrations.push(record);
  if (writeJSON(REGISTRATIONS_FILE, registrations)) {
    res.status(201).json({ success: true, message: 'Join Us registration processed!', data: record });
  } else {
    res.status(500).json({ success: false, error: 'Database write failure.' });
  }
});

app.put('/api/register-family/:id/status', authenticate, requirePermission('manage_families'), (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  if (!status) return res.status(400).json({ success: false, error: 'Status is required.' });

  const registrations = readJSON(REGISTRATIONS_FILE);
  const index = registrations.findIndex(r => r.id === id);

  if (index === -1) return res.status(404).json({ success: false, error: 'Registration not found.' });

  registrations[index].status = status;
  registrations[index].updatedAt = new Date().toISOString();

  if (writeJSON(REGISTRATIONS_FILE, registrations)) {
    res.json({ success: true, message: `Status updated to "${status}"`, data: registrations[index] });
  } else {
    res.status(500).json({ success: false, error: 'Failed to update status.' });
  }
});

app.delete('/api/register-family/:id', authenticate, requirePermission('manage_families'), (req, res) => {
  const { id } = req.params;

  const registrations = readJSON(REGISTRATIONS_FILE);
  const index = registrations.findIndex(r => r.id === id);

  if (index === -1) return res.status(404).json({ success: false, error: 'Registration not found.' });

  const deleted = registrations.splice(index, 1);

  if (writeJSON(REGISTRATIONS_FILE, registrations)) {
    res.json({ success: true, message: 'Family registration deleted successfully.', data: deleted[0] });
  } else {
    res.status(500).json({ success: false, error: 'Failed to delete registration.' });
  }
});

// ==========================================
// 3. CONTACT / PRAYER ENDPOINTS
// ==========================================

app.get('/api/contact', authenticate, requirePermission('view_contacts'), (req, res) => {
  const contacts = readJSON(CONTACT_FILE);
  contacts.sort((a, b) => new Date(b.submittedAt) - new Date(a.submittedAt));
  res.json({ success: true, count: contacts.length, data: contacts });
});

app.post('/api/contact', (req, res) => {
  // Public endpoint
  const newContact = req.body;
  if (!newContact.name || !newContact.email || !newContact.message) {
    return res.status(400).json({ success: false, error: 'Name, email, and message are required.' });
  }

  const contacts = readJSON(CONTACT_FILE);
  const record = {
    id: `CON_${Date.now()}`,
    ...newContact,
    status: 'Pending Action',
    submittedAt: new Date().toISOString()
  };

  contacts.push(record);
  if (writeJSON(CONTACT_FILE, contacts)) {
    res.status(201).json({ success: true, message: 'Message transmitted!', data: record });
  } else {
    res.status(500).json({ success: false, error: 'Failed to save message.' });
  }
});

app.post('/api/contact-us', (req, res) => {
  // Public endpoint
  const data = req.body;
  const name = data.name || '';
  const email = data.email || '';
  const message = data.message || '';
  const subject = data.subject || 'general';

  if (!name || !email || !message) {
    return res.status(400).json({ success: false, error: 'name, email, and message are required.' });
  }

  const contacts = readJSON(CONTACT_FILE);
  const record = {
    id: `CON_${Date.now()}`,
    name, email, subject, message,
    status: 'Pending Action',
    submittedAt: new Date().toISOString()
  };

  contacts.push(record);
  if (writeJSON(CONTACT_FILE, contacts)) {
    res.status(201).json({ success: true, message: 'Contact petition received!', data: record });
  } else {
    res.status(500).json({ success: false, error: 'Database write failure.' });
  }
});

app.put('/api/contact/:id/status', authenticate, requirePermission('manage_contacts'), (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  if (!status) return res.status(400).json({ success: false, error: 'Status is required.' });

  const contacts = readJSON(CONTACT_FILE);
  const index = contacts.findIndex(c => c.id === id);

  if (index === -1) return res.status(404).json({ success: false, error: 'Message not found.' });

  contacts[index].status = status;
  contacts[index].updatedAt = new Date().toISOString();

  if (writeJSON(CONTACT_FILE, contacts)) {
    res.json({ success: true, message: `Message status updated to "${status}"`, data: contacts[index] });
  } else {
    res.status(500).json({ success: false, error: 'Failed to update status.' });
  }
});

app.delete('/api/contact/:id', authenticate, requirePermission('manage_contacts'), (req, res) => {
  const { id } = req.params;

  const contacts = readJSON(CONTACT_FILE);
  const index = contacts.findIndex(c => c.id === id);

  if (index === -1) return res.status(404).json({ success: false, error: 'Contact not found.' });

  const deleted = contacts.splice(index, 1);

  if (writeJSON(CONTACT_FILE, contacts)) {
    res.json({ success: true, message: 'Contact message deleted successfully.', data: deleted[0] });
  } else {
    res.status(500).json({ success: false, error: 'Failed to delete contact.' });
  }
});

// ==========================================
// 4. HOLY OFFERING / DONATION ENDPOINTS
// ==========================================

app.get('/api/donations', authenticate, requirePermission('view_offerings'), (req, res) => {
  const offerings = readJSON(OFFERINGS_FILE);
  offerings.sort((a, b) => new Date(b.submittedAt) - new Date(a.submittedAt));
  res.json({ success: true, count: offerings.length, data: offerings });
});

app.post('/api/donations', (req, res) => {
  // Public endpoint
  const newOffering = req.body;
  if (!newOffering.fullName || !newOffering.amount || !newOffering.cause) {
    return res.status(400).json({ success: false, error: 'FullName, amount, and cause are required.' });
  }

  const offerings = readJSON(OFFERINGS_FILE);
  const record = {
    id: `DON_${Date.now()}`,
    ...newOffering,
    status: 'Pending Acknowledgement',
    submittedAt: new Date().toISOString()
  };

  offerings.push(record);
  if (writeJSON(OFFERINGS_FILE, offerings)) {
    res.status(201).json({ success: true, message: 'Offering processed!', data: record });
  } else {
    res.status(500).json({ success: false, error: 'Failed to record offering.' });
  }
});

app.put('/api/donations/:id/status', authenticate, requirePermission('manage_offerings'), (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  if (!status) return res.status(400).json({ success: false, error: 'Status is required.' });

  const offerings = readJSON(OFFERINGS_FILE);
  const index = offerings.findIndex(o => o.id === id);

  if (index === -1) return res.status(404).json({ success: false, error: 'Offering not found.' });

  offerings[index].status = status;
  offerings[index].updatedAt = new Date().toISOString();

  if (writeJSON(OFFERINGS_FILE, offerings)) {
    res.json({ success: true, message: `Offering status updated to "${status}"`, data: offerings[index] });
  } else {
    res.status(500).json({ success: false, error: 'Failed to update offering.' });
  }
});

app.delete('/api/donations/:id', authenticate, requirePermission('manage_offerings'), (req, res) => {
  const { id } = req.params;

  const offerings = readJSON(OFFERINGS_FILE);
  const index = offerings.findIndex(o => o.id === id);

  if (index === -1) return res.status(404).json({ success: false, error: 'Offering not found.' });

  const deleted = offerings.splice(index, 1);

  if (writeJSON(OFFERINGS_FILE, offerings)) {
    res.json({ success: true, message: 'Offering deleted successfully.', data: deleted[0] });
  } else {
    res.status(500).json({ success: false, error: 'Failed to delete offering.' });
  }
});

// Start server
if (process.env.NODE_ENV !== 'production') {
  app.listen(PORT, () => {
    console.log(`================================================`);
    console.log(`⛪ St. George Edakkara CMS Node.js Server`);
    console.log(`🌐 Port: ${PORT}`);
    console.log(`🔐 Auth: JWT (${JWT_SECRET.substring(0, 8)}...)`);
    console.log(`📅 Started: ${new Date().toLocaleString()}`);
    console.log(`================================================`);
    console.log(`Default Super Admin → username: admin | password: admin@1976`);
    console.log(`================================================`);
  });
}

module.exports = app;

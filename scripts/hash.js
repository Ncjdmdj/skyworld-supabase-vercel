const bcrypt = require('bcryptjs');
const pw = process.argv[2];
if (!pw || pw.length < 10) { console.error('Usage: npm run hash -- "password (10+ chars)"'); process.exit(1); }
console.log('ADMIN_PASSWORD_HASH=' + bcrypt.hashSync(pw, 12));

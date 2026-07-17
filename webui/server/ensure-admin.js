process.env.DB_URI = process.env.DB_URI || 'mongodb://127.0.0.1/open5gs';

const mongoose = require('mongoose');

const Account = require('./models/account.js');

const username = process.env.WEBUI_ADMIN_USERNAME || 'admin';
const password = process.env.WEBUI_ADMIN_PASSWORD || '1423';

function register(account, password) {
  return new Promise((resolve, reject) => {
    Account.register(account, password, err => {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

async function ensureAdmin() {
  mongoose.Promise = global.Promise;

  await mongoose.connect(process.env.DB_URI, {
    useNewUrlParser: true,
    useUnifiedTopology: true,
    serverSelectionTimeoutMS: 10000
  });

  const account = await Account.findOne({ username });
  if (!account) {
    const newAccount = new Account({
      username,
      roles: [ 'admin' ]
    });
    await register(newAccount, password);
    console.log(`--- Created WebUI admin account '${username}' ---`);
    return;
  }

  const roles = account.roles || [];
  if (!roles.includes('admin')) {
    account.roles = roles.concat('admin');
    await account.save();
    console.log(`--- Added admin role to WebUI account '${username}' ---`);
  } else {
    console.log(`--- WebUI admin account '${username}' already exists ---`);
  }
}

ensureAdmin()
  .catch(error => {
    console.error(error.stack || error);
    process.exitCode = 1;
  })
  .then(() => mongoose.disconnect());

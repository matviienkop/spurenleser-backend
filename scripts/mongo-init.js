db.getSiblingDB('tracker').createUser({
  user: 'tracker',
  pwd: process.env.MONGO_APP_PASSWORD,
  roles: [{role: 'readWrite', db: 'tracker'}]
});

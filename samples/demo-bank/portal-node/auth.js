const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
});

function token(user) {
  return jwt.sign({ sub: user }, privateKey, { algorithm: 'RS256' });
}

function etag(body) {
  return crypto.createHash('sha1').update(body).digest('hex');
}

function sessionSecret() {
  return crypto.createHash('sha256').update(String(Date.now())).digest('hex');
}

const ecdh = crypto.createECDH('prime256v1');
// const old = crypto.createCipheriv('des-ede3-cbc', key, iv);
module.exports = { token, etag, sessionSecret, ecdh };

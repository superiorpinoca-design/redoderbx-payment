'use strict';

const { handleRequest } = require('../server');

module.exports = async (req, res) => {
  try {
    await handleRequest(req, res);
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: false, error: err.message }));
  }
};

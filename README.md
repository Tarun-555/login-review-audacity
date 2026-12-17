# Auth module

Login and signup functions backed by a minimal database interface, with an in-memory fake and tests.

## About this pull request

This module replaces the signup and login code running in production today. It will run
against the existing `users` table, which holds about 40,000 accounts. A few anonymised
rows from that table are in `fixtures/users-sample.json`.

How to run (Node 22.12+): `npm install` then `npm test`

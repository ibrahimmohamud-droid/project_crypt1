# Database

SecureChatPKI stores its data in this SQLite file:

```text
database/securechatpki.sqlite3
```

The Flask app writes registered users, certificates, encrypted messages, and
security logs into this database.

## Browser View

After logging in, open:

```text
http://127.0.0.1:5000/database/
```

This read-only page shows the main tables in a clean format and masks sensitive
fields such as password hashes and private keys.

## Direct SQLite View

You can also open `securechatpki.sqlite3` with tools like DB Browser for SQLite
or the SQLite command line.

To create the database tables without starting Flask:

```bash
python database/init_sqlite.py
```

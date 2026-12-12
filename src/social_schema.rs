//! Social participants are account references, never login accounts. Local IDs
//! stay unchanged so message encryption contexts and existing cursors survive.
use anyhow::Result;
use rusqlite::Connection;

pub(crate) fn upgrade(db: &Connection) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    let migrated: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='social_participants')",
        [],
        |r| r.get(0),
    )?;
    if !migrated {
        // Replace only social foreign keys in one transaction. IDs, encrypted
        // bytes and sequence numbers are copied unchanged; any error rolls back.
        tx.execute_batch("CREATE TABLE social_participants(
            id TEXT PRIMARY KEY, local_user TEXT UNIQUE REFERENCES users(id) ON DELETE CASCADE,
            origin TEXT, account TEXT, name TEXT NOT NULL,
            UNIQUE(origin,account), CHECK((local_user=id AND origin IS NULL AND account IS NULL)
              OR (local_user IS NULL AND origin IS NOT NULL AND account IS NOT NULL)));
            INSERT INTO social_participants(id,local_user,name) SELECT id,id,username FROM users;
            CREATE TABLE IF NOT EXISTS social_links(
                a TEXT,b TEXT,requested_by TEXT,accepted INTEGER,created INTEGER,PRIMARY KEY(a,b));
            CREATE TABLE IF NOT EXISTS social_revisions(user_id TEXT PRIMARY KEY,revision INTEGER);
            CREATE TABLE IF NOT EXISTS social_messages(seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT UNIQUE,a TEXT,b TEXT,sender TEXT,nonce TEXT,body BLOB,created INTEGER);
            CREATE TABLE next_links(
                a TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                b TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                requested_by TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                accepted INTEGER NOT NULL CHECK(accepted IN(0,1)), created INTEGER NOT NULL,
                PRIMARY KEY(a,b),CHECK(a<b),CHECK(requested_by=a OR requested_by=b));
            INSERT INTO next_links SELECT * FROM social_links;
            CREATE TABLE next_revisions(user_id TEXT PRIMARY KEY
                REFERENCES social_participants(id) ON DELETE CASCADE,revision INTEGER NOT NULL);
            INSERT INTO next_revisions SELECT * FROM social_revisions;
            CREATE TABLE next_messages(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,
                a TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                b TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                sender TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                nonce TEXT NOT NULL,body BLOB NOT NULL,created INTEGER NOT NULL,
                UNIQUE(sender,nonce),CHECK(a<b),CHECK(sender=a OR sender=b));
            INSERT INTO next_messages SELECT * FROM social_messages;
            CREATE TABLE next_files(message TEXT PRIMARY KEY REFERENCES next_messages(id) ON DELETE CASCADE,
                sender TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                name BLOB NOT NULL,size INTEGER NOT NULL,data BLOB NOT NULL);
            INSERT INTO next_files SELECT * FROM social_message_files;
            DROP TABLE social_message_files; DROP TABLE social_messages;
            DROP TABLE social_links; DROP TABLE social_revisions;
            ALTER TABLE next_links RENAME TO social_links;
            ALTER TABLE next_revisions RENAME TO social_revisions;
            ALTER TABLE next_messages RENAME TO social_messages;
            ALTER TABLE next_files RENAME TO social_message_files;
            CREATE INDEX social_links_b ON social_links(b);
            CREATE INDEX social_messages_pair ON social_messages(a,b,seq);
            CREATE INDEX social_message_files_sender ON social_message_files(sender);
            CREATE TRIGGER social_user_created AFTER INSERT ON users BEGIN
                INSERT INTO social_participants(id,local_user,name) VALUES(NEW.id,NEW.id,NEW.username); END;
            CREATE TRIGGER social_user_renamed AFTER UPDATE OF username ON users BEGIN
                UPDATE social_participants SET name=NEW.username WHERE local_user=NEW.id; END;")?;
    }
    tx.execute_batch("CREATE TABLE IF NOT EXISTS federation_outbox(
        id TEXT PRIMARY KEY,owner TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        peer TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
        payload BLOB NOT NULL,created INTEGER NOT NULL,next_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,state TEXT NOT NULL DEFAULT 'pending'
          CHECK(state IN('pending','delivered','rejected','expired','cancelled')));
        CREATE INDEX IF NOT EXISTS federation_due ON federation_outbox(state,next_at);
        CREATE TABLE IF NOT EXISTS federation_inbox(
            origin TEXT NOT NULL,id TEXT NOT NULL,digest BLOB NOT NULL,created INTEGER NOT NULL,
            PRIMARY KEY(origin,id));
        CREATE TABLE IF NOT EXISTS social_blocks(
            owner TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            peer TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,PRIMARY KEY(owner,peer));
        CREATE TABLE IF NOT EXISTS federation_relations(
            owner TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            peer TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
            token TEXT NOT NULL,active INTEGER NOT NULL CHECK(active IN(0,1)),PRIMARY KEY(owner,peer));
        PRAGMA user_version=10;")?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn legacy() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE users(id TEXT PRIMARY KEY,username TEXT);
            INSERT INTO users VALUES('a','Alice'),('b','Bobby');
            CREATE TABLE social_links(a TEXT,b TEXT,requested_by TEXT,accepted INTEGER,created INTEGER);
            INSERT INTO social_links VALUES('a','b','a',1,123);
            CREATE TABLE social_revisions(user_id TEXT,revision INTEGER);
            INSERT INTO social_revisions VALUES('a',42);
            CREATE TABLE social_messages(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE,
                a TEXT,b TEXT,sender TEXT,nonce TEXT,body BLOB,created INTEGER);
            INSERT INTO social_messages VALUES(87,'message','a','b','a','nonce',X'010203',123);
            CREATE TABLE social_message_files(message TEXT,sender TEXT,name BLOB,size INTEGER,data BLOB);
            INSERT INTO social_message_files VALUES('message','a',X'04',2,X'0506');
            PRAGMA user_version=9;").unwrap();
        db
    }
    #[test]
    fn upgrade_preserves_identifiers_cursors_ciphertext_and_foreign_keys() {
        let db = legacy();
        upgrade(&db).unwrap();
        assert_eq!(
            db.query_row("SELECT seq FROM social_messages", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            87
        );
        assert_eq!(
            db.query_row("SELECT body FROM social_messages", [], |r| r
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            vec![1, 2, 3]
        );
        assert_eq!(
            db.query_row("SELECT data FROM social_message_files", [], |r| r
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            vec![5, 6]
        );
        assert_eq!(
            db.query_row("SELECT revision FROM social_revisions", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            42
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                .get::<_, u32>(
                0
            ))
            .unwrap(),
            0
        );
        db.execute("INSERT INTO users VALUES('c','Charlie')", [])
            .unwrap();
        assert_eq!(
            db.query_row(
                "SELECT name FROM social_participants WHERE id='c'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "Charlie"
        );
        db.execute("UPDATE users SET username='New Alice' WHERE id='a'", [])
            .unwrap();
        assert_eq!(
            db.query_row(
                "SELECT name FROM social_participants WHERE id='a'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "New Alice"
        );
        upgrade(&db).unwrap();
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            10
        );
    }
    #[test]
    fn invalid_legacy_reference_rolls_back_schema_and_data_together() {
        let db = legacy();
        db.execute("UPDATE social_links SET b='missing'", [])
            .unwrap();
        assert!(upgrade(&db).is_err());
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            9
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='social_participants'",
                [],
                |r| r.get::<_, u32>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.query_row("SELECT body FROM social_messages", [], |r| r
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn backup_restores_the_original_version_and_remote_actors_are_not_login_users() {
        let db = legacy();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("before.sqlite3");
        db.backup(rusqlite::MAIN_DB, &path, None).unwrap();
        upgrade(&db).unwrap();
        db.execute("INSERT INTO social_participants(id,origin,account,name) VALUES('remote','https://other.example','account','Other')", []).unwrap();
        db.execute(
            "INSERT INTO social_links VALUES('a','remote','remote',0,124)",
            [],
        )
        .unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM users WHERE id='remote'", [], |r| r
                .get::<_, u32>(0))
                .unwrap(),
            0
        );
        db.execute("DELETE FROM users WHERE id='a'", []).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM social_message_files", [], |r| r
                .get::<_, u32>(0))
                .unwrap(),
            0
        );
        let restored = Connection::open(path).unwrap();
        assert_eq!(
            restored
                .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            9
        );
        assert_eq!(
            restored
                .query_row("SELECT body FROM social_messages", [], |r| r
                    .get::<_, Vec<u8>>(0))
                .unwrap(),
            vec![1, 2, 3]
        );
        assert_eq!(
            restored
                .query_row("SELECT count(*) FROM users", [], |r| r.get::<_, u32>(0))
                .unwrap(),
            2
        );
    }
}
